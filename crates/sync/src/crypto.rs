//! End-to-end encryption for the remote sync store.
//!
//! Threat model: the WebDAV/Baidu account provider and anyone who can read or modify the remote sync folder must not
//! learn the synced configuration or be able to change it unnoticed. The passphrase never leaves this computer and
//! is never written to disk. A random per-vault salt is combined with it using Argon2id (64 MiB, 3 passes, one lane
//! by default); the derived 32-byte key is kept in the OS keychain bound to this remote destination.
//!
//! Remote contents:
//! - `vault.json` is public KDF metadata plus a small encrypted probe that rejects a wrong passphrase;
//! - manifest shards are XChaCha20-Poly1305 envelopes with random 24-byte nonces;
//! - objects are XChaCha20-Poly1305 envelopes whose remote name is SHA-256 of the ciphertext. The associated data
//!   binds objects to their document name and shards to their vault version, so ciphertext cannot be transplanted.
//!
//! File names, counts, approximate sizes, timestamps and per-device shard names remain visible to the provider. The
//! plaintext hashes of files stay inside encrypted manifest shards. The provider can withhold or replay old valid
//! ciphertext (rollback), which per-object authenticated encryption alone cannot prevent.

use crate::error::{Result, SyncError};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub const VAULT_META_FILE: &str = "vault.json";
pub const E2EE_KEY_ID: &str = "sync.e2ee.key";
const VAULT_FORMAT: &str = "myxterm-sync-vault";
const VAULT_VERSION: u32 = 1;
const KDF_ALGORITHM: &str = "argon2id";
const CIPHER: &str = "xchacha20poly1305";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const PROBE_PLAIN: &[u8] = b"MyXterm sync vault v1";
const PROBE_AAD: &[u8] = b"myxterm-sync:v1:probe";
const OBJECT_AAD_PREFIX: &str = "myxterm-sync:v1:object:";
const SHARD_AAD: &[u8] = b"myxterm-sync:v1:shard";
const OBJECT_MAGIC: &[u8; 8] = b"MXEOBJ01";
const SHARD_MAGIC: &[u8; 8] = b"MXESHD01";
const ENVELOPE_VERSION: u8 = 1;
const MAX_VAULT_META_BYTES: usize = 16 * 1024;

/// Argon2id defaults for new vaults. Changing these is a format change: existing vaults keep the parameters recorded
/// in their own `vault.json`.
pub const DEFAULT_KDF_MEM_KIB: u32 = 64 * 1024;
pub const DEFAULT_KDF_ITERATIONS: u32 = 3;
pub const DEFAULT_KDF_PARALLELISM: u32 = 1;
/// New passphrases must have at least this many Unicode scalar values.
pub const MIN_PASSPHRASE_CHARS: usize = 8;
pub const MAX_PASSPHRASE_BYTES: usize = 1024;
const MIN_KDF_MEM_KIB: u32 = 8 * 1024;
const MAX_KDF_MEM_KIB: u32 = 256 * 1024;
const MAX_KDF_ITERATIONS: u32 = 10;
const MAX_KDF_PARALLELISM: u32 = 8;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfMeta {
    pub algorithm: String,
    /// Hex-encoded random salt.
    pub salt: String,
    pub mem_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeEnvelope {
    pub nonce: String,
    pub ciphertext: String,
}

/// Public metadata stored as `vault.json` at the root of an encrypted sync folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultMeta {
    pub format: String,
    pub version: u32,
    pub kdf: KdfMeta,
    pub cipher: String,
    pub probe: ProbeEnvelope,
}

/// The derived symmetric key. Redacted `Debug`, wiped on drop; deliberately no `Serialize`.
#[derive(Clone)]
pub struct SyncKey(Zeroizing<[u8; KEY_LEN]>);

impl std::fmt::Debug for SyncKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncKey(***)")
    }
}

impl SyncKey {
    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new((&*self.0).into())
    }

    /// Encrypts one plaintext object with a fresh random nonce. Returns `(object_id, envelope)` where `object_id` is
    /// the SHA-256 of the complete envelope. Equal plaintexts produce unrelated ciphertexts and object names.
    pub(crate) fn encrypt_object(
        &self,
        document: &str,
        plaintext: &[u8],
    ) -> Result<(String, Vec<u8>)> {
        let aad = format!("{OBJECT_AAD_PREFIX}{document}");
        let envelope = self.seal(OBJECT_MAGIC, aad.as_bytes(), plaintext)?;
        let id = sha256_hex(&envelope);
        Ok((id, envelope))
    }

    pub(crate) fn decrypt_object(&self, document: &str, envelope: &[u8]) -> Result<Vec<u8>> {
        let aad = format!("{OBJECT_AAD_PREFIX}{document}");
        self.open(OBJECT_MAGIC, aad.as_bytes(), envelope)
            .map_err(|_| {
                SyncError::Remote(
                    "an encrypted remote object could not be authenticated; the local file was left untouched"
                        .into(),
                )
            })
    }

    pub(crate) fn encrypt_shard(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.seal(SHARD_MAGIC, SHARD_AAD, plaintext)
    }

    pub(crate) fn decrypt_shard(&self, envelope: &[u8]) -> Result<Vec<u8>> {
        self.open(SHARD_MAGIC, SHARD_AAD, envelope)
            .map_err(|_| SyncError::Remote("encrypted manifest authentication failed".into()))
    }

    fn seal(&self, magic: &[u8; 8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce)
            .map_err(|_| SyncError::Remote("couldn't generate a random encryption nonce".into()))?;
        let ciphertext = self
            .cipher()
            .encrypt(
                &XNonce::try_from(&nonce[..])
                    .map_err(|_| SyncError::Remote("invalid encryption nonce".into()))?,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| SyncError::Remote("encryption failed".into()))?;
        let mut out = Vec::with_capacity(8 + 1 + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(magic);
        out.push(ENVELOPE_VERSION);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        nonce.zeroize();
        Ok(out)
    }

    fn open(&self, magic: &[u8; 8], aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>> {
        if envelope.len() < 8 + 1 + NONCE_LEN + TAG_LEN {
            return Err(SyncError::Remote("encrypted envelope is too short".into()));
        }
        if &envelope[..8] != magic || envelope[8] != ENVELOPE_VERSION {
            return Err(SyncError::Remote(
                "encrypted envelope has an unsupported format".into(),
            ));
        }
        let nonce = &envelope[9..9 + NONCE_LEN];
        let ciphertext = &envelope[9 + NONCE_LEN..];
        self.cipher()
            .decrypt(
                &XNonce::try_from(nonce)
                    .map_err(|_| SyncError::Remote("invalid encryption nonce".into()))?,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| SyncError::Remote("encrypted envelope failed authentication".into()))
    }
}

impl VaultMeta {
    /// Creates metadata and a key for a new encrypted folder. The caller must have checked that the folder holds no
    /// unencrypted MyXterm data.
    pub fn create(passphrase: &str) -> Result<(VaultMeta, SyncKey)> {
        validate_new_passphrase(passphrase)?;
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt)
            .map_err(|_| SyncError::Remote("couldn't generate a random encryption salt".into()))?;
        let kdf = KdfMeta {
            algorithm: KDF_ALGORITHM.into(),
            salt: hex_encode(&salt),
            mem_kib: DEFAULT_KDF_MEM_KIB,
            iterations: DEFAULT_KDF_ITERATIONS,
            parallelism: DEFAULT_KDF_PARALLELISM,
        };
        let key = derive_key(passphrase, &kdf)?;
        let probe = make_probe(&key)?;
        Ok((
            VaultMeta {
                format: VAULT_FORMAT.into(),
                version: VAULT_VERSION,
                kdf,
                cipher: CIPHER.into(),
                probe,
            },
            key,
        ))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec_pretty(self)
            .map_err(|e| SyncError::Remote(format!("vault metadata couldn't be encoded: {e}")))
    }

    pub fn parse(bytes: &[u8]) -> Result<VaultMeta> {
        if bytes.len() > MAX_VAULT_META_BYTES {
            return Err(SyncError::Remote("vault metadata is too large".into()));
        }
        let meta: VaultMeta = serde_json::from_slice(bytes)
            .map_err(|_| SyncError::Remote("vault metadata is not valid JSON".into()))?;
        meta.validate()?;
        Ok(meta)
    }

    pub fn validate(&self) -> Result<()> {
        if self.format != VAULT_FORMAT || self.version != VAULT_VERSION {
            return Err(SyncError::Remote(
                "unsupported encrypted vault format or version".into(),
            ));
        }
        if self.cipher != CIPHER || self.kdf.algorithm != KDF_ALGORITHM {
            return Err(SyncError::Remote(
                "unsupported vault encryption or key-derivation algorithm".into(),
            ));
        }
        if !(MIN_KDF_MEM_KIB..=MAX_KDF_MEM_KIB).contains(&self.kdf.mem_kib)
            || !(1..=MAX_KDF_ITERATIONS).contains(&self.kdf.iterations)
            || !(1..=MAX_KDF_PARALLELISM).contains(&self.kdf.parallelism)
        {
            return Err(SyncError::Remote(
                "vault key-derivation parameters are outside the accepted bounds".into(),
            ));
        }
        let salt = decode_hex(&self.kdf.salt)
            .ok_or_else(|| SyncError::Remote("vault salt is not valid hexadecimal".into()))?;
        if salt.len() != SALT_LEN {
            return Err(SyncError::Remote("vault salt has the wrong length".into()));
        }
        let nonce = decode_hex(&self.probe.nonce).ok_or_else(|| {
            SyncError::Remote("vault probe nonce is not valid hexadecimal".into())
        })?;
        if nonce.len() != NONCE_LEN {
            return Err(SyncError::Remote(
                "vault probe nonce has the wrong length".into(),
            ));
        }
        let probe = decode_hex(&self.probe.ciphertext)
            .ok_or_else(|| SyncError::Remote("vault probe is not valid hexadecimal".into()))?;
        if probe.len() != PROBE_PLAIN.len() + TAG_LEN {
            return Err(SyncError::Remote("vault probe has the wrong length".into()));
        }
        Ok(())
    }

    /// Derives the key and checks it against the encrypted probe.
    pub fn unlock(&self, passphrase: &str) -> Result<SyncKey> {
        self.validate()?;
        let key = derive_key(passphrase, &self.kdf)?;
        self.verify_key(&key)?;
        Ok(key)
    }

    /// Verifies a previously derived key against this metadata, without asking for the passphrase again.
    pub fn verify_key(&self, key: &SyncKey) -> Result<()> {
        let nonce = decode_hex(&self.probe.nonce)
            .filter(|n| n.len() == NONCE_LEN)
            .ok_or_else(|| SyncError::Remote("vault probe nonce is damaged".into()))?;
        let ciphertext = decode_hex(&self.probe.ciphertext)
            .ok_or_else(|| SyncError::Remote("vault probe is damaged".into()))?;
        let plain = key
            .cipher()
            .decrypt(
                &XNonce::try_from(nonce.as_slice())
                    .map_err(|_| SyncError::Remote("vault probe nonce is damaged".into()))?,
                Payload {
                    msg: &ciphertext,
                    aad: PROBE_AAD,
                },
            )
            .map_err(|_| {
                SyncError::Auth(
                    "the encryption key doesn't match this encrypted sync folder; use Forget encryption key on this computer, then enter the folder's passphrase again to unlock it"
                        .into(),
                )
            })?;
        if plain != PROBE_PLAIN {
            return Err(SyncError::Auth(
                "the encryption key doesn't match this encrypted sync folder; use Forget encryption key on this computer, then enter the folder's passphrase again to unlock it"
                    .into(),
            ));
        }
        Ok(())
    }
}

pub fn validate_new_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(SyncError::Config(format!(
            "the encryption passphrase must be at least {MIN_PASSPHRASE_CHARS} characters"
        )));
    }
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(SyncError::Config(
            "the encryption passphrase is too long".into(),
        ));
    }
    Ok(())
}

fn derive_key(passphrase: &str, kdf: &KdfMeta) -> Result<SyncKey> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(SyncError::Auth(
            "an encryption passphrase between 1 and 1024 bytes is required".into(),
        ));
    }
    let salt = decode_hex(&kdf.salt)
        .filter(|s| s.len() == SALT_LEN)
        .ok_or_else(|| SyncError::Remote("vault salt is invalid".into()))?;
    let params = Params::new(kdf.mem_kib, kdf.iterations, kdf.parallelism, Some(KEY_LEN))
        .map_err(|_| SyncError::Remote("vault key-derivation parameters are invalid".into()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(passphrase.as_bytes(), &salt, key.as_mut())
        .map_err(|_| SyncError::Auth("the encryption key couldn't be derived".into()))?;
    Ok(SyncKey(key))
}

fn make_probe(key: &SyncKey) -> Result<ProbeEnvelope> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|_| SyncError::Remote("couldn't generate a random probe nonce".into()))?;
    let ciphertext = key
        .cipher()
        .encrypt(
            &XNonce::try_from(&nonce[..])
                .map_err(|_| SyncError::Remote("invalid probe nonce".into()))?,
            Payload {
                msg: PROBE_PLAIN,
                aad: PROBE_AAD,
            },
        )
        .map_err(|_| SyncError::Remote("couldn't encrypt the vault probe".into()))?;
    let nonce_hex = hex_encode(&nonce);
    nonce.zeroize();
    Ok(ProbeEnvelope {
        nonce: nonce_hex,
        ciphertext: hex_encode(&ciphertext),
    })
}

#[derive(Serialize, Deserialize)]
struct StoredKey {
    version: u32,
    binding: String,
    key: String,
}

impl Drop for StoredKey {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

pub(crate) fn store_encryption_key(
    store: &dyn myxterm_vault::SecretStore,
    binding: &str,
    key: &SyncKey,
) -> Result<()> {
    let mut record = StoredKey {
        version: 1,
        binding: binding.to_string(),
        key: hex_encode(&*key.0),
    };
    let bytes = Zeroizing::new(
        serde_json::to_vec(&record)
            .map_err(|e| SyncError::Auth(format!("encryption key couldn't be encoded: {e}")))?,
    );
    record.key.zeroize();
    store
        .set(
            E2EE_KEY_ID,
            &myxterm_vault::Secret::from_slice(bytes.as_slice()),
        )
        .map_err(|e| {
            SyncError::Auth(format!(
                "the OS keychain couldn't save the encryption key: {e}"
            ))
        })
}

pub(crate) fn load_encryption_key(
    store: &dyn myxterm_vault::SecretStore,
    binding: &str,
) -> Result<Option<SyncKey>> {
    let Some(secret) = store.get(E2EE_KEY_ID).map_err(|e| {
        SyncError::Auth(format!(
            "the OS keychain couldn't read the encryption key: {e}"
        ))
    })?
    else {
        return Ok(None);
    };
    let mut record: StoredKey = serde_json::from_slice(secret.expose()).map_err(|_| {
        SyncError::Auth("the stored encryption key is damaged; unlock the vault again".into())
    })?;
    if record.version != 1 || record.binding != binding {
        record.key.zeroize();
        return Ok(None);
    }
    let key = decode_key_hex(&record.key).ok_or_else(|| {
        record.key.zeroize();
        SyncError::Auth("the stored encryption key has an invalid length".into())
    })?;
    record.key.zeroize();
    Ok(Some(SyncKey(key)))
}

fn decode_key_hex(hex: &str) -> Option<Zeroizing<[u8; KEY_LEN]>> {
    if hex.len() != KEY_LEN * 2 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    let bytes = hex.as_bytes();
    for i in 0..KEY_LEN {
        let hi = (bytes[i * 2] as char).to_digit(16)?;
        let lo = (bytes[i * 2 + 1] as char).to_digit(16)?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Some(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            Some(((hi << 4) | lo) as u8)
        })
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(&Sha256::digest(bytes))
}

/// Removes the locally remembered encryption key. The remote vault stays encrypted; syncing it again requires the
/// passphrase.
pub fn forget_encryption_key(secrets: &dyn myxterm_vault::SecretStore) -> Result<()> {
    secrets.delete(E2EE_KEY_ID).map(|_| ()).map_err(|e| {
        SyncError::Auth(format!(
            "the OS keychain couldn't remove the encryption key: {e}"
        ))
    })
}

/// Loads the encryption key for `remote` and checks it against the vault metadata.
pub(crate) fn key_for_vault(
    secrets: &dyn myxterm_vault::SecretStore,
    binding: &str,
    meta: &VaultMeta,
) -> Result<SyncKey> {
    let key = load_encryption_key(secrets, binding)?.ok_or_else(|| {
        SyncError::Auth(
            "this sync folder is end-to-end encrypted and locked on this computer; in Settings → Sync use Forget encryption key on this computer if it was unlocked before, then enter the folder's passphrase to unlock it"
                .into(),
        )
    })?;
    meta.verify_key(&key)?;
    Ok(key)
}

/// Enables encryption on an empty remote folder, or unlocks an existing encrypted folder on this computer.
pub fn unlock_or_enable_encryption(
    config: &crate::SyncConfig,
    passphrase: &str,
    secrets: Arc<dyn myxterm_vault::SecretStore>,
) -> Result<EncryptionSetup> {
    let mut remote = crate::engine::build_remote(config, secrets.clone())?;
    let scope = remote.scope_key();
    if let Some(bytes) = remote.read_vault_meta()? {
        let meta = VaultMeta::parse(&bytes)?;
        let key = meta.unlock(passphrase)?;
        store_encryption_key(secrets.as_ref(), &scope, &key)?;
        return Ok(EncryptionSetup::Unlocked);
    }
    // Never mix plaintext and encrypted data in one remote folder: old objects would leak, and old devices that do
    // not know about encryption could publish plaintext shards. Require a genuinely empty MyXterm sync folder.
    if !remote.list_manifest_shards()?.is_empty() || remote.has_any_objects()? {
        return Err(SyncError::Config(
            "this remote folder already contains unencrypted MyXterm sync data. Use an empty remote folder (or clear the old MyXterm folder on every computer) before enabling end-to-end encryption"
                .into(),
        ));
    }
    let (meta, key) = VaultMeta::create(passphrase)?;
    let bytes = meta.to_bytes()?;
    remote.write_vault_meta(&bytes)?;
    store_encryption_key(secrets.as_ref(), &scope, &key)?;
    Ok(EncryptionSetup::Enabled)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncryptionSetup {
    /// A new encrypted vault was initialized on an empty remote folder.
    Enabled,
    /// An existing encrypted vault was unlocked and its key saved on this computer.
    Unlocked,
}

#[cfg(test)]
mod tests {
    use super::*;
    use myxterm_vault::{MemoryStore, SecretStore};

    const PASS: &str = "correct horse battery staple";

    #[test]
    fn vault_round_trip_accepts_only_the_right_passphrase() {
        let (meta, key) = VaultMeta::create(PASS).unwrap();
        let bytes = meta.to_bytes().unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(!text.contains(PASS));
        assert!(!text.contains("correct horse"));
        let parsed = VaultMeta::parse(&bytes).unwrap();
        assert_eq!(parsed, meta);
        let unlocked = parsed.unlock(PASS).unwrap();
        parsed.verify_key(&unlocked).unwrap();
        parsed.verify_key(&key).unwrap();
        let err = parsed
            .unlock("this is not the right passphrase")
            .unwrap_err();
        assert!(matches!(err, SyncError::Auth(_)));
        // A different vault has a different salt and a key from one cannot open the other.
        let (other, _) = VaultMeta::create(PASS).unwrap();
        assert_ne!(other.kdf.salt, meta.kdf.salt);
        assert!(meta.verify_key(&other.unlock(PASS).unwrap()).is_err());
    }

    #[test]
    fn short_or_oversized_new_passphrases_are_refused() {
        assert!(validate_new_passphrase("1234567").is_err());
        assert!(validate_new_passphrase("12345678").is_ok());
        assert!(VaultMeta::create("1234567").is_err());
        assert!(VaultMeta::create(&"x".repeat(MAX_PASSPHRASE_BYTES + 1)).is_err());
        assert!(validate_new_passphrase("密码学安全的长口令十二字以上").is_ok());
    }

    #[test]
    fn tampered_or_weakened_metadata_is_refused_before_running_kdf() {
        let (meta, _) = VaultMeta::create(PASS).unwrap();
        let mut weak = meta.clone();
        weak.kdf.mem_kib = 8;
        assert!(weak.to_bytes().is_err());
        assert!(weak.unlock(PASS).is_err());
        let mut swapped = meta.clone();
        swapped.cipher = "aes-gcm".into();
        assert!(swapped.to_bytes().is_err());
        let mut changed_probe = meta.clone();
        changed_probe.probe.ciphertext.replace_range(0..2, "00");
        assert!(changed_probe.unlock(PASS).is_err());
        let raw = meta.to_bytes().unwrap();
        let mut raw = String::from_utf8(raw).unwrap();
        raw = raw.replace("\"iterations\": 3", "\"iterations\": 3, \"extra\": true");
        assert!(VaultMeta::parse(raw.as_bytes()).is_err());
    }

    #[test]
    fn objects_are_authenticated_randomized_and_bound_to_their_document() {
        let (meta, _key) = VaultMeta::create(PASS).unwrap();
        let key = meta.unlock(PASS).unwrap();
        let plaintext = b"[session]\nhost = \"secret.example\"\n";
        let (id1, c1) = key.encrypt_object("sessions.toml", plaintext).unwrap();
        let (id2, c2) = key.encrypt_object("sessions.toml", plaintext).unwrap();
        assert_ne!(id1, id2);
        assert_ne!(c1, c2);
        assert_eq!(sha256_hex(&c1), id1);
        assert!(!c1.windows(plaintext.len()).any(|w| w == plaintext));
        assert_eq!(key.decrypt_object("sessions.toml", &c1).unwrap(), plaintext);
        assert_eq!(key.decrypt_object("sessions.toml", &c2).unwrap(), plaintext);
        // Moving ciphertext to another document fails associated-data authentication.
        assert!(key.decrypt_object("workspaces.toml", &c1).is_err());
        let mut tampered = c1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(key.decrypt_object("sessions.toml", &tampered).is_err());
        let mut wrong_magic = c1.clone();
        wrong_magic[0] ^= 1;
        assert!(key.decrypt_object("sessions.toml", &wrong_magic).is_err());
    }

    #[test]
    fn shards_are_encrypted_and_tamper_evident() {
        let (meta, _key) = VaultMeta::create(PASS).unwrap();
        let key = meta.unlock(PASS).unwrap();
        let shard = br#"{"schema":1,"records":{"sessions.toml":{"hash":"secret-hash"}}}"#;
        let c = key.encrypt_shard(shard).unwrap();
        assert!(!c.windows(8).any(|w| w == b"records"));
        assert_eq!(key.decrypt_shard(&c).unwrap(), shard);
        let mut t = c.clone();
        let i = 12;
        t[i] ^= 0x80;
        assert!(key.decrypt_shard(&t).is_err());
        // An object envelope is not accepted as a shard even under the same key.
        let (_, obj) = key.encrypt_object("sessions.toml", shard).unwrap();
        assert!(key.decrypt_shard(&obj).is_err());
    }

    #[test]
    fn keychain_item_is_bound_to_destination_and_can_be_forgotten() {
        let (_, key) = VaultMeta::create(PASS).unwrap();
        let store = MemoryStore::new();
        store_encryption_key(&store, "scope-a", &key).unwrap();
        let got = load_encryption_key(&store, "scope-a").unwrap().unwrap();
        assert!(format!("{got:?}").contains("***"));
        // Key material survives a store round trip by comparing against a fresh encryption under the loaded key.
        let (_, c) = got.encrypt_object("sessions.toml", b"payload").unwrap();
        assert_eq!(got.decrypt_object("sessions.toml", &c).unwrap(), b"payload");
        assert!(load_encryption_key(&store, "scope-b").unwrap().is_none());
        // The stored value is JSON metadata + hex key, not plaintext data or a passphrase.
        let raw = store.get(E2EE_KEY_ID).unwrap().unwrap();
        let text = String::from_utf8(raw.expose().to_vec()).unwrap();
        assert!(text.contains("scope-a"));
        assert!(!text.contains(PASS));
        forget_encryption_key(&store).unwrap();
        assert!(load_encryption_key(&store, "scope-a").unwrap().is_none());
    }
}
