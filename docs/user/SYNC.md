# Cross-device sync (WebDAV and Baidu Netdisk)

MyXterm can keep saved hosts and workspaces in step between computers. Sync is **optional and off by default**. It is
configured in **Settings → Sync** on each computer; the rest of MyXterm keeps working offline and never needs an
account.

This first version supports two remote services:

- **WebDAV** — Nextcloud, ownCloud, Nutstore, Synology, AList/OpenList or another RFC 4918 WebDAV collection, with
  optional HTTP Basic authentication.
- **Baidu Netdisk** — through the official Baidu Netdisk Open Platform OAuth/`xpan` API, using an application
  registered by you.

## What is synced — and what is not

Only two files are eligible:

| Local file | Contents |
|---|---|
| `sessions.toml` | Saved sessions, folders, environment labels and session metadata |
| `workspaces.toml` | Saved workspaces and templates (references to sessions, tab layouts) |

Both formats are documented by MyXterm as containing no passwords or keys. Sync does **not** read or upload:

- the OS keychain or `credentials.toml` (named credentials, saved passwords, passphrases);
- SSH private keys, `known_hosts`, host-key pins or certificate pins;
- `settings.toml`, logs, command history, `last-session.toml`, open tabs or unsaved edits;
- `tunnels.toml`, update state or any file not named in the table above;
- sync credentials themselves (`sync.toml` holds only non-secret settings; passwords and tokens live in the OS
  keychain: macOS Keychain, Windows Credential Manager or Linux Secret Service).

Older MyXterm versions still open the files; newer files that a running build must not edit are left read-only.

## Remote layout

In the default plaintext mode MyXterm writes everything below the folder you configure:

```text
<folder>/
  manifests/
    <device-id>.json      one manifest shard written by each computer
  objects/
    <sha256>              immutable plaintext file contents, named by their SHA-256
```

Each computer writes only its own manifest shard, so two computers syncing at the same time cannot overwrite each
other's manifest. A record carries a Lamport clock and the writer's device id; merging all shards orders records by
`(clock, writer)`. File objects are content-addressed and never modified. A download is accepted only when both its
SHA-256 and its size match the manifest record.

With end-to-end encryption enabled the layout gains public key-derivation metadata and every other remote byte is
authenticated ciphertext:

```text
<folder>/
  vault.json              public Argon2id salt/parameters + encrypted passphrase probe
  manifests/
    <device-id>.json      XChaCha20-Poly1305 envelope containing that device's shard
  objects/
    <sha256-of-ciphertext> authenticated encrypted file envelope
```

The plaintext SHA-256 and size used for sync comparisons exist only inside the encrypted manifest shard. The object
name is the SHA-256 of the ciphertext. A download must pass envelope authentication, the ciphertext-name check, and
the plaintext SHA-256/size check before it can replace a local file.

The default folder on WebDAV is `MyXterm`. For Baidu Netdisk it is `/apps/MyXterm`; relative names are placed under
`/apps` because Baidu restricts third-party applications to their own application directory.

The per-computer baseline, device id and last report live locally in `<config>/sync/state.json`. Changing the
provider, server URL, username or remote folder starts with a fresh baseline for that destination.

## End-to-end encryption

Encryption is available for both WebDAV and Baidu Netdisk, is off by default, and is configured in the
**End-to-end encryption** card of **Settings → Sync**. It protects the synced configuration from the remote service
and from anyone who can read or modify the remote files. It does not hide traffic metadata from the service; see the
limits below.

### First computer: create an encrypted vault

1. Configure WebDAV or Baidu Netdisk and make sure the chosen MyXterm remote folder is **empty**. Encryption cannot be
   mixed with an existing plaintext sync folder.
2. Under **End-to-end encryption**, enter a passphrase of at least 8 characters in both fields and press
   **Enable or unlock encryption**. MyXterm generates a random salt, derives the key with Argon2id on a worker
   thread, writes `vault.json` and stores the derived key in the OS keychain.
3. Press **Sync now**. Objects and manifest shards are encrypted before they are uploaded.

The passphrase itself is never stored, sent over the network or written to `sync.toml`. Leaving or closing the
settings page clears the masked input fields.

### Another computer: unlock the encrypted vault

1. Enter the same provider, server, username/AppKey and remote folder on the other computer.
2. Enter the same passphrase in both fields and press **Enable or unlock encryption**. MyXterm downloads
   `vault.json`, derives the key with its recorded salt/parameters and checks the encrypted probe. A wrong passphrase
   fails before any local file is changed or any remote write happens.
3. Press **Sync now**. Files downloaded from the remote are authenticated and decrypted locally.

Only the derived key is kept in the OS keychain (`sync.e2ee.key`), bound to the configured remote destination. The
**Forget encryption key on this computer** button removes that keychain item and turns off automatic sync here; the
remote folder remains encrypted and can be unlocked again with the passphrase. Changing the provider, server URL,
username, AppKey or remote folder drops the local unlocked state for the old destination, so that key is never
assumed to protect a different destination.

### Upgrading from plaintext sync

There is no in-place plaintext-to-encrypted rewriter. To upgrade, delete or empty the old MyXterm sync folder on the
remote service, then on one computer enable encryption on that now-empty folder and press **Sync now**. Plaintext
objects already uploaded would otherwise remain readable in remote history. Other computers that still have a local
baseline are refused until their user unlocks the encrypted folder with the passphrase; after unlocking, unchanged
files match the encrypted records by plaintext hash and continue normally.

MyXterm refuses to initialize encryption if any manifest shard or object already exists in the folder, including
orphan objects from an interrupted plaintext sync. Use a new empty folder or clear the old MyXterm folder first.

### Cryptographic design

- **Key derivation:** Argon2id v1.3 with a random 16-byte salt per vault, 64 MiB memory, 3 iterations and one lane
  for new vaults. The parameters are recorded in `vault.json`; accepted remote values are sanity-bounded before KDF
  work. Existing vaults keep their recorded parameters.
- **Authenticated encryption:** XChaCha20-Poly1305 with a fresh random 24-byte nonce for every object, shard and
  probe. Envelopes carry an 8-byte magic, a format version and the nonce. Associated data binds the probe to its
  purpose, each object to its document name (`sessions.toml` or `workspaces.toml`), and each shard to the vault
  format. Ciphertext cannot be moved between documents or swapped with an object envelope.
- **Passphrase check:** `vault.json` contains a small probe encrypted under the derived key. It lets a new computer
  distinguish a wrong passphrase from an empty vault without storing a password hash.
- **Remote names:** encrypted objects are named by SHA-256 of their ciphertext. Identical plaintexts encrypted with
  fresh nonces get unrelated names. Manifest shards are encrypted as a whole; their filenames remain per-device ids.
- **Local storage:** local `sessions.toml`, `workspaces.toml`, conflict copies, `sync/state.json` and the OS keychain
  remain on the user's computer. Local files are plaintext for MyXterm to use; conflict copies are protected by the
  data folder's private permissions.

There is **no recovery key or passphrase escrow**. If every device forgets the passphrase or loses its keychain, the
encrypted remote files cannot be recovered. This version has no passphrase-change dialog; to rotate the passphrase,
enable encryption on a new empty remote folder and sync to it, then remove the old folder when no device needs it.

What encryption does not hide: the remote provider can still see that a sync folder exists, the KDF salt and
parameters, device ids in shard filenames, shard/object counts, access times and approximate file sizes (ciphertext
is 29 bytes longer than plaintext). It cannot read hostnames, usernames, folder names, file hashes or contents from
the encrypted payload. A malicious provider can delete ciphertext, withhold new shards or replay an older valid
shard/object (rollback); authenticated encryption detects modification but cannot by itself guarantee freshness.

## WebDAV setup

1. Open **Settings → Sync** and choose **WebDAV**.
2. Enter the WebDAV collection URL, for example
   `https://dav.example.com/remote.php/dav/files/alice/`. The URL must not contain a username, password, query string
   or fragment; credentials go in their own fields.
3. Enter the username and password (or leave both empty for a server that needs no authentication), and a sync
   folder below that URL. The stored keychain item is bound to the normalized URL and username: changing either
   setting makes MyXterm ignore the old password and ask for the new server's password instead of sending the old
   one there.
4. Press **Test connection**, then **Sync now**.

MyXterm uses `PROPFIND`, `MKCOL`, `GET` and `PUT` and creates the sync folder on the first upload. On the first
computer, save the connection from the main window and press **Sync now**; its hosts and workspaces are uploaded. On
the next computer, enter the same server and folder and press **Sync now** to pull them. Pulled sessions and
workspaces appear in the running window without a restart. To protect the synced contents, create or unlock the
encrypted vault as described under **End-to-end encryption** before the first upload.

HTTPS is strongly recommended. Plain `http://` is accepted for a WebDAV server on a local network, but then the
Basic credentials and request paths travel unencrypted (end-to-end encrypted payloads remain ciphertext, but use
HTTPS to protect the sign-in). HTTP Digest, bearer-token WebDAV extensions and system HTTP proxies are not supported
in this version.

## Baidu Netdisk setup

MyXterm does not ship or reuse another application's OAuth identity. Register a desktop application on the
[Baidu Netdisk Open Platform](https://openapi.baidu.com/) and keep its **AppKey** and **SecretKey**.

1. Open **Settings → Sync** and choose **Baidu Netdisk**.
2. Enter the AppKey, SecretKey and the sync folder (by default `/apps/MyXterm`).
3. With your AppKey entered, press **Open browser authorization**. MyXterm immediately opens your application's
   Baidu OAuth page using the implicit `response_type=token`, `redirect_uri=oob` flow; no SecretKey is needed for
   this step. Sign in and approve access. Baidu then redirects to its success page, whose address bar contains a
   fragment such as `#access_token=…&expires_in=…`.
4. Copy the **complete address** from the browser and paste it into **Authorization URL or access token**, then press
   **Save tokens**. A bare `access_token` value or a JSON response carrying `access_token` is also accepted.
   MyXterm extracts only the access token, optional refresh token and expiry; unrelated values in the callback
   address such as `session_secret` are ignored and never saved. The masked field is cleared.
5. Optionally enter your application's SecretKey too and press **Automatic sign-in with my app**. MyXterm requests a
   device code from Baidu, opens the verification page in your browser and shows the user code when Baidu supplies
   one. Finish the authorization there; this window polls until Baidu confirms it. You can cancel the wait at any
   time. With the SecretKey and a refresh token, MyXterm can also renew expiring tokens automatically.
6. Press **Test connection**, then **Sync now**.

For encrypted Baidu Netdisk sync, enable or unlock the vault with the same passphrase on each computer before the
first sync. Baidu then stores only encrypted envelopes in its application folder; the OAuth tokens are separate
keychain items used only to access that ciphertext.

The SecretKey, access token and refresh token are kept in the OS keychain, never in `sync.toml`. When an access token
expires, MyXterm uses the stored refresh token and SecretKey to renew it and saves the rotated tokens. The Baidu API
is called directly; a separate Baidu Netdisk desktop client is not required.

Uploads use Baidu's official three-step `xpan` flow: `precreate` → `superfile2` upload in 4 MiB blocks with MD5 block
lists → `create`, with `rtype=3` so missing parent directories are created and Baidu rapid upload can apply.
Downloads use `filemetas` and the returned temporary `dlink`. **Clear Baidu tokens** removes the keychain item.

MyXterm does not include or share a Baidu OAuth application identity, and the AppKey is never pre-filled. The app
registration, its quota and any review Baidu requires belong to the application owner; the browser flow depends on
your application's allowed OAuth redirect settings. A token issued for a different AppKey is not interchangeable
with the key entered here.

## Automatic sync

Turn on **Sync automatically** and choose an interval between 5 and 1440 minutes. While MyXterm is running it syncs
about three seconds after launch/enabling and then at that interval. Automatic sync is skipped while a saved-session
editor is open, so it never replaces session data underneath an active edit; manual **Sync now** asks you to close
the editor first.

The interval is not a background service: if MyXterm is closed, nothing syncs until it is opened again or you press
**Sync now** on another computer. There is no file watcher and no push notification; edits are uploaded at the next
run. The Settings card shows the time of the last successful sync and the counts from that run.

## Conflicts, deletions and recovery

The engine compares three states for every document: the local file, the merged remote record, and the baseline that
this computer last synced.

| Situation | Result |
|---|---|
| Only this computer changed | Upload; the other computers fast-forward next time |
| Only another computer changed | Download, verify SHA-256 and size, write atomically, reload stores |
| Both changed to identical bytes | Converge without transferring anything or reporting a conflict |
| Both edited differently | **Local is canonical** and uploaded; the other device's bytes are saved as a conflict copy on this computer |
| Local deleted, another computer edited | The edit is restored from the remote; nothing is lost |
| Local edited, another computer deleted | The local edit is kept and uploaded again |
| Only one side deleted | The deletion propagates; before removing unchanged local bytes a conflict copy is saved, and the old `.bak` is removed so a later start cannot silently resurrect it |
| First sync against a non-empty remote with different local files | The remote version is canonical for a new computer; its existing local copy is saved as a conflict copy first |
| Only an unrelated local file exists and the remote is empty | It is uploaded normally |

Conflict copies are private local files under:

- macOS: `~/Library/Application Support/MyXterm/sync/conflicts/`
- Windows: `%APPDATA%\MyXterm\sync\conflicts\`
- Linux: `$XDG_CONFIG_HOME/myxterm/sync/conflicts/` (usually `~/.config/myxterm/sync/conflicts/`)
- Portable: `<portable data>/config/sync/conflicts/`

They are named `<document>.<unix-time>.<hash-prefix>.<role>.conflict`. `role` is `remote` (the other device's
version), `local` (this computer's version on a first-sync divergence), `local-superseded` (this computer's
previously uploaded version after losing a concurrent merge) or `local-deleted` (bytes saved before a remote
deletion removed them). Conflict files are never uploaded and never loaded automatically. To use one, quit
MyXterm, inspect the TOML file, copy it over the corresponding `sessions.toml` or `workspaces.toml` (keep a copy of the
current file), then start MyXterm and sync; the restored file is newer than the baseline and is uploaded as the next
local change.

If a local file changes while a download is in flight, the fresh local hash wins: the download is skipped with a
warning and the next sync resolves the divergence as above. If an upload or manifest write fails, the baseline for
unsent changes is not committed; a later sync retries them. Pulls that already succeeded keep their baselines.

A damaged plaintext shard is ignored with a warning while valid shards still merge. In encrypted mode an
unauthenticated shard is ignored the same way, but if every encrypted shard fails authentication (for example after
unlocking with the wrong key for that folder) sync stops instead of treating the vault as empty. A corrupted or
missing remote object fails the sync without touching the local file, because content addressing, authenticated
encryption and verified plaintext hashes are hard integrity boundaries.

## Security notes and current limits

- **Encryption is off until enabled.** Without end-to-end encryption, hostnames, usernames, session names,
  bookmarks/folders and any non-secret notes written in a session are visible to the WebDAV/Baidu account provider.
  When the encrypted vault is enabled and unlocked, remote objects and manifests contain only authenticated
  ciphertext; the provider still sees the limited metadata listed under **Cryptographic design**.
- No saved password is ever uploaded. A password that someone manually typed into a non-secret field (for example a
  query string in a web-session URL) is the same data that MyXterm already warns is stored in plaintext in
  `sessions.toml`, and sync treats it as part of that file.
- WebDAV credentials are sent as HTTP Basic only to the configured origin. Redirects to another origin drop the
  `Authorization` header, and a redirect from HTTPS to unencrypted HTTP is refused. Baidu OAuth tokens are sent only
  to Baidu API hosts or the temporary download link Baidu returns. Error messages never include tokens, passwords or
  full request URLs.
- Both APIs use TLS with the operating system trust store and normal certificate validation; there is no option to
  disable verification. Plain HTTP is available only for self-hosted WebDAV.
- `sessions.toml` and `workspaces.toml` must be regular files. A symlinked or oversized file is reported as a sync
  error rather than followed, so sync cannot be used to upload an unrelated file outside the MyXterm data folder.
- Sync covers hosts and workspaces only in this increment. Preferences, tunnels and MyXterm's separate general
  credential vault are not part of this sync folder.
- Old remote object versions are not garbage-collected automatically: every distinct uploaded version remains under
  `objects/` as a recovery source. If the whole remote MyXterm folder is emptied or deleted (no readable shard
  remains), the next sync treats it as a reset rather than a deletion of every document and uploads this computer's
  existing files again. Removing only some records while other shards remain is still treated as a remote deletion.
  To reset just one computer without touching the remote, quit MyXterm there and remove its local
  `<config>/sync/state.json`; its next sync starts with a fresh baseline.

## Verification in the source tree

The `myxterm-sync` crate is independent of GPUI and has a complete offline test suite:

```sh
cargo test -p myxterm-sync --lib
cargo clippy -p myxterm-sync --lib --tests -- -D warnings
```

The tests cover manifest convergence, multi-device flows, conflicts, deletions, interrupted local
edits, corrupt objects, a local WebDAV HTTP server with Basic Auth/MKCOL/PROPFIND/PUT, Baidu browser authorization
URL and callback parsing, device authorization, token refresh and persistence, and the Baidu
`precreate`/multi-part `superfile2`/`create`/download sequence against
a local mock. Cryptographic tests cover passphrase verification, refusal of weakened metadata, randomized
authenticated encryption, document binding, tamper detection, keychain binding/forgetting, encrypted round trips,
wrong-key rejection and encrypted conflict backups. No live Baidu account or WebDAV server is required for the
automated tests.
