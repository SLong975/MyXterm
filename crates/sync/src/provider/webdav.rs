//! WebDAV: Nextcloud, ownCloud, Nutstore, Synology, AList/OpenList and any RFC 4918 collection reachable over
//! HTTP(S), with optional HTTP Basic authentication. Only standards needed for sync are used
//! (`PROPFIND`, `MKCOL`, `GET`, `PUT`), so no vendor-specific lock or sync extension is required.

use super::{Remote, folder_segments};
use crate::config::WebDavConfig;
use crate::error::{Result, SyncError};
use crate::http::{HttpClient, Method};
use crate::manifest::{MAX_OBJECT_BYTES, MAX_SHARD_BYTES, MAX_SHARDS, valid_device_id, valid_hash};
use base64::Engine as _;
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

const DAV_PROPERTIES: &str = r#"<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/></d:prop></d:propfind>"#;
const MAX_PROPFIND_BYTES: usize = 4 * 1024 * 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;

pub(crate) struct WebDavRemote {
    client: HttpClient,
    base: String,
    username: String,
    password: Zeroizing<String>,
    folder: Vec<String>,
    created: HashSet<String>,
    scope: String,
}

impl WebDavRemote {
    pub fn new(config: &WebDavConfig, password: Zeroizing<String>) -> Result<Self> {
        let client = HttpClient::system()?;
        Self::with_client(&client, config, password)
    }

    pub(crate) fn with_client(
        client: &HttpClient,
        config: &WebDavConfig,
        password: Zeroizing<String>,
    ) -> Result<Self> {
        let base = validate_webdav_url(&config.url)?;
        let folder = folder_segments(&config.folder)?;
        let scope = format!(
            "webdav|{base}|{}|{}",
            config.username.trim(),
            folder.join("/")
        );
        Ok(WebDavRemote {
            client: client.clone(),
            base,
            username: config.username.trim().to_string(),
            password,
            folder,
            created: HashSet::new(),
            scope,
        })
    }

    /// Binds a saved password to its server origin and username. If either is edited, the old keychain item is not
    /// sent to the new destination; the user must enter the password again.
    pub(crate) fn binding(config: &WebDavConfig) -> Result<String> {
        Ok(format!(
            "{}|{}",
            validate_webdav_url(&config.url)?,
            config.username.trim()
        ))
    }

    #[cfg(test)]
    pub(crate) fn local_for_tests(
        config: &WebDavConfig,
        password: Zeroizing<String>,
    ) -> Result<Self> {
        let base = validate_webdav_url(&config.url)?;
        let folder = folder_segments(&config.folder)?;
        Ok(WebDavRemote {
            client: HttpClient::for_local_tests(),
            scope: format!(
                "webdav|{base}|{}|{}",
                config.username.trim(),
                folder.join("/")
            ),
            base,
            username: config.username.trim().to_string(),
            password,
            folder,
            created: HashSet::new(),
        })
    }

    fn url_for(&self, rel: &str) -> String {
        let mut url = self.base.clone();
        for seg in &self.folder {
            url.push('/');
            url.push_str(&encode_segment(seg));
        }
        let rel = rel.trim_matches('/');
        if !rel.is_empty() {
            for seg in rel.split('/') {
                url.push('/');
                url.push_str(&encode_segment(seg));
            }
        }
        url
    }

    fn headers(&self, extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut h: Vec<(String, String)> = extra
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        if !self.username.is_empty() || !self.password.is_empty() {
            let mut plain = Zeroizing::new(Vec::with_capacity(
                self.username.len() + 1 + self.password.len(),
            ));
            plain.extend_from_slice(self.username.as_bytes());
            plain.push(b':');
            plain.extend_from_slice(self.password.as_bytes());
            let token = Zeroizing::new(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(plain.as_slice())
            ));
            h.push(("Authorization".into(), token.to_string()));
        }
        h
    }

    fn send(
        &mut self,
        method: Method,
        url: &str,
        extra: &[(&str, &str)],
        body: &[u8],
        max_body: usize,
    ) -> Result<crate::http::HttpResponse> {
        let mut headers = self.headers(extra);
        let result = self.client.request(method, url, &headers, body, max_body);
        for (_, v) in &mut headers {
            v.zeroize();
        }
        result
    }

    fn map_status(&self, status: u16, action: &str) -> SyncError {
        if matches!(status, 401 | 403) {
            SyncError::Auth(format!(
                "the WebDAV server rejected the sign-in ({action}, HTTP {status})"
            ))
        } else {
            SyncError::Http(format!("WebDAV {action} failed (HTTP {status})"))
        }
    }

    fn propfind(
        &mut self,
        rel: &str,
        trailing_slash: bool,
        depth: &str,
    ) -> Result<crate::http::HttpResponse> {
        let mut url = self.url_for(rel);
        if trailing_slash && !url.ends_with('/') {
            url.push('/');
        }
        self.send(
            Method::Propfind,
            &url,
            &[
                ("Depth", depth),
                ("Content-Type", "application/xml; charset=utf-8"),
            ],
            DAV_PROPERTIES.as_bytes(),
            MAX_PROPFIND_BYTES,
        )
    }

    fn ensure_collection(&mut self, rel_dir: &str) -> Result<()> {
        let mut parts: Vec<String> = self.folder.clone();
        for seg in rel_dir.trim_matches('/').split('/') {
            if !seg.is_empty() {
                parts.push(seg.to_string());
            }
        }
        let mut rel = String::new();
        for seg in parts {
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(&seg);
            if self.created.contains(&rel) {
                continue;
            }
            let mut url = self.base.clone();
            for part in rel.split('/') {
                url.push('/');
                url.push_str(&encode_segment(part));
            }
            url.push('/');
            let resp = self.send(Method::Mkcol, &url, &[], b"", MAX_ERROR_BYTES)?;
            match resp.status {
                200 | 201 | 204 | 405 => {
                    self.created.insert(rel.clone());
                }
                s => return Err(self.map_status(s, "folder creation")),
            }
        }
        Ok(())
    }
}

impl Remote for WebDavRemote {
    fn scope_key(&self) -> String {
        self.scope.clone()
    }

    fn test_connection(&mut self) -> Result<()> {
        let mut url = self.base.clone();
        url.push('/');
        let resp = self.send(
            Method::Propfind,
            &url,
            &[("Depth", "0")],
            DAV_PROPERTIES.as_bytes(),
            MAX_ERROR_BYTES,
        )?;
        match resp.status {
            200 | 207 => Ok(()),
            401 | 403 => Err(self.map_status(resp.status, "connection test")),
            404 => Err(SyncError::Http(
                "the WebDAV address was not found (HTTP 404); check the server URL".into(),
            )),
            s => Err(self.map_status(s, "connection test")),
        }
    }

    fn read_vault_meta(&mut self) -> Result<Option<Vec<u8>>> {
        let url = self.url_for(crate::crypto::VAULT_META_FILE);
        let resp = self.send(Method::Get, &url, &[], b"", 64 * 1024)?;
        match resp.status {
            200 => {
                if resp.body.is_empty() {
                    return Err(SyncError::Remote("remote vault metadata is empty".into()));
                }
                Ok(Some(resp.body))
            }
            404 => Ok(None),
            401 | 403 => Err(self.map_status(resp.status, "vault metadata download")),
            s => Err(self.map_status(s, "vault metadata download")),
        }
    }

    fn write_vault_meta(&mut self, bytes: &[u8]) -> Result<()> {
        self.ensure_collection("")?;
        let url = self.url_for(crate::crypto::VAULT_META_FILE);
        let resp = self.send(
            Method::Put,
            &url,
            &[("Content-Type", "application/json")],
            bytes,
            MAX_ERROR_BYTES,
        )?;
        match resp.status {
            200 | 201 | 204 => Ok(()),
            s => Err(self.map_status(s, "vault metadata upload")),
        }
    }

    fn has_any_objects(&mut self) -> Result<bool> {
        let resp = self.propfind("objects", true, "1")?;
        if resp.status == 404 {
            return Ok(false);
        }
        if !matches!(resp.status, 200 | 207) {
            return Err(self.map_status(resp.status, "object listing"));
        }
        Ok(extract_hrefs(&resp.text()).into_iter().any(|href| {
            let path = href.split(['?', '#']).next().unwrap_or(&href);
            path.trim_end_matches('/')
                .rsplit('/')
                .next()
                .and_then(percent_decode)
                .is_some_and(|name| valid_hash(&name))
        }))
    }

    fn list_manifest_shards(&mut self) -> Result<Vec<Vec<u8>>> {
        let resp = self.propfind("manifests", true, "1")?;
        if resp.status == 404 {
            return Ok(Vec::new());
        }
        if !matches!(resp.status, 200 | 207) {
            return Err(self.map_status(resp.status, "manifest listing"));
        }
        let xml = resp.text();
        let mut names: Vec<String> = extract_hrefs(&xml)
            .into_iter()
            .filter_map(|href| {
                let path = href.split(['?', '#']).next().unwrap_or(&href);
                let last = path.trim_end_matches('/').rsplit('/').next()?;
                let decoded = percent_decode(last)?;
                let stem = decoded.strip_suffix(".json")?;
                valid_device_id(stem).then_some(decoded)
            })
            .collect();
        names.sort();
        names.dedup();
        names.truncate(MAX_SHARDS);
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let url = self.url_for(&format!("manifests/{name}"));
            let resp = self.send(Method::Get, &url, &[], b"", MAX_SHARD_BYTES)?;
            match resp.status {
                200 => out.push(resp.body),
                // A shard can only be replaced by its own device; a missing one means it was moved away between
                // listing and fetching. Other shards still merge.
                404 => continue,
                s => return Err(self.map_status(s, "manifest download")),
            }
        }
        Ok(out)
    }

    fn get_object(&mut self, hash: &str) -> Result<Vec<u8>> {
        if !valid_hash(hash) {
            return Err(SyncError::Remote("invalid object name".into()));
        }
        let url = self.url_for(&format!("objects/{hash}"));
        let resp = self.send(Method::Get, &url, &[], b"", MAX_OBJECT_BYTES)?;
        match resp.status {
            200 => Ok(resp.body),
            401 | 403 => Err(self.map_status(resp.status, "object download")),
            404 => Err(SyncError::Remote(format!(
                "remote object {} is missing",
                &hash[..12]
            ))),
            s => Err(self.map_status(s, "object download")),
        }
    }

    fn put_object(&mut self, hash: &str, bytes: &[u8]) -> Result<()> {
        if !valid_hash(hash) || bytes.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::Remote("invalid object to upload".into()));
        }
        self.ensure_collection("objects")?;
        let url = self.url_for(&format!("objects/{hash}"));
        let resp = self.send(
            Method::Put,
            &url,
            &[("Content-Type", "application/octet-stream")],
            bytes,
            MAX_ERROR_BYTES,
        )?;
        match resp.status {
            200 | 201 | 204 => Ok(()),
            s => Err(self.map_status(s, "object upload")),
        }
    }

    fn put_manifest_shard(&mut self, device_id: &str, bytes: &[u8]) -> Result<()> {
        if !valid_device_id(device_id) {
            return Err(SyncError::Remote("invalid device id".into()));
        }
        self.ensure_collection("manifests")?;
        let url = self.url_for(&format!("manifests/{device_id}.json"));
        let resp = self.send(
            Method::Put,
            &url,
            &[("Content-Type", "application/json")],
            bytes,
            MAX_ERROR_BYTES,
        )?;
        match resp.status {
            200 | 201 | 204 => Ok(()),
            s => Err(self.map_status(s, "manifest upload")),
        }
    }
}

/// Validates and normalizes the WebDAV collection URL. Credentials, query strings and fragments are refused so they
/// cannot accidentally end up in logs or manifest scope keys.
pub fn validate_webdav_url(url: &str) -> Result<String> {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(SyncError::Config("WebDAV server URL is required".into()));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| SyncError::Config("the WebDAV server URL is not valid".into()))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(SyncError::Config(
            "the WebDAV server URL must start with https:// or http://".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(SyncError::Config(
            "the WebDAV server URL has no host".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SyncError::Config(
            "put the WebDAV username and password in their own fields, not in the URL".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(SyncError::Config(
            "the WebDAV server URL must not contain a query string or fragment".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// The folder setting shown in the UI, normalized for display.
#[cfg(test)]
pub fn normalize_folder(folder: &str) -> Result<String> {
    Ok(folder_segments(folder)?.join("/"))
}

fn encode_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for b in seg.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (*bytes.get(i + 1)? as char).to_digit(16)?;
            let lo = (*bytes.get(i + 2)? as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn xml_unescape(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

/// Extracts text of `<href>`/`<d:href>`/`<D:href>` elements. WebDAV `PROPFIND` responses vary wildly in prefixes,
/// namespaces and formatting; only hrefs are needed here.
fn extract_hrefs(xml: &str) -> Vec<String> {
    let lower = xml.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(found) = lower[pos..].find("href") {
        let start = pos + found;
        pos = start + 4;
        let Some(lt) = lower[..start].rfind('<') else {
            continue;
        };
        if lower[lt + 1..].starts_with('/') {
            continue;
        }
        if start != lt + 1 {
            // A namespace prefix sits between '<' and 'href': `<d:href`.
            let between = &lower[lt + 1..start];
            if !between.ends_with(':')
                || !between[..between.len() - 1]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            {
                continue;
            }
        }
        let after = start + 4;
        if !matches!(bytes.get(after), Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
            continue;
        }
        let Some(gt_rel) = lower[after..].find('>') else {
            break;
        };
        let content_start = after + gt_rel + 1;
        let Some(close_rel) = lower[content_start..].find("</") else {
            break;
        };
        let raw = xml[content_start..content_start + close_rel].trim();
        if !raw.is_empty() {
            out.push(xml_unescape(raw));
        }
        pos = content_start + close_rel + 2;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn href_parser_handles_prefixes_and_percent_encoding() {
        let xml = r#"<?xml version="1.0"?>
        <D:multistatus xmlns:D="DAV:">
          <D:response><D:href>/dav/MyXterm/manifests/</D:href></D:response>
          <D:response><D:href>/dav/MyXterm/manifests/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json</D:href></D:response>
          <D:response><d:href>/dav/MyXterm/manifests/not-a-shard.json</d:href></D:response>
        </D:multistatus>"#;
        let hrefs = extract_hrefs(xml);
        assert_eq!(hrefs.len(), 3);
        assert!(hrefs[1].ends_with("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"));
        let last = hrefs[1].rsplit('/').next().unwrap();
        assert_eq!(
            percent_decode(last).unwrap(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json"
        );
    }

    #[test]
    fn url_validation_rejects_embedded_credentials_and_bad_schemes() {
        assert_eq!(
            validate_webdav_url(" https://dav.example.com/user/ ").unwrap(),
            "https://dav.example.com/user"
        );
        assert!(validate_webdav_url("ftp://example.com").is_err());
        assert!(validate_webdav_url("https://a:b@example.com").is_err());
        assert!(validate_webdav_url("https://example.com/?token=x").is_err());
        assert!(validate_webdav_url("").is_err());
    }

    #[test]
    fn folders_are_sanitized_and_traversal_is_refused() {
        assert_eq!(
            normalize_folder("/My Xterm//同步/").unwrap(),
            "My Xterm/同步"
        );
        assert!(normalize_folder("../evil").is_err());
        assert!(normalize_folder("a/./b").is_err());
        assert!(folder_segments(&"a/".repeat(20)).is_err());
    }

    struct Reply {
        status: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    fn server_n(
        requests: usize,
        responder: impl Fn(&str, &str, &[u8], &[String]) -> Reply + Send + 'static,
    ) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            for _ in 0..requests {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(std::time::Duration::from_secs(3)))
                    .unwrap();
                let mut data = Vec::new();
                let mut buf = [0u8; 8192];
                let (head_end, content_len, method, target) = loop {
                    let n = s.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        break (0, 0, String::new(), String::new());
                    }
                    data.extend_from_slice(&buf[..n]);
                    let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&data[..end]).into_owned();
                    let method = head.split_whitespace().next().unwrap_or("").to_string();
                    let target = head.split_whitespace().nth(1).unwrap_or("").to_string();
                    let len = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if data.len() >= end + 4 + len {
                        break (end, len, method, target);
                    }
                };
                if method.is_empty() {
                    continue;
                }
                let headers: Vec<String> = String::from_utf8_lossy(&data[..head_end])
                    .lines()
                    .skip(1)
                    .map(str::to_string)
                    .collect();
                let body = &data[head_end + 4..data.len().min(head_end + 4 + content_len)];
                let reply = responder(&method, &target, body, &headers);
                let mut raw = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\n",
                    reply.status,
                    reply.body.len()
                );
                for (k, v) in reply.headers {
                    raw.push_str(&format!("{k}: {v}\r\n"));
                }
                raw.push_str("\r\n");
                let mut out = raw.into_bytes();
                out.extend_from_slice(&reply.body);
                let _ = s.write_all(&out);
            }
        });
        (format!("http://{addr}/dav"), h)
    }

    fn server(
        responder: impl Fn(&str, &str, &[u8], &[String]) -> Reply + Send + 'static,
    ) -> (String, std::thread::JoinHandle<()>) {
        server_n(1, responder)
    }

    #[test]
    fn test_connection_uses_propfind_and_basic_auth() {
        let (base, h) = server(|method, target, _, headers| {
            assert_eq!(method, "PROPFIND");
            assert_eq!(target, "/dav/");
            let auth = headers
                .iter()
                .any(|h| h == "Authorization: Basic dXNlcjpwYXNz");
            assert!(auth, "{headers:?}");
            Reply {
                status: "207 Multi-Status",
                headers: vec![],
                body: b"<d:multistatus/>".to_vec(),
            }
        });
        let cfg = WebDavConfig {
            url: base,
            username: "user".into(),
            folder: "MyXterm".into(),
        };
        let mut dav = WebDavRemote::local_for_tests(&cfg, Zeroizing::new("pass".into())).unwrap();
        dav.test_connection().unwrap();
        h.join().unwrap();
    }

    #[test]
    fn mkcol_put_and_get_round_trip_including_unicode_folder() {
        let state = Arc::new(Mutex::new(Vec::<String>::new()));
        let st = state.clone();
        let (base, h) = server_n(9, move |method, target, body, _| {
            st.lock().unwrap().push(format!("{method} {target}"));
            match method {
                "MKCOL" => Reply { status: "201 Created", headers: vec![], body: vec![] },
                "PUT" | "GET" => Reply { status: "200 OK", headers: vec![], body: body.to_vec() },
                "PROPFIND" => Reply {
                    status: "207 Multi-Status",
                    headers: vec![],
                    body: br#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/MyXterm/manifests/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.json</D:href></D:response></D:multistatus>"#.to_vec(),
                },
                _ => Reply { status: "405 Method Not Allowed", headers: vec![], body: vec![] },
            }
        });
        let cfg = WebDavConfig {
            url: base,
            username: "user".into(),
            folder: "My Xterm/同步".into(),
        };
        let mut dav = WebDavRemote::local_for_tests(&cfg, Zeroizing::new("pass".into())).unwrap();
        let hash = "a".repeat(64);
        dav.put_object(&hash, b"hello").unwrap();
        let _ = dav.get_object(&hash).unwrap();
        dav.put_manifest_shard("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", b"{}")
            .unwrap();
        let shards = dav.list_manifest_shards().unwrap();
        assert_eq!(shards.len(), 1);
        // The fake GET returns the request body, so the listed shard is empty but still a shard.
        assert_eq!(shards[0], b"");
        h.join().unwrap();
        let log = state.lock().unwrap();
        assert!(log.iter().any(|l| l == "PUT /dav/My%20Xterm/%E5%90%8C%E6%AD%A5/objects/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
        assert!(
            log.iter()
                .any(|l| l == "PROPFIND /dav/My%20Xterm/%E5%90%8C%E6%AD%A5/manifests/")
        );
    }

    #[test]
    fn authentication_failure_is_reported_as_auth() {
        let (base, h) = server(|_, _, _, _| Reply {
            status: "401 Unauthorized",
            headers: vec![],
            body: vec![],
        });
        let cfg = WebDavConfig {
            url: base,
            username: "user".into(),
            folder: "MyXterm".into(),
        };
        let mut dav = WebDavRemote::local_for_tests(&cfg, Zeroizing::new("wrong".into())).unwrap();
        assert!(matches!(dav.test_connection(), Err(SyncError::Auth(_))));
        h.join().unwrap();
    }

    #[test]
    fn vault_metadata_round_trips_and_object_presence_is_detected() {
        let stored = Arc::new(Mutex::new(Vec::<u8>::new()));
        let st = stored.clone();
        let (base, h) = server_n(4, move |method, target, body, _| {
            match (method, target) {
            ("MKCOL", "/dav/MyXterm/") => Reply {
                status: "201 Created",
                headers: vec![],
                body: vec![],
            },
            ("PUT", "/dav/MyXterm/vault.json") => {
                *st.lock().unwrap() = body.to_vec();
                Reply {
                    status: "201 Created",
                    headers: vec![],
                    body: vec![],
                }
            }
            ("GET", "/dav/MyXterm/vault.json") => Reply {
                status: "200 OK",
                headers: vec![],
                body: st.lock().unwrap().clone(),
            },
            ("PROPFIND", "/dav/MyXterm/objects/") => Reply {
                status: "207 Multi-Status",
                headers: vec![],
                body: format!(
                    r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/MyXterm/objects/{}</D:href></D:response></D:multistatus>"#,
                    "b".repeat(64)
                )
                .into_bytes(),
            },
            other => panic!("unexpected request {other:?}"),
        }
        });
        let cfg = WebDavConfig {
            url: base,
            username: "user".into(),
            folder: "MyXterm".into(),
        };
        let mut dav = WebDavRemote::local_for_tests(&cfg, Zeroizing::new("pass".into())).unwrap();
        let meta = br#"{"format":"myxterm-sync-vault","version":1}"#;
        dav.write_vault_meta(meta).unwrap();
        assert_eq!(dav.read_vault_meta().unwrap().unwrap(), meta);
        assert!(dav.has_any_objects().unwrap());
        h.join().unwrap();
    }
}
