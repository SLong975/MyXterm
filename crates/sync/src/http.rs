//! A small blocking HTTP/1.1 client for the sync providers.
//!
//! It exists instead of pulling a second async HTTP/TLS stack into the desktop app: the updater already uses rustls
//! with the operating system trust store and aws-lc-rs, so sync uses the same provider. Requests are deliberately
//! simple (one request per connection, `Connection: close`), bodies are capped, and HTTPS validation is never
//! relaxed. Plain HTTP is accepted only so a self-hosted WebDAV server on a LAN can be reached.

use crate::error::{Result, SyncError};
use rustls::pki_types::ServerName;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

pub(crate) const USER_AGENT: &str = "MyXterm-Sync/0.1";
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;
const REDIRECTS_MAX: usize = 8;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Method {
    Get,
    Put,
    Post,
    Propfind,
    Mkcol,
}

impl Method {
    fn as_str(self) -> &'static str {
        match self {
            Method::Get => "GET",
            Method::Put => "PUT",
            Method::Post => "POST",
            Method::Propfind => "PROPFIND",
            Method::Mkcol => "MKCOL",
        }
    }

    fn has_body(self) -> bool {
        matches!(
            self,
            Method::Put | Method::Post | Method::Propfind | Method::Mkcol
        )
    }
}

pub(crate) struct HttpResponse {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

#[derive(Clone)]
pub(crate) struct HttpClient {
    tls: Option<Arc<rustls::ClientConfig>>,
    timeout: Duration,
}

impl HttpClient {
    /// The production client: OS trust store, bounded waits.
    pub fn system() -> Result<HttpClient> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls_platform_verifier::Verifier::new(provider.clone())
            .map_err(|e| SyncError::Http(format!("secure connection setup failed: {e}")))?;
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .map_err(|e| SyncError::Http(format!("secure connection setup failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        Ok(HttpClient {
            tls: Some(Arc::new(tls)),
            timeout: DEFAULT_TIMEOUT,
        })
    }

    #[cfg(test)]
    pub fn for_local_tests() -> HttpClient {
        HttpClient {
            tls: None,
            timeout: Duration::from_secs(5),
        }
    }

    /// Sends one request and returns the final response after up to eight redirects. `max_body` caps the response
    /// body; exceeding it is an error rather than silent truncation.
    pub fn request(
        &self,
        method: Method,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
        max_body: usize,
    ) -> Result<HttpResponse> {
        let mut current =
            Url::parse(url).map_err(|_| SyncError::Http("invalid server address".into()))?;
        if !matches!(current.scheme(), "https" | "http") {
            return Err(SyncError::Http(
                "only http:// and https:// addresses are supported".into(),
            ));
        }
        if !current.username().is_empty() || current.password().is_some() {
            return Err(SyncError::Http(
                "put credentials in the dedicated fields, not inside the server address".into(),
            ));
        }
        let mut method = method;
        let mut headers = headers.to_vec();
        let mut body = body.to_vec();
        for _hop in 0..=REDIRECTS_MAX {
            let resp = self
                .request_once(method, &current, &headers, &body, max_body)
                .map_err(|e| SyncError::Http(e.to_string()))?;
            if !matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(resp);
            }
            let Some(location) = resp.header("location") else {
                return Ok(resp);
            };
            let next = current
                .join(location)
                .map_err(|_| SyncError::Http("invalid redirect address".into()))?;
            if !matches!(next.scheme(), "https" | "http") {
                return Err(SyncError::Http("redirect to an unsupported address".into()));
            }
            if current.scheme() == "https" && next.scheme() != "https" {
                return Err(SyncError::Http(
                    "refused a redirect from HTTPS to unencrypted HTTP".into(),
                ));
            }
            if !same_origin(&current, &next) {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
            }
            if resp.status == 303 || (matches!(resp.status, 301 | 302) && method == Method::Post) {
                method = Method::Get;
                body.clear();
            }
            current = next;
        }
        Err(SyncError::Http("too many redirects".into()))
    }

    fn request_once(
        &self,
        method: Method,
        url: &Url,
        headers: &[(String, String)],
        body: &[u8],
        max_body: usize,
    ) -> std::result::Result<HttpResponse, String> {
        let host = url
            .host_str()
            .ok_or_else(|| "server address has no host".to_string())?
            .to_string();
        let https = url.scheme() == "https";
        let port = url
            .port_or_known_default()
            .ok_or_else(|| "server address has no port".to_string())?;
        let addrs: Vec<SocketAddr> = (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|e| format!("could not resolve the server: {e}"))?
            .collect();
        if addrs.is_empty() {
            return Err("the server name resolved to no address".into());
        }
        let mut last = String::from("connection failed");
        let mut tcp = None;
        for addr in addrs {
            match TcpStream::connect_timeout(&addr, self.timeout) {
                Ok(s) => {
                    tcp = Some(s);
                    break;
                }
                Err(e) => last = format!("connection failed: {e}"),
            }
        }
        let tcp = tcp.ok_or(last)?;
        let _ = tcp.set_nodelay(true);
        tcp.set_read_timeout(Some(self.timeout))
            .map_err(|e| format!("connection setup failed: {e}"))?;
        tcp.set_write_timeout(Some(self.timeout))
            .map_err(|e| format!("connection setup failed: {e}"))?;
        let mut stream = if https {
            let tls = self
                .tls
                .as_ref()
                .ok_or_else(|| "TLS is unavailable in this client".to_string())?;
            let name = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
                .map_err(|_| "invalid TLS server name".to_string())?;
            let conn = rustls::ClientConnection::new(tls.clone(), name)
                .map_err(|e| format!("TLS setup failed: {e}"))?;
            Stream::Tls(Box::new(rustls::StreamOwned::new(conn, tcp)))
        } else {
            Stream::Plain(tcp)
        };

        let mut target = url.path().to_string();
        if target.is_empty() {
            target.push('/');
        }
        if let Some(q) = url.query() {
            target.push('?');
            target.push_str(q);
        }
        let host_header = if url.port().is_some() {
            format!("{host}:{port}")
        } else {
            host
        };
        let mut req = Vec::with_capacity(512 + body.len());
        write!(&mut req, "{} {target} HTTP/1.1\r\n", method.as_str()).map_err(|e| e.to_string())?;
        write!(&mut req, "Host: {host_header}\r\n").map_err(|e| e.to_string())?;
        let mut caller_ua = None;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("host")
                || k.eq_ignore_ascii_case("connection")
                || k.eq_ignore_ascii_case("content-length")
                || k.eq_ignore_ascii_case("transfer-encoding")
                || k.is_empty()
                || k.contains(['\r', '\n', ':'])
                || v.contains(['\r', '\n'])
            {
                continue;
            }
            if k.eq_ignore_ascii_case("user-agent") {
                caller_ua = Some(v.clone());
                continue;
            }
            write!(&mut req, "{k}: {v}\r\n").map_err(|e| e.to_string())?;
        }
        write!(
            &mut req,
            "User-Agent: {}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
            caller_ua.as_deref().unwrap_or(USER_AGENT)
        )
        .map_err(|e| e.to_string())?;
        if method.has_body() || !body.is_empty() {
            write!(&mut req, "Content-Length: {}\r\n", body.len()).map_err(|e| e.to_string())?;
        }
        req.extend_from_slice(b"\r\n");
        if method.has_body() {
            req.extend_from_slice(body);
        }
        stream
            .write_all(&req)
            .map_err(|e| format!("sending the request failed: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("sending the request failed: {e}"))?;

        let mut reader = BufReader::with_capacity(16 * 1024, stream);
        let mut resp = loop {
            let head = read_head(&mut reader)?;
            if (100..200).contains(&head.0) && head.0 != 101 {
                continue;
            }
            break head;
        };
        let status = resp.0;
        let body = if status == 204 || status == 304 || method == Method::Get && status == 304 {
            Vec::new()
        } else {
            read_body(&mut reader, &resp, max_body)?
        };
        // `resp` is moved only after its headers were used above.
        let _ = &mut resp;
        Ok(HttpResponse {
            status,
            headers: resp.1,
            body,
        })
    }
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

struct Url {
    inner: url::Url,
}

impl Url {
    fn parse(s: &str) -> std::result::Result<Url, url::ParseError> {
        url::Url::parse(s).map(|inner| Url { inner })
    }
    fn join(&self, s: &str) -> std::result::Result<Url, url::ParseError> {
        self.inner.join(s).map(|inner| Url { inner })
    }
    fn scheme(&self) -> &str {
        self.inner.scheme()
    }
    fn host_str(&self) -> Option<&str> {
        self.inner.host_str()
    }
    fn username(&self) -> &str {
        self.inner.username()
    }
    fn password(&self) -> Option<&str> {
        self.inner.password()
    }
    fn port_or_known_default(&self) -> Option<u16> {
        self.inner.port_or_known_default()
    }
    fn port(&self) -> Option<u16> {
        self.inner.port()
    }
    fn path(&self) -> &str {
        self.inner.path()
    }
    fn query(&self) -> Option<&str> {
        self.inner.query()
    }
}

enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

fn read_line(r: &mut impl BufRead, budget: &mut usize) -> std::result::Result<String, String> {
    let mut line = Vec::new();
    loop {
        let buf = r
            .fill_buf()
            .map_err(|e| format!("reading the response failed: {e}"))?;
        if buf.is_empty() {
            if line.is_empty() {
                return Ok(String::new());
            }
            return Err("the connection closed in the middle of the response".into());
        }
        let take = buf
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |i| i + 1);
        if take > *budget {
            return Err("the response header is too large".into());
        }
        *budget -= take;
        line.extend_from_slice(&buf[..take]);
        let done = take == buf.len() && buf.last() == Some(&b'\n');
        r.consume(take);
        if done {
            break;
        }
        if line.ends_with(b"\n") {
            break;
        }
    }
    while line.last().is_some_and(|b| matches!(b, b'\r' | b'\n')) {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| "the response header is not UTF-8".to_string())
}

fn read_head(r: &mut impl BufRead) -> std::result::Result<(u16, Vec<(String, String)>), String> {
    let mut budget = MAX_HEAD_BYTES;
    let status = read_line(r, &mut budget)?;
    let mut parts = status.splitn(3, ' ');
    let (proto, code) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if !proto.starts_with("HTTP/1.") || code.len() != 3 {
        return Err("the server did not send an HTTP response".into());
    }
    let status = code
        .parse::<u16>()
        .map_err(|_| "the server sent an invalid HTTP status".to_string())?;
    let mut headers = Vec::new();
    loop {
        let line = read_line(r, &mut budget)?;
        if line.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err("the server sent too many response headers".into());
        }
        let (k, v) = line
            .split_once(':')
            .ok_or_else(|| "the server sent an invalid response header".to_string())?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    Ok((status, headers))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn read_body(
    r: &mut impl BufRead,
    resp: &(u16, Vec<(String, String)>),
    max: usize,
) -> std::result::Result<Vec<u8>, String> {
    if resp.0 == 204 || resp.0 == 304 || (100..200).contains(&resp.0) {
        return Ok(Vec::new());
    }
    let chunked = header(&resp.1, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let length = match header(&resp.1, "content-length") {
        Some(v) => Some(
            v.parse::<u64>()
                .map_err(|_| "the server sent an invalid Content-Length".to_string())?,
        ),
        None => None,
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 32 * 1024];
    if chunked {
        loop {
            let mut budget = 64;
            let line = read_line(r, &mut budget)?;
            let size = u64::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                .map_err(|_| "the server sent an invalid chunk size".to_string())?;
            if size == 0 {
                break;
            }
            if size > (max - out.len()) as u64 {
                return Err("the server's response is larger than allowed".into());
            }
            let mut left = size as usize;
            while left > 0 {
                let n = left.min(buf.len());
                r.read_exact(&mut buf[..n])
                    .map_err(|e| format!("reading the response failed: {e}"))?;
                out.extend_from_slice(&buf[..n]);
                left -= n;
            }
            let mut budget = 8;
            let end = read_line(r, &mut budget)?;
            if !end.is_empty() {
                return Err("the server sent a malformed chunk".into());
            }
        }
        return Ok(out);
    }
    if let Some(n) = length {
        if n > max as u64 {
            return Err("the server's response is larger than allowed".into());
        }
        let mut left = n as usize;
        while left > 0 {
            let want = left.min(buf.len());
            let got = r
                .read(&mut buf[..want])
                .map_err(|e| format!("reading the response failed: {e}"))?;
            if got == 0 {
                return Err("the connection closed before the response was complete".into());
            }
            out.extend_from_slice(&buf[..got]);
            left -= got;
        }
        return Ok(out);
    }
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if n > max - out.len() {
                    return Err("the server's response is larger than allowed".into());
                }
                out.extend_from_slice(&buf[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(format!("reading the response failed: {e}")),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn serve_once(reply: Vec<u8>) -> (String, std::thread::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                data.extend_from_slice(&buf[..n]);
                if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
                    let len = headers
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if data.len() >= end + 4 + len {
                        break;
                    }
                }
            }
            s.write_all(&reply).unwrap();
            data
        });
        (format!("http://{addr}/dav/"), h)
    }

    #[test]
    fn put_sends_body_and_reads_chunked_reply() {
        let reply = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\nX-Test: yes\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec();
        let (url, h) = serve_once(reply);
        let c = HttpClient::for_local_tests();
        let r = c
            .request(
                Method::Put,
                &format!("{url}file.txt"),
                &[
                    ("Authorization".into(), "Basic abc".into()),
                    ("Content-Type".into(), "text/plain".into()),
                ],
                b"payload",
                1024,
            )
            .unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.body, b"hello world");
        assert_eq!(r.header("x-test"), Some("yes"));
        let request = String::from_utf8(h.join().unwrap()).unwrap();
        assert!(request.starts_with("PUT /dav/file.txt HTTP/1.1\r\n"));
        assert!(request.contains("Authorization: Basic abc\r\n"));
        assert!(request.contains("Content-Length: 7\r\n"));
        assert!(request.ends_with("\r\n\r\npayload"));
    }

    #[test]
    fn response_over_cap_is_rejected() {
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello world".to_vec();
        let (url, h) = serve_once(reply);
        let c = HttpClient::for_local_tests();
        let err = c.request(Method::Get, &url, &[], b"", 5).err().unwrap();
        assert!(err.to_string().contains("larger than allowed"));
        let _ = h.join().unwrap();
    }

    #[test]
    fn redirect_drops_credentials_when_the_origin_changes() {
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let taddr = target.local_addr().unwrap();
        let target_thread = std::thread::spawn(move || {
            let (mut s, _) = target.accept().unwrap();
            let mut buf = [0u8; 4096];
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let n = s.read(&mut buf).unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        let (url, source_thread) = serve_once(
            format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/elsewhere\r\nContent-Length: 0\r\n\r\n", taddr.port()).into_bytes(),
        );
        let c = HttpClient::for_local_tests();
        let r = c
            .request(
                Method::Get,
                &url,
                &[
                    ("Authorization".into(), "Basic secret".into()),
                    ("Host".into(), "evil.example".into()),
                ],
                b"",
                1024,
            )
            .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"ok");
        let first = String::from_utf8(source_thread.join().unwrap()).unwrap();
        assert!(first.contains("Authorization: Basic secret\r\n"));
        let second = target_thread.join().unwrap();
        assert!(!second.to_ascii_lowercase().contains("authorization:"));
        assert!(!second.contains("evil.example"));
    }

    #[test]
    fn production_client_initializes_tls_with_the_os_trust_store() {
        let client = HttpClient::system().expect("platform TLS client");
        assert!(client.tls.is_some());
    }
}
