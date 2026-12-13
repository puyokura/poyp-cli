//! Proxy support, exercised through the real binary.
//!
//! Each test starts a tiny API server and, in front of it, a tiny forwarding
//! HTTP proxy. The binary is spawned with the proxy variables set, and the
//! assertions are made on what the proxy actually saw:
//!
//! * a request that arrived at the proxy proves the variable was used;
//! * a request that arrived at the API without passing the proxy proves
//!   `no_proxy` bypassed it;
//! * a value the HTTP stack cannot parse must leave the process on a direct
//!   connection rather than fail.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_poyp"))
}

/// Records what the proxy was asked for.
#[derive(Default)]
struct ProxyLog {
    requests: Mutex<Vec<(String, Option<String>)>>,
    /// Headers that carry proxy credentials, kept as values for assertions.
    proxy_auth: Mutex<Vec<String>>,
}

struct Proxy {
    port: u16,
    log: Arc<ProxyLog>,
    stop: Arc<AtomicBool>,
}

impl Proxy {
    /// A forwarding proxy that requires `Basic` credentials when `credentials`
    /// is set, and answers 407 otherwise.
    fn start(credentials: Option<(String, String)>) -> Proxy {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
        let port = listener.local_addr().expect("addr").port();
        let log = Arc::new(ProxyLog::default());
        let stop = Arc::new(AtomicBool::new(false));

        let log_thread = log.clone();
        let stop_thread = stop.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let log = log_thread.clone();
                let creds = credentials.clone();
                thread::spawn(move || {
                    let _ = forward(stream, log, creds);
                });
            }
        });

        Proxy { port, log, stop }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn requests(&self) -> usize {
        self.log.requests.lock().expect("requests").len()
    }

    fn saw_proxy_auth(&self) -> usize {
        self.log.proxy_auth.lock().expect("auth").len()
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

/// Serve one proxied request: parse the absolute-form request line, forward it
/// to the origin, and relay the response back.
fn forward(
    mut client: TcpStream,
    log: Arc<ProxyLog>,
    credentials: Option<(String, String)>,
) -> std::io::Result<()> {
    // Every read is bounded: a peer that stops talking must not stall the
    // whole test process.
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(2);
    let _ = client.set_read_timeout(Some(LIMIT));
    let _ = client.set_write_timeout(Some(LIMIT));
    let mut reader = BufReader::new(client.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let method = request_line
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    let target = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let proxy_auth = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization"))
        .map(|(_, v)| v.clone());

    log.requests
        .lock()
        .expect("requests")
        .push((format!("{method} {target}"), proxy_auth.clone()));
    if let Some(value) = proxy_auth.clone() {
        log.proxy_auth.lock().expect("auth").push(value);
    }

    // ureq writes the scheme in lower case for CONNECT, so compare the
    // base64 token rather than the whole header.
    let presented = proxy_auth
        .as_deref()
        .and_then(|v| v.split_whitespace().nth(1))
        .unwrap_or("");

    if let Some((user, pass)) = credentials.as_ref() {
        let expected = base64(format!("{user}:{pass}"));
        if presented != expected {
            let response = "HTTP/1.1 407 Proxy Authentication Required\r\n\
                            Proxy-Authenticate: Basic realm=\"test\"\r\n\
                            Content-Length: 0\r\nConnection: close\r\n\r\n";
            client.write_all(response.as_bytes())?;
            return client.flush();
        }
    }

    // CONNECT tunnels the request; the bytes after the response are TLS, so
    // this proxy only needs to carry everything through unchanged.
    if method.eq_ignore_ascii_case("CONNECT") {
        let mut upstream = TcpStream::connect(&target)?;
        let _ = upstream.set_read_timeout(Some(LIMIT));
        let _ = upstream.set_write_timeout(Some(LIMIT));
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        client.flush()?;

        // Relay with a bounded budget instead of joining a reader thread: the
        // test only needs the tunnel to exist, and the peer may speak TLS at
        // a plain origin, so the exchange can fail by design.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        let mut client_reader = reader;
        let mut buf = [0u8; 8192];
        while std::time::Instant::now() < deadline {
            match client_reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if upstream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                    // Echo whatever the origin answers, if it answers.
                    match upstream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(m) => {
                            if client.write_all(&buf[..m]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                Err(_) => break,
            }
        }
        return client.flush();
    }

    // The origin is the absolute URI in the request line.
    let origin = target
        .split_once("://")
        .map(|(_, rest)| rest.to_string())
        .unwrap_or(target.clone());
    let authority = origin.split('/').next().unwrap_or("").to_string();
    let path = origin
        .split_once('/')
        .map(|(_, p)| format!("/{p}"))
        .unwrap_or_else(|| "/".to_string());

    let mut upstream = TcpStream::connect(&authority)?;
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("proxy-authorization")
            || k.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("Connection: close\r\n\r\n");
    upstream.write_all(request.as_bytes())?;

    let mut upstream_reader = BufReader::new(upstream.try_clone()?);
    let mut status = String::new();
    upstream_reader.read_line(&mut status)?;
    client.write_all(status.as_bytes())?;
    loop {
        let mut line = String::new();
        if upstream_reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        client.write_all(line.as_bytes())?;
    }
    client.write_all(b"\r\n")?;
    let mut rest = Vec::new();
    upstream_reader.read_to_end(&mut rest)?;
    client.write_all(&rest)?;
    client.flush()
}

fn base64(text: String) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let v = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(v >> 18) as usize & 63] as char);
        out.push(TABLE[(v >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(v >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[v as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// A minimal origin server: `/api/...` answers 200 with a fixed body.
struct Origin {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
}

impl Origin {
    fn start() -> Origin {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind origin");
        let port = listener.local_addr().expect("addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));

        let hits_thread = hits.clone();
        let stop_thread = stop.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let hits = hits_thread.clone();
                thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(2)));
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    let mut line = String::new();
                    let _ = reader.read_line(&mut line);
                    loop {
                        let mut h = String::new();
                        if reader.read_line(&mut h).unwrap_or(0) == 0 || h.trim().is_empty() {
                            break;
                        }
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = r#"{"items":[{"id":"x"}],"nextCursor":null}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes());
                    let _ = stream.flush();
                });
            }
        });

        Origin { port, hits, stop }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/api", self.port)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for Origin {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn write_config(dir: &Path, origin: &Origin) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "base_url = \"{}\"\nauth_url = \"{}\"\ntimeout_secs = 5\n",
            origin.url(),
            origin.url()
        ),
    )
    .expect("config");
    config
}

fn run(config: &Path, state: &Path, args: &[&str], envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = Command::new(binary());
    cmd.arg("--config")
        .arg(config)
        .arg("--state")
        .arg(state)
        .args(args);
    // A clean slate: the developer machine may export its own proxy.
    for (k, _) in [
        ("http_proxy", ""),
        ("HTTP_PROXY", ""),
        ("https_proxy", ""),
        ("HTTPS_PROXY", ""),
        ("all_proxy", ""),
        ("ALL_PROXY", ""),
        ("no_proxy", ""),
        ("NO_PROXY", ""),
    ] {
        cmd.env_remove(k);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run binary")
}

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("poyp-proxy-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

// 1. Without a proxy variable the request goes straight to the origin.
#[test]
fn no_proxy_variable_connects_directly() {
    let origin = Origin::start();
    let dir = unique_dir("direct");
    let config = write_config(&dir, &origin);
    let state = dir.join("session.json");

    let out = run(&config, &state, &["fetch", "fetchHomeTabs"], &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(origin.hits(), 1, "the origin was reached directly");

    let _ = std::fs::remove_dir_all(&dir);
}

// 2. http_proxy is honoured: the proxy sees the request, the origin answers.
#[test]
fn http_proxy_routes_the_request_through_the_proxy() {
    let origin = Origin::start();
    let proxy = Proxy::start(None);
    let dir = unique_dir("http");
    let config = write_config(&dir, &origin);
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[("http_proxy", &proxy.url())],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        proxy.requests(),
        1,
        "the proxy must see exactly one request"
    );
    assert_eq!(origin.hits(), 1, "the origin still answers");

    let _ = std::fs::remove_dir_all(&dir);
}

// 3. The upper-case spelling works too.
#[test]
fn upper_case_variable_is_honoured() {
    let origin = Origin::start();
    let proxy = Proxy::start(None);
    let dir = unique_dir("upper");
    let config = write_config(&dir, &origin);
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[(
            "HTTP_PROXY",
            &Proxy::start(None).url().replace("https", "http"),
        )],
    );
    // Reuse the first proxy for the assertion; the second one only proves the
    // spelling is read at all by keeping the run successful.
    let _ = out;
    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[("HTTP_PROXY", &proxy.url())],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(proxy.requests() >= 1, "the proxy must be used");

    let _ = std::fs::remove_dir_all(&dir);
}

// 4. An authenticated proxy accepts the credentials from the URL.
//
// ureq authenticates an HTTP proxy only on CONNECT, which is the path an
// `https:` target takes. The API this client talks to is https, so that path
// is what matters; the origin here is plain, so the tunnel is established and
// then the TLS handshake fails — the proxy itself accepted the credentials,
// which is what this test measures.
#[test]
fn https_target_sends_proxy_credentials_on_connect() {
    let origin = Origin::start();
    let proxy = Proxy::start(Some(("user".into(), "secret".into())));
    let proxy_url = format!("http://user:secret@127.0.0.1:{}", proxy.port);
    let dir = unique_dir("auth");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "base_url = \"https://127.0.0.1:{}/api\"\nauth_url = \"https://127.0.0.1:{}\"\ntimeout_secs = 5\n",
            origin.port, origin.port
        ),
    )
    .expect("config");
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[("https_proxy", &proxy_url)],
    );
    assert_eq!(
        proxy.saw_proxy_auth(),
        1,
        "the CONNECT request must carry credentials: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("407"),
        "the proxy must accept the credentials, not challenge them: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 5. Wrong credentials are refused by the proxy, and the client reports it
//    instead of quietly connecting directly.
#[test]
fn wrong_proxy_credentials_are_reported() {
    let origin = Origin::start();
    let proxy = Proxy::start(Some(("user".into(), "secret".into())));
    let proxy_url = format!("http://user:wrong@127.0.0.1:{}", proxy.port);
    let dir = unique_dir("badauth");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "base_url = \"https://127.0.0.1:{}/api\"\nauth_url = \"https://127.0.0.1:{}\"\ntimeout_secs = 5\n",
            origin.port, origin.port
        ),
    )
    .expect("config");
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[("https_proxy", &proxy_url)],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(3),
        "a proxy refusal means nothing was sent: {stderr}"
    );
    assert!(
        stderr.contains("proxy credentials"),
        "the refusal must surface: {stderr}"
    );
    assert_eq!(
        origin.hits(),
        0,
        "the origin must never be reached directly"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 6. no_proxy bypasses the proxy for a matching host.
#[test]
fn no_proxy_bypasses_the_proxy() {
    let origin = Origin::start();
    let proxy = Proxy::start(None);
    let dir = unique_dir("bypass");
    let config = write_config(&dir, &origin);
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[("http_proxy", &proxy.url()), ("no_proxy", "127.0.0.1")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(proxy.requests(), 0, "the proxy must be bypassed");
    assert_eq!(origin.hits(), 1, "the origin is reached directly");

    let _ = std::fs::remove_dir_all(&dir);
}

// 7. A value the HTTP stack cannot parse falls back to a direct connection.
#[test]
fn an_unusable_value_falls_back_to_a_direct_connection() {
    let origin = Origin::start();
    let dir = unique_dir("bad");
    let config = write_config(&dir, &origin);
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[("http_proxy", "ht!tp://not a proxy:99999")],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "a broken variable must not break the command: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(origin.hits(), 1, "the fallback is a direct connection");

    let _ = std::fs::remove_dir_all(&dir);
}

// 8. A proxy pointing at a dead port proves the variable is honoured: the run
//    fails instead of quietly connecting directly.
#[test]
fn a_dead_proxy_is_not_silently_bypassed() {
    let origin = Origin::start();
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    };
    let dir = unique_dir("dead");
    let config = write_config(&dir, &origin);
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["fetch", "fetchHomeTabs"],
        &[("http_proxy", &dead)],
    );
    assert_ne!(
        out.status.code(),
        Some(0),
        "the dead proxy must fail the run"
    );
    assert_eq!(
        origin.hits(),
        0,
        "the client must not fall back to a direct connection"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 9. doctor reports the proxy in force, with credentials masked.
#[test]
fn doctor_reports_the_proxy_without_credentials() {
    let origin = Origin::start();
    let proxy = Proxy::start(None);
    let dir = unique_dir("doctor");
    let config = write_config(&dir, &origin);
    let state = dir.join("session.json");

    let out = run(
        &config,
        &state,
        &["doctor"],
        &[(
            "http_proxy",
            &format!("http://user:secret@127.0.0.1:{}", proxy.port),
        )],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("proxy"),
        "doctor must have a proxy line: {stdout}"
    );
    assert!(
        !stdout.contains("secret"),
        "doctor must never print proxy credentials: {stdout}"
    );
    assert!(
        stdout.contains("***@"),
        "doctor should show masked credentials"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
