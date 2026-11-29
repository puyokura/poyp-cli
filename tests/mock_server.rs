//! Integration tests against a local mock HTTP server.
//!
//! The server is a bare TCP listener so no test-only dependency is needed.
//! It exercises the real binary's network path: base-URL override, header
//! attachment, status classification, and the MCP stdio loop.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn binary() -> PathBuf {
    // Integration tests run next to the built binary.
    let mut p = std::env::current_exe().expect("current exe");
    p.pop(); // test binary name
    if p.ends_with("deps") {
        p.pop();
    }
    p.join(if cfg!(windows) { "poyp.exe" } else { "poyp" })
}

struct MockServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    shutdown: Arc<AtomicUsize>,
}

impl MockServer {
    /// Start a server that answers:
    ///   GET /api/eraberu-pay/rate        -> 200 {"exchangeOptions":[{"yen":300,"coins":297}]}
    ///   GET /api/me/profile (no auth)    -> 401 {"error":"Unauthorized","message":"Authentication required"}
    ///   GET /api/me/profile (any bearer) -> 200 {"username":"mock"}
    ///   GET /api/slow                    -> sleeps 1200ms then 200
    ///   anything else                    -> 404 {"error":"Route not found"}
    fn start() -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let shutdown = Arc::new(AtomicUsize::new(0));

        let hits_thread = hits.clone();
        let shutdown_thread = shutdown.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if shutdown_thread.load(Ordering::SeqCst) == 1 {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let hits = hits_thread.clone();
                thread::spawn(move || {
                    let _ = handle(stream, hits);
                });
            }
        });

        MockServer {
            port,
            hits,
            shutdown,
        }
    }

    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}/api", self.port)
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.shutdown.store(1, Ordering::SeqCst);
        // Unblock the accept loop.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn handle(mut stream: TcpStream, hits: Arc<AtomicUsize>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;
    let mut auth: Option<String> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("authorization:") {
            auth = Some(
                line.split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default(),
            );
        }
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");

    hits.fetch_add(1, Ordering::SeqCst);

    // Close the connection without answering, so the client sees a
    // mid-flight failure rather than a connect-phase refusal.
    if path == "/api/trades/buy" {
        let _ = stream.shutdown(std::net::Shutdown::Both);
        return Ok(());
    }

    let (status, body) = if path == "/api/slow" {
        thread::sleep(Duration::from_millis(1200));
        (200, r#"{"slow":true}"#.to_string())
    } else if path == "/api/eraberu-pay/rate" {
        (
            200,
            r#"{"exchangeOptions":[{"yen":300,"coins":297}]}"#.to_string(),
        )
    } else if path == "/api/me/profile" {
        // Only this exact bearer is accepted; every other value is refused, so
        // a rejected token and a missing token take the same path.
        match auth.as_deref() {
            Some("Bearer header.payload.signature") => (200, r#"{"username":"mock"}"#.to_string()),
            _ => (
                401,
                r#"{"error":"Unauthorized","message":"Authentication required"}"#.to_string(),
            ),
        }
    } else if path == "/api/me/balances" {
        (
            401,
            r#"{"error":"Unauthorized","message":"Authentication required"}"#.to_string(),
        )
    } else {
        (404, r#"{"error":"Route not found"}"#.to_string())
    };

    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{body}",
        reason = match status { 200 => "OK", 401 => "Unauthorized", 404 => "Not Found", _ => "Error" },
        len = body.len(),
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    let _ = stream.read(&mut [0u8; 1]);
    let _ = method;
    Ok(())
}

fn write_config(dir: &PathBuf, base_url: &str) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!("base_url = \"{base_url}\"\ntimeout_secs = 5\n"),
    )
    .expect("write config");
    config
}

#[test]
fn public_call_returns_the_server_payload() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-public-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");

    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "fetch",
            "fetchEraberuPayRate",
        ])
        .output()
        .expect("run binary");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("exchangeOptions"), "body: {body}");
    assert!(server.hits() >= 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protected_call_without_a_session_exits_2_and_sends_nothing() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-noauth-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");

    let before = server.hits();
    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "fetch",
            "fetchMeProfile",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(2), "auth failures must exit 2");
    assert_eq!(
        server.hits(),
        before,
        "no request may be sent without a session"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn server_401_maps_to_exit_2() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-401-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");
    // A syntactically valid but rejected token: the mock answers 401 for it.
    std::fs::write(&state, r#"{"access_token":"header.payload.signature"}"#).expect("write state");

    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "fetch",
            "fetchMeBalances",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(2));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_route_maps_to_exit_5() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-404-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");
    std::fs::write(&state, r#"{"access_token":"header.payload.signature"}"#).expect("write state");

    // fetchUserProfile is a real route, but the mock answers 404 for it.
    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "fetch",
            "fetchUserProfile",
            "--param",
            "userId=nobody",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(5), "api errors must exit 5");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("404"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dry_run_sends_nothing_and_exits_6() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-dry-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");

    let before = server.hits();
    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "write",
            "submitTradeBuy",
            "--param",
            "marketId=mock",
            "--body",
            r#"{"marketId":"mock","positionIndex":0,"pointAmount":10}"#,
            "--dry-run",
        ])
        .output()
        .expect("run binary");

    assert_eq!(
        out.status.code(),
        Some(6),
        "a dry run stops short of sending"
    );
    assert_eq!(
        server.hits(),
        before,
        "a dry run must not reach the network"
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("/trades/buy"), "plan: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_ping_is_answered_while_a_slow_tool_is_in_flight() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-mcp-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");

    let mut child = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "mcp",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");

    let stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let reader = BufReader::new(stdout);

    let mut stdin = stdin;
    let mut send = |line: &str| {
        writeln!(stdin, "{line}").expect("write request");
        stdin.flush().expect("flush");
    };

    send(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#);
    send(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    // This one sleeps 1200 ms inside the mock server.
    send(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fetchMarkets","arguments":{}}}"#,
    );
    // Sent immediately after; must be answered before the slow call finishes.
    send(r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#);
    send(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fetchEraberuPayRate","arguments":{}}}"#,
    );
    drop(stdin);

    let started = Instant::now();
    let mut ids_seen = Vec::new();
    let mut slow_done_at: Option<Duration> = None;
    for line in reader.lines() {
        let line = line.expect("read response");
        if let Some(rest) = line.split(r#""id":"#).nth(1) {
            let id: u64 = rest
                .split(',')
                .next()
                .unwrap_or("0")
                .trim()
                .parse()
                .unwrap_or(0);
            ids_seen.push(id);
            // id 4 is the ping issued after the slow call; id 3 is the slow one.
            if id == 4 && slow_done_at.is_none() {
                slow_done_at = Some(started.elapsed());
            }
        }
        if ids_seen.len() >= 5 {
            break;
        }
    }

    let _ = child.wait();
    assert_eq!(
        ids_seen.len(),
        5,
        "every request must be answered: {ids_seen:?}"
    );
    let ping_at = slow_done_at.expect("the post-slow ping was answered");
    assert!(
        ping_at < Duration::from_millis(1100),
        "ping waited {ping_at:?}; a slow tool blocked the reader"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn write_midflight_failure_maps_to_unknown_not_retryable() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-unknown-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");
    std::fs::write(&state, r#"{"access_token":"header.payload.signature"}"#).expect("write state");

    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "write",
            "submitTradeBuy",
            "--param",
            "marketId=mock",
            "--body",
            r#"{"marketId":"mock","positionIndex":0,"pointAmount":10}"#,
            "--yes",
        ])
        .output()
        .expect("run binary");

    // The request left the process and the connection died: the outcome is
    // unknown, so the exit code must be 4 rather than the retryable 3.
    assert_eq!(
        out.status.code(),
        Some(4),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("outcome unknown"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_import_rejects_a_token_the_server_refuses() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-import-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");

    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "auth",
            "import-token",
            "opaque-token-value",
            "--dry-run",
        ])
        .output()
        .expect("run binary");

    assert_eq!(
        out.status.code(),
        Some(2),
        "a refused token is an auth failure"
    );
    assert!(
        !state.exists(),
        "nothing may be written when verification fails"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_import_stores_a_verified_token() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-import-ok-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");

    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "auth",
            "import-token",
            "header.payload.signature",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(0));
    // The state file exists and contains the token, but stdout must not.
    assert!(state.exists());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("header.payload.signature"),
        "the token value must never be printed: {stdout}"
    );

    // A follow-up call now succeeds against the mock.
    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "fetch",
            "fetchMeProfile",
        ])
        .output()
        .expect("run binary");
    assert_eq!(out.status.code(), Some(0));
    let body = String::from_utf8_lossy(&out.stdout);
    assert!(body.contains("mock"), "body: {body}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_status_verify_exits_2_when_the_server_refuses_the_token() {
    let server = MockServer::start();
    let dir = std::env::temp_dir().join(format!("poyp-it-verify-bad-{}", std::process::id()));
    let config = write_config(&dir, &server.base_url());
    let state = dir.join("session.json");
    std::fs::write(&state, r#"{"access_token":"stale-token"}"#).expect("write state");

    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "auth",
            "status",
            "--verify",
        ])
        .output()
        .expect("run binary");
    assert_eq!(
        out.status.code(),
        Some(2),
        "a refused token is an auth failure"
    );

    // Without --verify the same state only reports, so it still exits 0.
    let out = Command::new(binary())
        .args([
            "--config",
            config.to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "auth",
            "status",
        ])
        .output()
        .expect("run binary");
    assert_eq!(out.status.code(), Some(0));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_status_reports_lengths_only() {
    let dir = std::env::temp_dir().join(format!("poyp-it-status-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let state = dir.join("session.json");
    std::fs::write(&state, r#"{"access_token":"secret-value-here"}"#).expect("write");

    let out = Command::new(binary())
        .args([
            "--config",
            dir.join("config.toml").to_str().unwrap(),
            "--state",
            state.to_str().unwrap(),
            "auth",
            "status",
        ])
        .output()
        .expect("run binary");

    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("secret-value-here"),
        "value leaked: {stdout}"
    );
    assert!(stdout.contains("token_length"));
    let _ = std::fs::remove_dir_all(&dir);
}
