//! Session renewal against a local GoTrue-shaped mock.
//!
//! The mock issues access tokens, rotates refresh tokens, and counts requests
//! per path, so the tests can prove three things the real service does:
//! renewal happens before the request, the rotated token is persisted, and a
//! write is sent exactly once.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

const API_KEY: &str = "sb_publishable_placeholder-for-tests";

fn binary() -> PathBuf {
    // Cargo builds the binary for integration tests and exposes its path here,
    // which is reliable whether or not the binary lands beside the test exe.
    PathBuf::from(env!("CARGO_BIN_EXE_poyp"))
}

#[derive(Default)]
struct MockState {
    /// Currently valid refresh token.
    refresh_token: Mutex<Option<String>>,
    /// Currently valid access token.
    access_token: Mutex<Option<String>>,
    /// Refresh requests answered.
    refresh_calls: Mutex<u32>,
    /// Requests seen per (method, path).
    requests: Mutex<Vec<(String, String)>>,
    /// Whether the refresh grant should be refused.
    refuse_refresh: AtomicBool,
    /// Whether the token endpoint should reject a missing apikey header.
    require_api_key: AtomicBool,
    generation: Mutex<u32>,
}

impl MockState {
    fn count(&self, method: &str, path: &str) -> usize {
        self.requests
            .lock()
            .expect("requests")
            .iter()
            .filter(|(m, p)| m == method && p == path)
            .count()
    }

    fn issue_pair(&self, seed_from: Option<&str>) -> (String, String) {
        let mut generation = self.generation.lock().expect("generation");
        *generation += 1;
        let n = *generation;
        // Deterministic, obviously fake tokens; shape does not matter to the
        // client except that the access token is a JWT.
        let access = format!("access-token-{n}");
        let refresh = match seed_from {
            Some(previous) => format!("{previous}-r{n}"),
            None => format!("refresh-{n}"),
        };
        *self.access_token.lock().expect("access") = Some(access.clone());
        *self.refresh_token.lock().expect("refresh") = Some(refresh.clone());
        (access, refresh)
    }
}

struct Mock {
    port: u16,
    state: Arc<MockState>,
    stop: Arc<AtomicBool>,
}

impl Mock {
    fn start() -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let state = Arc::new(MockState::default());
        // Seed an initial session so a rejected token is distinguishable.
        state.issue_pair(None);
        let stop = Arc::new(AtomicBool::new(false));

        let state_thread = state.clone();
        let stop_thread = stop.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let state = state_thread.clone();
                thread::spawn(move || {
                    let _ = handle(stream, state);
                });
            }
        });

        Mock { port, state, stop }
    }

    fn api(&self) -> String {
        format!("http://127.0.0.1:{}/api", self.port)
    }

    fn auth(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn refresh_calls(&self) -> u32 {
        *self.state.refresh_calls.lock().expect("refresh calls")
    }

    fn install_expired_state(&self, dir: &Path) -> PathBuf {
        let state_path = dir.join("session.json");
        let refresh = self
            .state
            .refresh_token
            .lock()
            .expect("refresh")
            .clone()
            .expect("seed refresh");
        let body = format!(
            r#"{{"access_token":"expired-access-token","refresh_token":"{refresh}","expires_at":1000}}"#
        );
        std::fs::write(&state_path, body).expect("write state");
        state_path
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn handle(mut stream: TcpStream, state: Arc<MockState>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;

    let mut api_key: Option<String> = None;
    let mut auth: Option<String> = None;
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("apikey:") {
            api_key = Some(
                line.split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default(),
            );
        } else if lower.starts_with("authorization:") {
            auth = Some(
                line.split_once(':')
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_default(),
            );
        } else if lower.starts_with("content-length:") {
            content_length = line
                .split_once(':')
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        use std::io::Read;
        reader.read_exact(&mut body)?;
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("").to_string();

    state
        .requests
        .lock()
        .expect("requests")
        .push((method.clone(), path.clone()));

    let (status, payload) = if path == "/auth/v1/token" {
        if state.require_api_key.load(Ordering::SeqCst) && api_key.as_deref() != Some(API_KEY) {
            (
                401,
                r#"{"message":"No API key found in request"}"#.to_string(),
            )
        } else if state.refuse_refresh.load(Ordering::SeqCst) {
            (400, r#"{"code":400,"error_code":"validation_failed","msg":"Refresh token is not valid"}"#.to_string())
        } else {
            let sent = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| {
                    v.get("refresh_token")
                        .and_then(|r| r.as_str())
                        .map(str::to_string)
                });
            let current = state.refresh_token.lock().expect("refresh").clone();
            if sent.is_some() && sent == current {
                *state.refresh_calls.lock().expect("refresh calls") += 1;
                let (access, refresh) = state.issue_pair(current.as_deref());
                (
                    200,
                    format!(
                        r#"{{"access_token":"{access}","token_type":"bearer","expires_in":3600,"expires_at":{exp},"refresh_token":"{refresh}"}}"#,
                        exp = 4102444800i64,
                    ),
                )
            } else {
                (400, r#"{"code":400,"error_code":"validation_failed","msg":"Refresh token is not valid"}"#.to_string())
            }
        }
    } else if path == "/api/me/profile" {
        let current = state.access_token.lock().expect("access").clone();
        let presented = auth.as_deref().map(|a| a.trim_start_matches("Bearer "));
        if presented.is_some() && presented == current.as_deref() {
            (200, r#"{"profile":{"username":"mock"}}"#.to_string())
        } else {
            (
                401,
                r#"{"error":"Unauthorized","message":"Authentication required"}"#.to_string(),
            )
        }
    } else if path == "/api/me/balances" {
        let current = state.access_token.lock().expect("access").clone();
        let presented = auth.as_deref().map(|a| a.trim_start_matches("Bearer "));
        if presented.is_some() && presented == current.as_deref() {
            (
                200,
                r#"{"point":{"available":1,"locked":0},"coin":{"available":0,"locked":0}}"#
                    .to_string(),
            )
        } else {
            (
                401,
                r#"{"error":"Unauthorized","message":"Authentication required"}"#.to_string(),
            )
        }
    } else if path == "/api/trades/buy" || path == "/api/trades/sell" {
        let current = state.access_token.lock().expect("access").clone();
        let presented = auth.as_deref().map(|a| a.trim_start_matches("Bearer "));
        if presented.is_some() && presented == current.as_deref() {
            (200, r#"{"tradeId":"t1"}"#.to_string())
        } else {
            (
                401,
                r#"{"error":"Unauthorized","message":"Authentication required"}"#.to_string(),
            )
        }
    } else {
        (404, r#"{"error":"Route not found"}"#.to_string())
    };

    let response = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n{payload}",
        len = payload.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()?;
    Ok(())
}

fn write_config(dir: &Path, mock: &Mock) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "base_url = \"{}\"\nauth_url = \"{}\"\ntimeout_secs = 5\npublishable_key = \"{API_KEY}\"\n",
            mock.api(),
            mock.auth()
        ),
    )
    .expect("write config");
    config
}

fn run(config: &Path, state: &Path, args: &[&str]) -> std::process::Output {
    Command::new(binary())
        .arg("--config")
        .arg(config)
        .arg("--state")
        .arg(state)
        .args(args)
        .output()
        .expect("run binary")
}

fn read_state(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("state")).expect("state json")
}

#[test]
fn expired_token_is_renewed_before_the_read_and_the_rotation_is_persisted() {
    let mock = Mock::start();
    let dir = std::env::temp_dir().join(format!("poyp-refresh-1-{}", std::process::id()));
    let config = write_config(&dir, &mock);
    let state = mock.install_expired_state(&dir);
    let before = read_state(&state);

    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("mock"));

    // Exactly one refresh, and it happened before the profile read.
    assert_eq!(mock.refresh_calls(), 1);
    assert_eq!(mock.state.count("GET", "/api/me/profile"), 1);

    // The rotated refresh token replaced the old one, atomically.
    let after = read_state(&state);
    assert_ne!(after["refresh_token"], before["refresh_token"]);
    assert_ne!(after["access_token"], before["access_token"]);
    assert_eq!(after["refresh_count"], 1);
    assert!(after["expires_at"].as_i64().unwrap_or(0) > 4_000_000_000);

    // The old token must not be reused: a second command does not refresh.
    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        mock.refresh_calls(),
        1,
        "a valid session must not refresh again"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_valid_session_is_not_renewed() {
    let mock = Mock::start();
    let dir = std::env::temp_dir().join(format!("poyp-refresh-2-{}", std::process::id()));
    let config = write_config(&dir, &mock);
    let state = dir.join("session.json");
    let access = mock
        .state
        .access_token
        .lock()
        .expect("access")
        .clone()
        .expect("seed");
    let refresh = mock
        .state
        .refresh_token
        .lock()
        .expect("refresh")
        .clone()
        .expect("seed");
    std::fs::write(
        &state,
        format!(
            r#"{{"access_token":"{access}","refresh_token":"{refresh}","expires_at":4102444800}}"#
        ),
    )
    .expect("write state");

    let out = run(&config, &state, &["fetch", "fetchMeBalances"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(mock.refresh_calls(), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_write_is_renewed_first_and_sent_exactly_once() {
    let mock = Mock::start();
    let dir = std::env::temp_dir().join(format!("poyp-refresh-3-{}", std::process::id()));
    let config = write_config(&dir, &mock);
    let state = mock.install_expired_state(&dir);

    let body = r#"{"marketId":"m","positionIndex":0,"pointAmount":10}"#;
    let out = run(
        &config,
        &state,
        &[
            "write",
            "submitTradeBuy",
            "--param",
            "marketId=m",
            "--body",
            body,
            "--yes",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mock.refresh_calls(), 1);
    assert_eq!(
        mock.state.count("POST", "/api/trades/buy"),
        1,
        "the write must be sent exactly once"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_refresh_token_exits_2_and_sends_no_api_request() {
    let mock = Mock::start();
    let dir = std::env::temp_dir().join(format!("poyp-refresh-4-{}", std::process::id()));
    let config = write_config(&dir, &mock);
    let state = mock.install_expired_state(&dir);
    mock.state.refuse_refresh.store(true, Ordering::SeqCst);
    let before = read_state(&state);

    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a dead refresh token is an auth failure"
    );
    assert_eq!(
        mock.state.count("GET", "/api/me/profile"),
        0,
        "no API request may be sent without a usable session"
    );
    // The state file stays as it was so `auth status` can still report it.
    assert_eq!(read_state(&state)["refresh_token"], before["refresh_token"]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn auth_refresh_force_renews_and_skips_when_fresh() {
    let mock = Mock::start();
    let dir = std::env::temp_dir().join(format!("poyp-refresh-5-{}", std::process::id()));
    let config = write_config(&dir, &mock);
    let state = dir.join("session.json");
    let access = mock
        .state
        .access_token
        .lock()
        .expect("a")
        .clone()
        .expect("seed");
    let refresh = mock
        .state
        .refresh_token
        .lock()
        .expect("r")
        .clone()
        .expect("seed");
    std::fs::write(
        &state,
        format!(
            r#"{{"access_token":"{access}","refresh_token":"{refresh}","expires_at":4102444800}}"#
        ),
    )
    .expect("write state");

    // Fresh session: the command reports that it did nothing.
    let out = run(&config, &state, &["auth", "refresh"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(mock.refresh_calls(), 0);
    assert!(String::from_utf8_lossy(&out.stdout).contains("skipped_fresh"));

    // --force renews anyway.
    let out = run(&config, &state, &["auth", "refresh", "--force"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(mock.refresh_calls(), 1);
    assert!(read_state(&state)["refresh_token"]
        .as_str()
        .unwrap_or_default()
        .contains("-r"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_refresh_request_carries_the_publishable_key() {
    let mock = Mock::start();
    mock.state.require_api_key.store(true, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("poyp-refresh-6-{}", std::process::id()));
    let config = write_config(&dir, &mock);
    let state = mock.install_expired_state(&dir);

    let out = run(&config, &state, &["auth", "refresh", "--force"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mock.refresh_calls(), 1);

    // With a wrong key the auth service refuses, so this proves the header
    // was actually sent rather than that the server ignored it.
    std::fs::write(
        &config,
        format!(
            "base_url = \"{}\"\nauth_url = \"{}\"\npublishable_key = \"wrong\"\n",
            mock.api(),
            mock.auth()
        ),
    )
    .expect("rewrite config");
    let out = run(&config, &state, &["auth", "refresh", "--force"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(mock.refresh_calls(), 1, "a refused key must not renew");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_calls_also_renew_an_expired_session() {
    let mock = Mock::start();
    let dir = std::env::temp_dir().join(format!("poyp-refresh-7-{}", std::process::id()));
    let config = write_config(&dir, &mock);
    let state = mock.install_expired_state(&dir);

    let mut child = Command::new(binary())
        .arg("--config")
        .arg(&config)
        .arg("--state")
        .arg(&state)
        .arg("mcp")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("spawn mcp");

    {
        let mut stdin = child.stdin.take().expect("stdin");
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"fetchMeProfile","arguments":{{}}}}}}"#
        )
        .expect("write");
        stdin.flush().expect("flush");
    }

    let stdout = child.stdout.take().expect("stdout");
    let reader = BufReader::new(stdout);
    let mut seen = String::new();
    for line in reader.lines() {
        let line = line.expect("line");
        seen.push_str(&line);
        if line.contains("\"id\":1") {
            break;
        }
    }
    let _ = child.wait();

    assert!(seen.contains("\"isError\":false"), "response: {seen}");
    // One renewal serves both the background tick and the tool call: whichever
    // runs first stores the pair, and the other finds it current. Two grants
    // would mean the lock or the freshness check let a race through.
    assert!(
        mock.refresh_calls() >= 1,
        "the expired session must be renewed"
    );
    assert!(
        mock.refresh_calls() <= 1,
        "only one grant may be spent, saw {}",
        mock.refresh_calls()
    );
    let _ = std::fs::remove_dir_all(&dir);
}
