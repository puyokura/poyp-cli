//! Rotation safety: the cases the issue reported.
//!
//! Each test drives the real binary against a loopback auth mock that models
//! GoTrue's behaviour: the refresh token is single-use, and reusing a consumed
//! one answers `400 Invalid Refresh Token: Already Used`.
//!
//! The mock scores four things per run:
//!
//! * how many `grant_type=refresh_token` requests it received,
//! * whether the client persisted the rotated token,
//! * whether the client sent the old token again after an ambiguous failure,
//! * whether the session stayed usable afterwards.
//!
//! The exercises are deliberately adversarial: they try to make the client
//! burn a token, not just to confirm the happy path.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const API_KEY: &str = "sb_publishable_placeholder-for-tests";
/// Far-future expiry, so a freshly issued token never looks due.
const FAR_FUTURE: i64 = 4_102_444_800;

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_poyp"))
}

/// How the mock should answer the *next* refresh request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Rotate and answer normally.
    Normal,
    /// Consume the token server-side, then close without answering: the
    /// client cannot tell whether the rotation happened.
    DropAfterConsume,
    /// Refuse before consuming: the token stays valid server-side.
    Refuse,
}

struct Auth {
    /// The exact token the server will accept right now.
    current: Mutex<String>,
    /// Tokens already consumed. A second use of any of these is "Already Used".
    used: Mutex<Vec<String>>,
    access: Mutex<String>,
    generation: AtomicUsize,
    /// Number of accepted renewals.
    renewals: AtomicUsize,
    /// Number of attempts with a token that was already used.
    reuse_attempts: AtomicUsize,
    mode: Mutex<Mode>,
    require_api_key: AtomicBool,
}

impl Auth {
    fn new() -> Auth {
        Auth {
            current: Mutex::new("refresh-0".into()),
            used: Mutex::new(Vec::new()),
            access: Mutex::new("access-0".into()),
            generation: AtomicUsize::new(0),
            renewals: AtomicUsize::new(0),
            reuse_attempts: AtomicUsize::new(0),
            mode: Mutex::new(Mode::Normal),
            require_api_key: AtomicBool::new(false),
        }
    }

    fn set_mode(&self, mode: Mode) {
        *self.mode.lock().expect("mode") = mode;
    }

    fn current_refresh(&self) -> String {
        self.current.lock().expect("current").clone()
    }

    fn current_access(&self) -> String {
        self.access.lock().expect("access").clone()
    }

    fn renewals(&self) -> usize {
        self.renewals.load(Ordering::SeqCst)
    }

    fn reuse_attempts(&self) -> usize {
        self.reuse_attempts.load(Ordering::SeqCst)
    }
}

struct Mock {
    port: u16,
    auth: Arc<Auth>,
    stop: Arc<AtomicBool>,
}

impl Mock {
    fn start() -> Mock {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let auth = Arc::new(Auth::new());
        let stop = Arc::new(AtomicBool::new(false));

        let auth_thread = auth.clone();
        let stop_thread = stop.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_thread.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let auth = auth_thread.clone();
                thread::spawn(move || {
                    let _ = handle(stream, auth);
                });
            }
        });

        Mock { port, auth, stop }
    }

    fn api(&self) -> String {
        format!("http://127.0.0.1:{}/api", self.port)
    }

    fn auth_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn handle(mut stream: TcpStream, auth: Arc<Auth>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line)?;

    let mut api_key = None::<String>;
    let mut bearer = None::<String>;
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("apikey:") {
            api_key = line.split_once(':').map(|(_, v)| v.trim().to_string());
        } else if lower.starts_with("authorization:") {
            bearer = line.split_once(':').map(|(_, v)| v.trim().to_string());
        } else if lower.starts_with("content-length:") {
            content_length = line
                .split_once(':')
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let mut parts = request_line.split_whitespace();
    let _method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("").to_string();

    if path == "/auth/v1/token" {
        if auth.require_api_key.load(Ordering::SeqCst) && api_key.as_deref() != Some(API_KEY) {
            return reply(
                &mut stream,
                401,
                r#"{"message":"No API key found in request"}"#,
            );
        }

        let sent = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| {
                v.get("refresh_token")
                    .and_then(|r| r.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_default();

        let mode = *auth.mode.lock().expect("mode");
        if mode == Mode::Refuse {
            return reply(
                &mut stream,
                400,
                r#"{"code":400,"error_code":"validation_failed","msg":"Refresh token is not valid"}"#,
            );
        }

        let current = auth.current.lock().expect("current").clone();
        if sent != current {
            // Reusing a consumed token: this is what burns the session.
            let used = auth.used.lock().expect("used");
            let already = used.iter().any(|t| t == &sent);
            drop(used);
            if already {
                auth.reuse_attempts.fetch_add(1, Ordering::SeqCst);
                return reply(
                    &mut stream,
                    400,
                    r#"{"code":400,"error_code":"refresh_token_already_used","msg":"Invalid Refresh Token: Already Used"}"#,
                );
            }
            auth.reuse_attempts.fetch_add(1, Ordering::SeqCst);
            return reply(
                &mut stream,
                400,
                r#"{"code":400,"error_code":"validation_failed","msg":"Refresh token is not valid"}"#,
            );
        }

        // Accepted: consume the sent token and mint the next pair.
        let n = auth.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let next_refresh = format!("refresh-{n}");
        let next_access = format!("access-{n}");
        auth.used.lock().expect("used").push(current);
        *auth.current.lock().expect("current") = next_refresh.clone();
        *auth.access.lock().expect("access") = next_access.clone();
        auth.renewals.fetch_add(1, Ordering::SeqCst);

        if mode == Mode::DropAfterConsume {
            // The rotation happened; the answer never arrives. Close the
            // socket without writing a response so the client sees a dropped
            // connection, not an HTTP error.
            drop(stream);
            return Ok(());
        }

        let payload = format!(
            r#"{{"access_token":"{next_access}","token_type":"bearer","expires_in":3600,"expires_at":{FAR_FUTURE},"refresh_token":"{next_refresh}"}}"#
        );
        return reply(&mut stream, 200, &payload);
    }

    if path.starts_with("/api/") {
        let expected = auth.current_access();
        let presented = bearer
            .as_deref()
            .map(|b| b.trim_start_matches("Bearer ").to_string())
            .unwrap_or_default();
        if presented != expected {
            return reply(
                &mut stream,
                401,
                r#"{"error":"Unauthorized","message":"Authentication required"}"#,
            );
        }
        let payload = match path.as_str() {
            "/api/me/profile" => r#"{"profile":{"username":"mock"}}"#.to_string(),
            "/api/me/balances" => {
                r#"{"point":{"available":1,"locked":0},"coin":{"available":0,"locked":0}}"#
                    .to_string()
            }
            "/api/trades/buy" => r#"{"tradeId":"t1"}"#.to_string(),
            _ => return reply(&mut stream, 404, r#"{"error":"Route not found"}"#),
        };
        return reply(&mut stream, 200, &payload);
    }

    reply(&mut stream, 404, r#"{"error":"Route not found"}"#)
}

fn reply(stream: &mut TcpStream, status: u16, payload: &str) -> std::io::Result<()> {
    let response = format!(
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(response.as_bytes())?;
    stream.flush()
}

fn write_config(dir: &Path, mock: &Mock) -> PathBuf {
    std::fs::create_dir_all(dir).expect("mkdir");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "base_url = \"{}\"\nauth_url = \"{}\"\ntimeout_secs = 5\npublishable_key = \"{API_KEY}\"\n",
            mock.api(),
            mock.auth_url()
        ),
    )
    .expect("write config");
    config
}

/// A state file whose access token is expired but whose refresh token is the
/// one the mock currently accepts.
fn expired_state(dir: &Path, mock: &Mock) -> PathBuf {
    let state = dir.join("session.json");
    let refresh = mock.auth.current_refresh();
    let body = format!(
        r#"{{"access_token":"expired","refresh_token":"{refresh}","expires_at":1000,"refresh_count":0}}"#
    );
    std::fs::write(&state, body).expect("write state");
    state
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

fn state_json(path: &Path) -> serde_json::Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("state")).expect("json")
}

fn unique_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("poyp-issue1-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

// 1. The rotated pair is on disk before anything else happens, and the old
//    token is never sent twice.
#[test]
fn rotation_is_persisted_before_the_call_and_the_old_token_is_not_reused() {
    let mock = Mock::start();
    let dir = unique_dir("persist");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);
    let original = state_json(&state)["refresh_token"].clone();

    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mock.auth.renewals(), 1, "exactly one grant");
    assert_eq!(
        mock.auth.reuse_attempts(),
        0,
        "the old token is never resent"
    );

    // The next pair is stored, and the file names no longer holds the old one.
    let after = state_json(&state);
    assert_ne!(after["refresh_token"], original);
    assert_eq!(after["refresh_token"], mock.auth.current_refresh());
    assert_eq!(after["access_token"], mock.auth.current_access());
    assert!(
        after["refresh_intent"].is_null(),
        "a resolved renewal leaves no intent"
    );

    // A later command reuses the stored pair without another grant.
    let out = run(&config, &state, &["fetch", "fetchMeBalances"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(mock.auth.renewals(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

// 2. Two processes racing must produce one grant, not two.
#[test]
fn concurrent_renewals_are_serialised() {
    let mock = Mock::start();
    let dir = unique_dir("race");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);

    let mut children = Vec::new();
    for _ in 0..4 {
        let child = Command::new(binary())
            .arg("--config")
            .arg(&config)
            .arg("--state")
            .arg(&state)
            .args(["fetch", "fetchMeProfile"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        children.push(child);
    }
    let mut codes = Vec::new();
    for child in children {
        let out = child.wait_with_output().expect("wait");
        codes.push(out.status.code().unwrap_or(-1));
    }

    // At most one grant. A process that waited found the session already
    // renewed; one that gave up exits 3 (not sent) rather than sending.
    assert!(
        mock.auth.renewals() <= 1,
        "the lock must allow at most one grant, saw {}",
        mock.auth.renewals()
    );
    assert_eq!(
        mock.auth.reuse_attempts(),
        0,
        "no racer reused a consumed token"
    );
    assert!(
        codes.contains(&0),
        "at least one racer must succeed: {codes:?}"
    );
    assert!(
        codes.iter().all(|c| *c == 0 || *c == 3),
        "losers stop unsent (3), never burn the session: {codes:?}"
    );

    // The session still works afterwards.
    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(out.status.code(), Some(0));

    let _ = std::fs::remove_dir_all(&dir);
}

// 3. A dropped response consumes the token server-side. The next command must
//    refuse to resend it, and the report must say why.
#[test]
fn a_dropped_response_stops_before_resending_the_old_token() {
    let mock = Mock::start();
    let dir = unique_dir("dropped");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);
    mock.auth.set_mode(Mode::DropAfterConsume);

    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    // The response never arrived, so the outcome is ambiguous.
    assert_eq!(
        out.status.code(),
        Some(4),
        "an unanswered write-class request is unknown: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(mock.auth.renewals(), 1, "the grant did arrive");
    assert_eq!(mock.auth.reuse_attempts(), 0);

    // The intent survives, because the token may have been consumed.
    let after = state_json(&state);
    assert!(
        !after["refresh_intent"].is_null(),
        "an unanswered renewal leaves the intent behind"
    );

    // Now the important part: a second command must not send that token again.
    mock.auth.set_mode(Mode::Normal);
    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "the guard stops unsent: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("never received a response") || stderr.contains("may already be consumed"),
        "the refusal must explain the ambiguity, got: {stderr}"
    );
    assert_eq!(
        mock.auth.reuse_attempts(),
        0,
        "the guard must not resend the possibly-consumed token"
    );
    assert_eq!(mock.auth.renewals(), 1, "no second grant");

    let _ = std::fs::remove_dir_all(&dir);
}

// 4. --force is the deliberate override, and it is the only way past the guard.
#[test]
fn force_resends_once_and_moves_the_session_forward() {
    let mock = Mock::start();
    let dir = unique_dir("force");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);
    mock.auth.set_mode(Mode::DropAfterConsume);

    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(out.status.code(), Some(4));
    let consumed = state_json(&state)["refresh_token"].clone();

    // The operator decides the token is dead and asks for one more attempt.
    // The mock still holds that token as used, so this attempt must be refused.
    mock.auth.set_mode(Mode::Normal);
    let out = run(&config, &state, &["auth", "refresh", "--force"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "a refused token is an auth failure: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        mock.auth.reuse_attempts(),
        1,
        "--force does send the old token once"
    );
    let after = state_json(&state);
    assert!(
        after["refresh_intent"].is_null(),
        "a definitive refusal clears the intent"
    );
    assert_eq!(after["refresh_token"], consumed, "the token is left as-is");
    assert!(
        !after["refresh_refused_at"].is_null(),
        "the refusal is recorded"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 5. A refusal (not a drop) must not be mistaken for ambiguity, and must not
//    block a later import from replacing the session.
#[test]
fn a_definitive_refusal_clears_the_intent() {
    let mock = Mock::start();
    let dir = unique_dir("refused");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);
    mock.auth.set_mode(Mode::Refuse);

    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(out.status.code(), Some(2), "a refused token is auth");
    let after = state_json(&state);
    assert!(after["refresh_intent"].is_null());
    assert!(!after["refresh_refused_at"].is_null());

    // A refused token never reaches the API, so the read is not attempted.
    assert_eq!(
        mock.auth.renewals(),
        0,
        "a refusal consumes nothing, so the server never minted a pair"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 6. A connect-phase failure means the grant never left, so the next attempt
//    must be allowed: the guard keys on "maybe sent", not "tried".
#[test]
fn an_unsent_grant_does_not_block_the_next_attempt() {
    // A closed port makes the connect fail before any bytes are written.
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    };
    let dir = unique_dir("unsent");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!("base_url = \"{dead}/api\"\nauth_url = \"{dead}\"\ntimeout_secs = 3\npublishable_key = \"{API_KEY}\"\n"),
    )
    .expect("config");
    let state = dir.join("session.json");
    std::fs::write(
        &state,
        r#"{"access_token":"expired","refresh_token":"refresh-0","expires_at":1000,"refresh_count":0}"#,
    )
    .expect("state");

    let out = run(&config, &state, &["fetch", "fetchMeProfile"]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "unreachable host is 'not sent': stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = state_json(&state);
    assert!(
        after["refresh_intent"].is_null(),
        "an unsent grant cannot have consumed the token"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 6b. A missing publishable key is a local fault, not a refused credential.
//     It must not mark the token refused, because that would stop every later
//     attempt and recreate the dead end the issue reports.
#[test]
fn a_missing_key_is_a_configuration_error_not_a_refusal() {
    let dir = unique_dir("nokey");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let config = dir.join("config.toml");
    // Valid hosts, no publishable_key.
    std::fs::write(
        &config,
        format!(
            "base_url = \"{}/api\"\nauth_url = \"{}\"\ntimeout_secs = 3\n",
            "http://127.0.0.1:9", "http://127.0.0.1:9"
        ),
    )
    .expect("config");
    let state = dir.join("session.json");
    std::fs::write(
        &state,
        r#"{"access_token":"expired","refresh_token":"r1","expires_at":1000,"refresh_count":0}"#,
    )
    .expect("state");

    let out = run(&config, &state, &["auth", "refresh", "--force"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "a local fault is a usage error, not an auth failure: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = state_json(&state);
    assert!(
        after["refresh_intent"].is_null(),
        "an unsendable request must not leave an intent"
    );
    assert!(
        after["refresh_refused_at"].is_null(),
        "a local fault must not be recorded as a refusal"
    );
    assert_eq!(after["refresh_token"], "r1", "the token is untouched");

    let _ = std::fs::remove_dir_all(&dir);
}

// 6c. The same rule for a connect failure: nothing was sent, so the next
//     attempt must be allowed and no refusal may be recorded.
#[test]
fn a_connect_failure_leaves_the_session_retryable() {
    let dir = unique_dir("connect");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        drop(listener);
        format!("http://127.0.0.1:{port}")
    };
    let config = dir.join("config.toml");
    std::fs::write(
        &config,
        format!("base_url = \"{dead}/api\"\nauth_url = \"{dead}\"\ntimeout_secs = 3\npublishable_key = \"{API_KEY}\"\n"),
    )
    .expect("config");
    let state = dir.join("session.json");
    std::fs::write(
        &state,
        r#"{"access_token":"expired","refresh_token":"r1","expires_at":1000,"refresh_count":0}"#,
    )
    .expect("state");

    let out = run(&config, &state, &["auth", "refresh", "--force"]);
    assert_eq!(out.status.code(), Some(3), "connect failure is not sent");
    let after = state_json(&state);
    assert!(after["refresh_intent"].is_null());
    assert!(after["refresh_refused_at"].is_null());

    // A second attempt must be allowed rather than blocked as ambiguous.
    let out = run(&config, &state, &["auth", "refresh", "--force"]);
    assert_eq!(
        out.status.code(),
        Some(3),
        "the guard must not turn a connect failure into a dead end"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 7. The relayed contract: the collateral damage the issue describes. A
//    refused token must be reported by `auth status` without a value leak.
#[test]
fn status_reports_ambiguity_and_refusal_without_values() {
    let mock = Mock::start();
    let dir = unique_dir("status");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);

    // Plant an unresolved intent, as a killed process would.
    let refresh = mock.auth.current_refresh();
    std::fs::write(
        &state,
        format!(
            r#"{{"access_token":"expired","refresh_token":"{refresh}","expires_at":1000,"refresh_count":0,"refresh_intent":{{"started_at":1,"refresh_count_before":0}}}}"#
        ),
    )
    .expect("state");

    let out = run(&config, &state, &["auth", "status"]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(json["refresh_unresolved"], serde_json::json!(true));
    assert_eq!(json["renewal_due"], serde_json::json!(true));
    assert!(
        !stdout.contains(&refresh),
        "auth status must never print the token value"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// 7b. Continuous operation: many expiry/renewal cycles in a row must keep the
//     session alive with no manual re-import. This compresses the "days of use"
//     requirement into one measurement: every cycle forces the access token to
//     look expired, then a normal read has to succeed through a fresh rotation.
#[test]
fn the_session_survives_many_renewal_cycles_without_reimport() {
    let mock = Mock::start();
    let dir = unique_dir("soak");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);

    const CYCLES: usize = 25;
    for cycle in 0..CYCLES {
        // Force the stored access token to look expired, exactly as time does.
        let mut current = state_json(&state);
        current["expires_at"] = serde_json::json!(1_000);
        std::fs::write(
            &state,
            serde_json::to_string_pretty(&current).expect("serialize"),
        )
        .expect("write state");

        let out = run(&config, &state, &["fetch", "fetchMeBalances"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "cycle {cycle} failed: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Each cycle spends exactly one grant and never reuses a used token.
        assert_eq!(
            mock.auth.renewals(),
            cycle + 1,
            "cycle {cycle} must spend exactly one grant"
        );
        assert_eq!(
            mock.auth.reuse_attempts(),
            0,
            "cycle {cycle} reused a token"
        );

        let after = state_json(&state);
        assert_eq!(after["refresh_token"], mock.auth.current_refresh());
        assert!(after["refresh_intent"].is_null());
        assert_eq!(
            after["refresh_count"].as_u64().unwrap_or(0),
            (cycle as u64) + 1
        );
    }

    // Nothing needed a human: no import, no --force, no re-login.
    assert_eq!(mock.auth.renewals(), CYCLES);
    let _ = std::fs::remove_dir_all(&dir);
}

// 8. A long-running MCP server renews on its own while idle.
#[test]
fn the_mcp_server_renews_in_the_background_while_idle() {
    let mock = Mock::start();
    let dir = unique_dir("mcpbg");
    let config = write_config(&dir, &mock);
    let state = expired_state(&dir, &mock);

    let mut child = Command::new(binary())
        .arg("--config")
        .arg(&config)
        .arg("--state")
        .arg(&state)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp");

    // Do nothing at all: no tool call, no request. Only the background tick
    // can renew the session, and it must.
    let deadline = Instant::now() + Duration::from_secs(40);
    let mut renewed = false;
    while Instant::now() < deadline {
        if mock.auth.renewals() >= 1 {
            renewed = true;
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }

    let _ = child.kill();
    let out = child.wait_with_output().expect("wait");

    assert!(
        renewed,
        "the idle server must renew on its own; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let after = state_json(&state);
    assert_eq!(after["refresh_token"], mock.auth.current_refresh());
    assert!(after["refresh_intent"].is_null());

    let _ = std::fs::remove_dir_all(&dir);
}
