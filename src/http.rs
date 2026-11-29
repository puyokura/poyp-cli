//! HTTP transport: one request, explicit timeout, no automatic retry.
//!
//! The app's own client retries idempotent failures (GET plus two backoff
//! delays) but never replays a POST, and it surfaces 401 as a distinct
//! "authentication required" error. This module mirrors that split:
//!
//! * `RequestClass::Read`  — safe to repeat; a transport failure is `NotSent`.
//! * `RequestClass::Write` — never repeated here; a transport failure after
//!   connect is `Unknown`, before connect is `NotSent`.

use std::io::Read;
use std::time::Duration;

use serde_json::Value;
use ureq::{Agent, AgentBuilder};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestClass {
    Read,
    Write,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: String,
    /// Number of attempts made (always 1 for writes).
    pub attempts: u32,
}

impl Response {
    pub fn json(&self) -> AppResult<Value> {
        if self.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&self.body).map_err(|e| {
            AppError::api(format!(
                "response is not JSON (status {}): {e}",
                self.status
            ))
        })
    }
}

#[derive(Debug, Clone)]
pub struct Transport {
    agent: Agent,
    timeout: Duration,
    pub client_info: String,
}

/// Everything the wire needs to know about an outgoing call.
#[derive(Debug, Clone, Default)]
pub struct Call {
    pub method: String,
    pub url: String,
    pub body: Option<Value>,
    pub bearer: Option<String>,
    /// Public publishable key required by the auth service on every call.
    pub api_key: Option<String>,
}

impl Transport {
    pub fn new(timeout_secs: u64, client_info: String) -> Self {
        let agent: Agent = AgentBuilder::new()
            .timeout_connect(Duration::from_secs(15))
            .build();
        Self {
            agent,
            timeout: Duration::from_secs(timeout_secs.clamp(1, 600)),
            client_info,
        }
    }

    /// Send exactly one request. The caller decides whether a failure is
    /// retryable; this function never retries.
    pub fn send(&self, call: &Call) -> AppResult<Response> {
        let mut req = self.agent.request(&call.method, &call.url);
        req = req.set("Accept", "application/json");
        req = req.set("x-client-info", &self.client_info);
        req = req.timeout(self.timeout);
        if let Some(token) = call.bearer.as_deref() {
            req = req.set("Authorization", &format!("Bearer {token}"));
        }
        if let Some(key) = call.api_key.as_deref() {
            req = req.set("apikey", key);
        }
        if call.body.is_some() {
            req = req.set("Content-Type", "application/json; charset=utf-8");
        }

        let outcome = if let Some(body) = call.body.as_ref() {
            let text = serde_json::to_string(body)
                .map_err(|e| AppError::usage(format!("cannot serialize body: {e}")))?;
            req.send_string(&text)
        } else {
            req.call()
        };

        match outcome {
            Ok(resp) => read_response(resp),
            Err(ureq::Error::Status(_code, resp)) => read_response(resp),
            Err(ureq::Error::Transport(t)) => Err(transport_failure(call, t)),
        }
    }
}

fn read_response(resp: ureq::Response) -> AppResult<Response> {
    let status = resp.status();
    let content_type = resp.header("content-type").map(|s| s.to_string());
    let mut buf = Vec::new();
    resp.into_reader()
        .take(8 * 1024 * 1024)
        .read_to_end(&mut buf)
        .map_err(|e| AppError::api(format!("cannot read response body: {e}")))?;
    let body = String::from_utf8_lossy(&buf).into_owned();
    Ok(Response {
        status,
        content_type,
        body,
        attempts: 1,
    })
}

/// Distinguish "never sent" from "may have been sent".
///
/// ureq reports a connect-phase failure through `Transport`. When the failure
/// is a connect/TLS establishment error the request bytes never left the
/// process, so any method is safely retryable. Any other transport error
/// (reset mid-flight, timeout while waiting for the response) is ambiguous for
/// a write.
fn transport_failure(call: &Call, err: ureq::Transport) -> AppError {
    classify_transport(&call.method, &call.url, &err.to_string())
}

/// Pure classification of a transport failure into "never sent" or "unknown".
///
/// A connect-phase failure means the request bytes never left the process, so
/// every method is safely retryable. Any later failure is only ambiguous for a
/// write; a read can be repeated without consequences.
fn classify_transport(method: &str, url: &str, text: &str) -> AppError {
    let phase_connect = [
        "Connection Failed",
        "dns",
        "Dns",
        "TLS",
        "tls",
        "resolve",
        "Connect error",
    ]
    .iter()
    .any(|needle| text.contains(needle));

    if phase_connect {
        return AppError::not_sent(format!(
            "{method} {url} was not sent (connect phase): {text}"
        ));
    }
    if method.eq_ignore_ascii_case("GET") {
        return AppError::not_sent(format!(
            "{method} {url} failed in transit (safe to retry, read-only): {text}"
        ));
    }
    AppError::unknown(format!(
        "{method} {url} may have reached the server; outcome unknown: {text}"
    ))
}

/// Build a query string from ordered pairs, percent-encoding values.
pub fn query(pairs: &[(&str, String)]) -> String {
    if pairs.is_empty() {
        return String::new();
    }
    let mut out = String::from("?");
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(&encode(k));
        out.push('=');
        out.push_str(&encode(v));
    }
    out
}

/// Percent-encode a single path segment or query value (RFC 3986 unreserved
/// set stays literal).
pub fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_keeps_unreserved_and_escapes_slash() {
        assert_eq!(encode("a/b c"), "a%2Fb%20c");
        assert_eq!(encode("d1-2_3.4~5"), "d1-2_3.4~5");
    }

    #[test]
    fn query_preserves_order() {
        let q = query(&[("a", "1".into()), ("b", "2".into())]);
        assert_eq!(q, "?a=1&b=2");
    }

    #[test]
    fn empty_query_is_empty() {
        assert_eq!(query(&[]), "");
    }

    #[test]
    fn connect_phase_failure_is_retryable_for_any_method() {
        let e = classify_transport(
            "POST",
            "https://x/api/trades/buy",
            "Connection Failed: Connect error: refused",
        );
        assert_eq!(e.exit, crate::error::Exit::NotSent);
    }

    #[test]
    fn mid_flight_failure_is_unknown_for_writes() {
        let e = classify_transport("POST", "https://x/api/trades/buy", "EOF during read");
        assert_eq!(e.exit, crate::error::Exit::Unknown);
        assert!(e.message.contains("outcome unknown"));
    }

    #[test]
    fn mid_flight_failure_stays_retryable_for_reads() {
        let e = classify_transport("GET", "https://x/api/markets", "EOF during read");
        assert_eq!(e.exit, crate::error::Exit::NotSent);
    }
}
