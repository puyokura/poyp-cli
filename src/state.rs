//! Persistent auth state.
//!
//! Only the fields needed to replay a session are stored. Values never leave
//! this type except onto the wire; the CLI reports presence and length only.

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::write_atomic;
use crate::error::{AppError, AppResult};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct State {
    /// Bearer token for the application API.
    pub access_token: String,
    /// Refresh token for the auth service, when the caller supplied one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    /// Unix seconds at which the access token stops being usable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    /// Unix seconds at which the token was imported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_at: Option<i64>,
    /// Non-secret hint so `auth status` can say which account shape was stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_kind: Option<String>,
    /// Unix seconds of the last successful refresh, for a status readout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refreshed_at: Option<i64>,
    /// How many times this state has been refreshed, for a status readout.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_count: Option<u32>,
    /// Write-ahead record of a renewal that is in flight or was left ambiguous.
    /// Present until a response (or a refusal) resolves it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_intent: Option<RefreshIntent>,
    /// Unix seconds of the last refresh the service refused. A refused token
    /// is dead, so later commands stop resending it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_refused_at: Option<i64>,
}

/// What was true when a renewal request left this host.
///
/// The auth service rotates the refresh token on use, so a request whose
/// response never arrives leaves the host unable to tell whether the token
/// still works. `refresh_count_before` is the identity of the token that was
/// sent: only a successful renewal bumps the count, so an unchanged count
/// means the stored token is still the one that may have been consumed.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefreshIntent {
    /// Unix seconds at which the request was written ahead.
    pub started_at: i64,
    /// `refresh_count` as it stood before the request was sent.
    pub refresh_count_before: u32,
}

impl State {
    pub fn is_empty(&self) -> bool {
        self.access_token.is_empty()
    }

    pub fn load(path: &Path) -> AppResult<State> {
        match fs::read_to_string(path) {
            Ok(text) => {
                if text.trim().is_empty() {
                    return Ok(State::default());
                }
                serde_json::from_str(&text)
                    .map_err(|e| AppError::usage(format!("cannot parse {}: {e}", path.display())))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(AppError::usage(format!(
                "cannot read {}: {e}",
                path.display()
            ))),
        }
    }

    pub fn save(&self, path: &Path) -> AppResult<()> {
        let text = serde_json::to_string_pretty(self)
            .map_err(|e| AppError::usage(format!("cannot serialize state: {e}")))?;
        write_atomic(path, text.as_bytes(), true)
    }

    pub fn remove(path: &Path) -> AppResult<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(AppError::usage(format!(
                "cannot remove {}: {e}",
                path.display()
            ))),
        }
    }

    /// Seconds until expiry, when known.
    pub fn seconds_left(&self, now: i64) -> Option<i64> {
        self.expires_at.map(|e| e - now)
    }

    /// True when a renewal was sent but never resolved: the response was lost,
    /// or the process died between sending and saving.
    pub fn has_unresolved_refresh(&self) -> bool {
        self.refresh_intent.is_some()
    }
}

/// Current unix time in seconds.
pub fn now_secs() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Parse an ISO-8601 instant (`2026-11-27T15:49:45.720Z`) into unix seconds.
/// Returns `None` when the shape is not one we can read; expiry is then
/// treated as unknown rather than guessed.
pub fn parse_iso8601_utc(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    let year: i32 = text.get(0..4)?.parse().ok()?;
    let month: u32 = text.get(5..7)?.parse().ok()?;
    let day: u32 = text.get(8..10)?.parse().ok()?;
    let hour: i64 = text.get(11..13)?.parse().ok()?;
    let minute: i64 = text.get(14..16)?.parse().ok()?;
    let second: i64 = text.get(17..19)?.parse().ok()?;

    // Days since 1970-01-01 (proleptic Gregorian).
    let mut y = year as i64;
    let m = month as i64;
    let d = day as i64;
    y -= if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;

    Some(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_iso_instant() {
        let s = parse_iso8601_utc("2026-11-27T15:49:45.720Z").expect("parse");
        // 2026-11-27T15:49:45Z == 1795794585
        assert_eq!(s, 1795794585);
    }

    #[test]
    fn rejects_short_input() {
        assert!(parse_iso8601_utc("2026-11").is_none());
        assert!(parse_iso8601_utc("not a date").is_none());
    }

    #[test]
    fn roundtrip_state() {
        let state = State {
            access_token: "x".into(),
            refresh_token: Some("r".into()),
            expires_at: Some(123),
            imported_at: Some(1),
            token_kind: Some("jwt".into()),
            refreshed_at: Some(2),
            refresh_count: Some(1),
            refresh_intent: None,
            refresh_refused_at: None,
        };
        let text = serde_json::to_string(&state).unwrap();
        let back: State = serde_json::from_str(&text).unwrap();
        assert_eq!(back.access_token, "x");
    }
}
