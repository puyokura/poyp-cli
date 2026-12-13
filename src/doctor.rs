//! `doctor`: configuration, state-file and reachability diagnostics.
//!
//! Every line is a measurement. The three reachability probes are:
//!
//! 1. an unauthenticated GET against a known-public route (must be 2xx),
//! 2. an unauthenticated GET against a known-protected route (must be 401/403),
//! 3. when a session exists, the same protected route with the session bearer
//!    (2xx means the stored token is live).
//!
//! Nothing here retries or hides a failure: each check reports its own status.

use serde_json::{json, Value};

use crate::client::Client;
use crate::error::AppResult;
use crate::http::Call;
use crate::state::now_secs;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Ok,
    Warn,
    Fail,
}

impl Level {
    fn as_str(&self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Warn => "warn",
            Level::Fail => "fail",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Check {
    pub name: &'static str,
    pub level: Level,
    pub detail: String,
    /// Observed HTTP status when the check made a request.
    pub status: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub checks: Vec<Check>,
    /// True when any check is Fail.
    pub failed: bool,
    pub base_url: String,
    pub auth_url: String,
    pub config_path: String,
    pub state_path: String,
}

impl Report {
    pub fn to_json(&self) -> Value {
        json!({
            "ok": !self.failed,
            "base_url": self.base_url,
            "auth_url": self.auth_url,
            "config_path": self.config_path,
            "state_path": self.state_path,
            "checks": self
                .checks
                .iter()
                .map(|c| json!({
                    "name": c.name,
                    "level": c.level.as_str(),
                    "detail": c.detail,
                    "status": c.status,
                }))
                .collect::<Vec<_>>(),
        })
    }

    pub fn table(&self) -> crate::table::Table {
        let mut t = crate::table::Table::new(vec![
            "check".into(),
            "level".into(),
            "http".into(),
            "detail".into(),
        ]);
        for c in &self.checks {
            t.push(vec![
                c.name.to_string(),
                c.level.as_str().to_string(),
                c.status
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".into()),
                c.detail.clone(),
            ]);
        }
        t
    }
}

pub fn run(client: &Client) -> AppResult<Report> {
    let mut checks = Vec::new();

    checks.push(Check {
        name: "config_file",
        level: Level::Ok,
        detail: format!("{}", client.config.config_path.display()),
        status: None,
    });

    match std::fs::metadata(&client.config.config_path) {
        Ok(meta) => checks.push(Check {
            name: "config_exists",
            level: Level::Ok,
            detail: format!("{} bytes", meta.len()),
            status: None,
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => checks.push(Check {
            name: "config_exists",
            level: Level::Warn,
            detail: "absent; defaults are in use".into(),
            status: None,
        }),
        Err(e) => checks.push(Check {
            name: "config_exists",
            level: Level::Fail,
            detail: format!("unreadable: {e}"),
            status: None,
        }),
    }

    // A missing auth key makes renewal impossible, and the failure otherwise
    // only shows up as an unexplained 401 on an expired session.
    checks.push(Check {
        name: "publishable_key",
        level: if client.config.publishable_key.trim().is_empty() {
            Level::Warn
        } else {
            Level::Ok
        },
        detail: if client.config.publishable_key.trim().is_empty() {
            "absent; session renewal cannot run (set publishable_key or POYP_PUBLISHABLE_KEY)"
                .into()
        } else {
            format!("configured ({} chars)", client.config.publishable_key.len())
        },
        status: None,
    });

    // Which proxy the environment asked for, with credentials masked. A
    // rejected value is a warning: the run continues, but through a direct
    // connection that may not be reachable.
    let proxy = client.transport().proxy.clone();
    checks.push(Check {
        name: "proxy",
        level: if proxy.rejected.is_empty() {
            Level::Ok
        } else {
            Level::Warn
        },
        detail: if proxy.is_direct() && proxy.rejected.is_empty() {
            "none configured; connecting directly".to_string()
        } else {
            proxy.summary().join("; ")
        },
        status: None,
    });

    let state_ok = client.config.state_path.exists();
    if state_ok {
        let state = &client.state;
        let expires = state
            .expires_at
            .map(|e| {
                let left = e - now_secs();
                if left > 0 {
                    format!("valid for {left}s")
                } else {
                    format!("expired {0}s ago", -left)
                }
            })
            .unwrap_or_else(|| "expiry unknown".into());
        checks.push(Check {
            name: "state_file",
            level: Level::Ok,
            detail: format!(
                "token {} chars, refresh {}, {expires}",
                state.access_token.len(),
                if state.refresh_token.is_some() {
                    "stored"
                } else {
                    "absent"
                }
            ),
            status: None,
        });
    } else {
        checks.push(Check {
            name: "state_file",
            level: Level::Warn,
            detail: "absent; unauthenticated operations only".into(),
            status: None,
        });
    }

    // Probe 1: a public route must answer 2xx without a credential.
    checks.push(probe(
        client,
        "public_route",
        "GET",
        "/eraberu-pay/rate",
        None,
        &[(true, Level::Ok, "public route reachable")],
    )?);

    // Probe 2: a protected route must answer 401/403 without a credential.
    checks.push(probe(
        client,
        "auth_boundary",
        "GET",
        "/me/profile",
        None,
        &[
            (
                false,
                Level::Ok,
                "protected route rejects an anonymous call",
            ),
            (
                true,
                Level::Fail,
                "protected route answered a public caller",
            ),
        ],
    )?);

    // Probe 3: with a session, the protected route must accept it.
    if !client.state.is_empty() {
        checks.push(probe(
            client,
            "session_validity",
            "GET",
            "/me/profile",
            Some(client.state.access_token.clone()),
            &[
                (true, Level::Ok, "stored token accepted"),
                (false, Level::Fail, "stored token refused"),
            ],
        )?);
    }

    let failed = checks.iter().any(|c| c.level == Level::Fail);
    Ok(Report {
        checks,
        failed,
        base_url: client.config.base_url.clone(),
        auth_url: client.config.auth_url.clone(),
        config_path: client.config.config_path.display().to_string(),
        state_path: client.config.state_path.display().to_string(),
    })
}

/// Run one GET and require a specific outcome shape.
///
/// `expect_2xx` selects which outcome counts as OK. A transport failure is
/// always `Fail` here: doctor exists to prove reachability.
fn probe(
    client: &Client,
    name: &'static str,
    method: &str,
    path: &str,
    bearer: Option<String>,
    outcome: &[(bool, Level, &'static str)],
) -> AppResult<Check> {
    let url = format!("{}{}", client.config.base_url, path);
    let call = Call {
        method: method.to_string(),
        url,
        body: None,
        bearer,
        api_key: None,
    };
    match client.transport().send(&call) {
        Ok(response) => {
            let is_2xx = (200..300).contains(&response.status);
            let (_, level, detail) = outcome
                .iter()
                .find(|(want, _, _)| *want == is_2xx)
                .copied()
                .unwrap_or((false, Level::Fail, "unexpected status"));
            Ok(Check {
                name,
                level,
                detail: format!("{detail} (HTTP {})", response.status),
                status: Some(response.status),
            })
        }
        Err(e) => Ok(Check {
            name,
            level: Level::Fail,
            detail: format!("request failed: {}", e.message),
            status: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_serialize_as_lowercase() {
        assert_eq!(Level::Ok.as_str(), "ok");
        assert_eq!(Level::Warn.as_str(), "warn");
        assert_eq!(Level::Fail.as_str(), "fail");
    }
}
