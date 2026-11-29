//! Application-API client: route lookup, path rendering, auth attachment,
//! response classification, and dry-run planning.
//!
//! One place decides what each outcome means, so the CLI and MCP surfaces
//! cannot drift apart:
//!
//! * missing credential on a protected route -> `Exit::Auth`
//! * 401/403 from the server             -> `Exit::Auth`
//! * any other non-2xx                    -> `Exit::Api`
//! * transport failure before connect     -> `Exit::NotSent`
//! * transport failure mid-flight on write -> `Exit::Unknown`

use serde_json::{json, Value};

use crate::config::Config;
use crate::error::{AppError, AppResult, Exit};
use crate::http::{query, Call, RequestClass, Response, Transport};
use crate::ops::{self, Body};
use crate::routes::{self, Auth, Risk, Route};
use crate::state::State;

pub struct Client {
    pub config: Config,
    pub state: State,
    transport: Transport,
}

impl Client {
    /// Transport handle, used by the auth module for its validation round trip.
    pub fn transport(&self) -> &Transport {
        &self.transport
    }

    /// Use the state a renewal produced, so the request that follows carries
    /// the new token rather than the expired one.
    pub fn adopt_state(&mut self, state: State) {
        self.state = state;
    }

    /// A shallow copy sharing the transport, so a call can adopt a renewed
    /// state without mutating the caller's instance.
    pub fn clone_for_call(&self) -> Client {
        Client {
            config: self.config.clone(),
            state: self.state.clone(),
            transport: self.transport.clone(),
        }
    }
}

/// What a caller wants to send.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// Template holes, e.g. `marketId`.
    pub params: Vec<(String, String)>,
    /// Optional query pairs.
    pub query: Vec<(String, String)>,
    /// JSON body (only meaningful when the route takes one).
    pub body: Option<Value>,
}

impl Client {
    pub fn new(config: Config, state: State) -> Self {
        let transport = Transport::new(config.timeout_secs, config.client_info.clone());
        Self {
            config,
            state,
            transport,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        !self.state.is_empty()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.config.base_url, path)
    }

    fn bearer(&self) -> Option<String> {
        if self.state.is_empty() {
            None
        } else {
            Some(self.state.access_token.clone())
        }
    }

    /// Validate a request without sending it. Returns the fully rendered path
    /// and the query string that would be used, which is exactly what
    /// `--dry-run` prints.
    pub fn plan(&self, op: &str, req: &Request) -> AppResult<Plan> {
        let route = routes::find(op)?;
        let path = routes::render(route, &req.params)?;
        let qs = query(&checked_query(route, &req.query)?);
        let body = checked_body(route, req.body.as_ref())?;
        Ok(Plan {
            route,
            path,
            query: qs,
            body,
            authenticated: self.is_authenticated(),
        })
    }

    /// Send one request. Never retries. `dry_run` returns the plan only.
    pub fn call(&self, op: &str, req: &Request, dry_run: bool) -> AppResult<Outcome> {
        let plan = self.plan(op, req)?;

        if dry_run {
            return Ok(Outcome {
                dry_run: true,
                plan: plan.clone(),
                response: None,
            });
        }

        if plan.route.auth == Auth::User && !self.is_authenticated() {
            return Err(AppError::auth(format!(
                "{} requires a session; run `auth import-token` first",
                plan.route.op
            )));
        }

        let url = self.url(&format!("{}{}", plan.path, plan.query));
        let class = match plan.route.risk {
            Risk::Read => RequestClass::Read,
            Risk::Write => RequestClass::Write,
        };
        let call = Call {
            method: plan.route.method.to_string(),
            url,
            body: plan.body.clone(),
            bearer: if plan.route.auth == Auth::User {
                self.bearer()
            } else {
                None
            },
            api_key: None,
        };

        let response = self.transport.send(&call)?;
        classify(plan.route, response, class).map(|response| Outcome {
            dry_run: false,
            plan,
            response: Some(response),
        })
    }

    /// Same as `call`, but tolerates a missing session and returns `None`
    /// instead of an error. Used by `doctor` for reachability probes.
    pub fn probe(&self, op: &str) -> AppResult<Response> {
        let route = routes::find(op)?;
        let call = Call {
            method: route.method.to_string(),
            url: self.url(&routes::render(route, &[]).unwrap_or_else(|_| {
                // Probe routes never contain holes; fall back defensively.
                route.template.to_string()
            })),
            body: None,
            bearer: self.bearer(),
            api_key: None,
        };
        self.transport.send(&call)
    }
}

/// A request that was validated but not sent.
#[derive(Debug, Clone)]
pub struct Plan {
    pub route: &'static Route,
    pub path: String,
    pub query: String,
    pub body: Option<Value>,
    pub authenticated: bool,
}

impl Plan {
    pub fn to_json(&self, base_url: &str) -> Value {
        json!({
            "operation": self.route.op,
            "method": self.route.method,
            "path": self.path,
            "url": format!("{base_url}{}{}", self.path, self.query),
            "query_keys": self
                .query
                .trim_start_matches('?')
                .split('&')
                .filter(|s| !s.is_empty())
                .map(|kv| kv.split('=').next().unwrap_or(kv).to_string())
                .collect::<Vec<_>>(),
            "body": self.body,
            "risk": if self.route.risk == Risk::Write { "write" } else { "read" },
            "requires_auth": self.route.auth == Auth::User,
            "authenticated": self.authenticated,
            "required_body_keys": required_body_keys(self.route),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub dry_run: bool,
    pub plan: Plan,
    pub response: Option<Response>,
}

fn classify(route: &Route, response: Response, _class: RequestClass) -> AppResult<Response> {
    let status = response.status;
    if (200..300).contains(&status) {
        return Ok(response);
    }
    if status == 401 || status == 403 {
        return Err(AppError::auth(format!(
            "{} answered {status}: the session is missing or expired",
            route.op
        )));
    }
    let detail = error_detail(&response.body);
    Err(AppError::api(format!(
        "{} answered {status}: {detail}",
        route.op
    )))
}

/// Extract a human-readable message from the server's error envelope without
/// quoting arbitrary body text back in full.
fn error_detail(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(m) = v.get("message").and_then(Value::as_str) {
            if let Some(e) = v.get("error").and_then(Value::as_str) {
                return format!("{e}: {m}");
            }
            return m.to_string();
        }
        if let Some(e) = v.get("error").and_then(Value::as_str) {
            return e.to_string();
        }
        if let Some(msg) = v.get("msg").and_then(Value::as_str) {
            return msg.to_string();
        }
        if let Some(err) = v.get("error") {
            if let Some(m) = err.get("message").and_then(Value::as_str) {
                return m.to_string();
            }
        }
    }
    if body.is_empty() {
        "empty response body".to_string()
    } else {
        format!("{} bytes of non-JSON error body", body.len())
    }
}

/// Reject query keys the client never sends, and report which were accepted.
fn checked_query(
    route: &Route,
    pairs: &[(String, String)],
) -> AppResult<Vec<(&'static str, String)>> {
    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    let allowed = ops::query_keys(route.op);
    let mut validated = Vec::new();
    for (k, v) in pairs {
        let Some(key) = allowed.iter().find(|a| **a == k.as_str()) else {
            return Err(AppError::usage(format!(
                "{} accepts no query parameter `{}`; allowed: {}",
                route.op,
                k,
                if allowed.is_empty() {
                    "none".to_string()
                } else {
                    allowed.join(", ")
                }
            )));
        };
        validated.push((*key, v.clone()));
    }
    Ok(validated)
}

/// Reject bodies for routes that take none, and check fixed-key bodies.
fn checked_body(route: &Route, body: Option<&Value>) -> AppResult<Option<Value>> {
    match (ops::body(route.op), body) {
        (Body::None, None) => Ok(None),
        (Body::None, Some(_)) => Err(AppError::usage(format!(
            "{} takes no request body",
            route.op
        ))),
        (Body::Fixed(keys), None) => Err(AppError::usage(format!(
            "{} requires a JSON body with keys: {}",
            route.op,
            keys.join(", ")
        ))),
        (Body::Fixed(keys), Some(v)) => {
            let obj = v.as_object().ok_or_else(|| {
                AppError::usage(format!("{} body must be a JSON object", route.op))
            })?;
            for k in obj.keys() {
                if !keys.contains(&k.as_str()) {
                    return Err(AppError::usage(format!(
                        "{} body has no key `{k}`; allowed: {}",
                        route.op,
                        keys.join(", ")
                    )));
                }
            }
            for k in keys {
                if !obj.contains_key(*k) {
                    return Err(AppError::usage(format!(
                        "{} body is missing required key `{k}`",
                        route.op
                    )));
                }
            }
            Ok(Some(v.clone()))
        }
        (Body::CallerObject, None) => Err(AppError::usage(format!(
            "{} requires a caller-supplied JSON object body",
            route.op
        ))),
        (Body::CallerObject, Some(v)) => {
            if !v.is_object() {
                return Err(AppError::usage(format!(
                    "{} body must be a JSON object",
                    route.op
                )));
            }
            Ok(Some(v.clone()))
        }
    }
}

/// Body keys the caller must supply, reported in plans so `--dry-run` shows
/// exactly which fields would be sent.
fn required_body_keys(route: &Route) -> Vec<&'static str> {
    match ops::body(route.op) {
        ops::Body::Fixed(keys) => keys.to_vec(),
        _ => Vec::new(),
    }
}

impl AppError {
    /// Map an error onto the documented exit code set.
    pub fn exit_code(&self) -> Exit {
        self.exit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Client {
        let config = crate::config::explicit(
            "x".into(),
            "y".into(),
            "https://example.test/api",
            "https://example.test",
        );
        Client::new(config, State::default())
    }

    #[test]
    fn plan_reports_the_rendered_url() {
        let c = client();
        let req = Request {
            params: vec![("marketId".into(), "abc".into())],
            query: vec![("tf".into(), "1d".into())],
            body: None,
        };
        let plan = c.plan("fetchMarketChart", &req).unwrap();
        assert_eq!(plan.path, "/markets/abc/chart");
        assert_eq!(plan.query, "?tf=1d");
        assert!(plan.to_json(&c.config.base_url)["url"]
            .as_str()
            .unwrap()
            .ends_with("/api/markets/abc/chart?tf=1d"));
    }

    #[test]
    fn unknown_query_key_is_rejected() {
        let c = client();
        let req = Request {
            query: vec![("bogus".into(), "1".into())],
            ..Default::default()
        };
        let err = c.plan("fetchMarkets", &req).err();
        assert!(err.unwrap().message.contains("bogus"));
    }

    #[test]
    fn body_on_a_bodyless_route_is_rejected() {
        let c = client();
        let req = Request {
            params: vec![("marketId".into(), "m".into())],
            body: Some(json!({"a": 1})),
            ..Default::default()
        };
        let err = c.plan("fetchMarket", &req).unwrap_err();
        assert!(err.message.contains("no request body"));
    }

    #[test]
    fn fixed_body_rejects_unknown_keys() {
        let c = client();
        let req = Request {
            body: Some(json!({
                "marketId": "m",
                "positionIndex": 0,
                "pointAmount": 10,
                "extra": 1
            })),
            ..Default::default()
        };
        let err = c.plan("submitTradeBuy", &req).unwrap_err();
        assert!(err.message.contains("extra"));
    }

    #[test]
    fn fixed_body_rejects_missing_keys() {
        let c = client();
        let req = Request {
            body: Some(json!({"marketId": "m"})),
            ..Default::default()
        };
        let err = c.plan("submitTradeBuy", &req).unwrap_err();
        assert!(err.message.contains("positionIndex"));
    }

    #[test]
    fn protected_route_without_session_fails_before_sending() {
        let c = client();
        let err = c
            .call("fetchMeProfile", &Request::default(), false)
            .unwrap_err();
        assert_eq!(err.exit_code(), Exit::Auth);
    }

    #[test]
    fn dry_run_never_requires_a_session() {
        let c = client();
        let out = c.call("fetchMeProfile", &Request::default(), true).unwrap();
        assert!(out.dry_run);
        assert!(out.response.is_none());
    }

    #[test]
    fn error_detail_prefers_server_message() {
        assert_eq!(
            error_detail(r#"{"error":"Unauthorized","message":"Authentication required"}"#),
            "Unauthorized: Authentication required"
        );
        assert_eq!(error_detail(""), "empty response body");
    }
}
