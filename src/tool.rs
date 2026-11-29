//! Operation catalog exposed to both surfaces.
//!
//! One table decides which recovered routes are callable, which are read-only,
//! and which require a confirmation. Routes that cannot complete headlessly are
//! listed with their reason instead of being silently dropped.

use serde_json::{json, Value};

use crate::client::Client;
use crate::error::{AppError, AppResult, Exit};
use crate::ops::{self, Body};
use crate::routes::{self, Auth, Risk, Route};

/// A route that cannot be driven without the device, with the measurement that
/// justifies the exclusion.
#[derive(Debug, Clone, Copy)]
pub struct Excluded {
    pub op: &'static str,
    pub reason: &'static str,
}

/// Excluded operations and the evidence for each exclusion.
pub static EXCLUDED: &[Excluded] = &[
    Excluded {
        op: "claimAdReward",
        reason: "The reward is granted for a watched ad. The client calls this only after the \
                 rewarded-ad callback fires (`source=watch_ad` / `source=video_predict`), so a \
                 headless caller can issue the request but cannot supply the ad view the server \
                 credits. Not implemented to avoid claiming an unearned reward.",
    },
    Excluded {
        op: "claimMissionBonus",
        reason: "Same ad gate: the client awaits a rewarded-ad result (`earn_mission_bonus`) and \
                 only then calls the endpoint. No headless equivalent exists.",
    },
    Excluded {
        op: "claimLoginStreakVideoBonus",
        reason: "Gated on a completed rewarded-ad view; the client alerts \
                 '視聴すると2倍ボーナス' when the ad was not completed and calls the endpoint only \
                 on success.",
    },
    Excluded {
        op: "issueLossGachaAdTicket",
        reason: "The returned ticket is redeemed at `claimLossGacha` after an ad view; issuing or \
                 claiming it headlessly would consume the gacha without the ad.",
    },
    Excluded {
        op: "claimLossGacha",
        reason: "Consumes the ad ticket produced by watching a rewarded ad.",
    },
    Excluded {
        op: "issueSettlementAdTicket",
        reason: "The ticket is issued so the UI can show an ad before `claimSettlement`; the \
                 claim path is ad-gated for the coin payout.",
    },
    Excluded {
        op: "claimSettlement",
        reason: "Passes the ad ticket produced by watching a rewarded ad.",
    },
    Excluded {
        op: "claimSettlementSplit",
        reason: "Split settlement payout also requires the ad ticket (`ticketId`).",
    },
    Excluded {
        op: "claimSettlementLossBonus",
        reason: "The client reaches it only after the rewarded-ad result reports `earned`.",
    },
    Excluded {
        op: "deleteMeAccount",
        reason: "Irreversible by design and guarded by phone verification in the app; exposing it \
                 to an automated caller is out of scope.",
    },
    Excluded {
        op: "syncWalkingChallengeSteps",
        reason: "Step counts come from Health Connect / HealthKit on the device. Sending anything \
                 headlessly would fabricate health data.",
    },
    Excluded {
        op: "createWalkingChallengeEntry",
        reason: "The entry stakes points against a step round whose progress only the device \
                 tracks; the round start time comes from the same health-data flow.",
    },
    Excluded {
        op: "sendPhoneVerification",
        reason: "Sending an SMS is a side effect on a real phone number and is rate limited per \
                 number; an automated client can trigger it but must not do so unattended.",
    },
    Excluded {
        op: "checkPhoneVerification",
        reason: "Guessing codes is abusive; the app receives the code out of band.",
    },
];

pub fn is_excluded(op: &str) -> Option<&'static Excluded> {
    EXCLUDED.iter().find(|e| e.op == op)
}

/// Operations this build exposes (all recovered routes minus exclusions).
pub fn callable() -> impl Iterator<Item = &'static Route> {
    routes::ROUTES
        .iter()
        .filter(|r| is_excluded(r.op).is_none())
}

pub fn find_callable(op: &str) -> AppResult<&'static Route> {
    if let Some(e) = is_excluded(op) {
        return Err(AppError::usage(format!(
            "{} is not implemented: {}",
            e.op, e.reason
        )));
    }
    routes::find(op)
}

/// Human-readable exit category for MCP error payloads.
pub fn exit_label(exit: Exit) -> &'static str {
    match exit {
        Exit::Ok => "ok",
        Exit::Usage => "usage",
        Exit::Auth => "auth",
        Exit::NotSent => "not_sent",
        Exit::Unknown => "unknown_outcome",
        Exit::Api => "api_error",
        Exit::Confirmation => "confirmation_required",
    }
}

/// MCP tool schema for one callable route.
pub fn schema(route: &Route) -> Value {
    let mut properties = serde_json::Map::new();
    let required_params = ops::required_params(route);
    let mut required = Vec::new();

    for name in &required_params {
        properties.insert(
            (*name).to_string(),
            json!({ "type": "string", "description": format!("path parameter {name}") }),
        );
        required.push(Value::String((*name).to_string()));
    }
    for key in ops::query_keys(route.op) {
        properties.insert(
            key.to_string(),
            json!({ "type": "string", "description": format!("optional query parameter {key}") }),
        );
    }
    match ops::body(route.op) {
        Body::None => {}
        Body::Fixed(keys) => {
            properties.insert(
                "body".into(),
                json!({
                    "type": "object",
                    "description": "request body",
                    "properties": keys.iter().map(|k| (k.to_string(), json!({}))).collect::<serde_json::Map<_,_>>(),
                    "required": keys,
                }),
            );
            required.push(Value::String("body".into()));
        }
        Body::CallerObject => {
            properties.insert(
                "body".into(),
                json!({ "type": "object", "description": "caller-supplied JSON object forwarded unchanged" }),
            );
            required.push(Value::String("body".into()));
        }
    }

    if route.risk == Risk::Write {
        properties.insert(
            "confirm".into(),
            json!({ "type": "boolean", "description": "must be true; without it nothing is sent" }),
        );
        required.push(Value::String("confirm".into()));
    }
    properties.insert(
        "dry_run".into(),
        json!({ "type": "boolean", "default": false, "description": "render the request without sending it" }),
    );

    json!({
        "name": route.op,
        "description": describe(route),
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        },
    })
}

fn describe(route: &Route) -> String {
    let mut d = format!("{} {}", route.method, route.template);
    if route.auth == Auth::Public {
        d.push_str(" (measured: reachable with no credential)");
    }
    match route.risk {
        Risk::Read => d.push_str(" — read only"),
        Risk::Write => {
            d.push_str(" — changes state; requires confirm=true");
            let keys = match ops::body(route.op) {
                Body::Fixed(k) => k.join(", "),
                _ => String::new(),
            };
            if !keys.is_empty() {
                d.push_str(&format!("; body keys: {keys}"));
            }
        }
    }
    d
}

pub fn list() -> Vec<Value> {
    let mut tools: Vec<Value> = callable().map(schema).collect();
    tools.push(json!({
        "name": "operations_list",
        "description": "List every callable operation with its method, path, auth class, risk, and measured unauthenticated status. Also lists routes excluded because they cannot complete headlessly, with the reason.",
        "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
    }));
    tools
}

/// Execute one tool call.
pub fn call(client: &Client, name: &str, args: &Value) -> AppResult<Value> {
    if name == "operations_list" {
        return Ok(json!({
            "operations": callable().map(|r| json!({
                "name": r.op,
                "method": r.method,
                "path": r.template,
                "auth": if r.auth == Auth::Public { "public" } else { "user" },
                "risk": if r.risk == Risk::Write { "write" } else { "read" },
                "measured_unauth_status": r.unauth_status,
                "evidence": r.evidence,
                "query_keys": ops::query_keys(r.op),
                "body_keys": match ops::body(r.op) {
                    Body::Fixed(k) => json!(k),
                    Body::CallerObject => json!("caller-object"),
                    Body::None => json!([]),
                },
            })).collect::<Vec<_>>(),
            "excluded": EXCLUDED.iter().map(|e| json!({
                "name": e.op,
                "reason": e.reason,
            })).collect::<Vec<_>>(),
        }));
    }

    let route = find_callable(name)?;

    let obj = args
        .as_object()
        .ok_or_else(|| AppError::usage("arguments must be a JSON object"))?;

    let confirm = obj.get("confirm").and_then(Value::as_bool).unwrap_or(false);
    let dry_run = obj.get("dry_run").and_then(Value::as_bool).unwrap_or(false);

    if route.risk == Risk::Write && !dry_run && !confirm {
        return Err(AppError::confirmation(format!(
            "{} changes state and requires confirm=true; nothing was sent",
            route.op
        )));
    }

    let request = build_request(route, obj)?;

    // A renewed session is adopted before the single request below. Nothing
    // here retries: a write is sent at most once.
    let mut client = client.clone_for_call();
    if !dry_run && route.auth == Auth::User {
        if let Some((state, _report)) = crate::auth::ensure_state(&client)? {
            client.adopt_state(state);
        }
    }
    let outcome = client.call(route.op, &request, dry_run)?;

    match outcome.response {
        Some(response) => Ok(json!({
            "operation": route.op,
            "status": response.status,
            "content_type": response.content_type,
            "body": response.json().unwrap_or(Value::String(response.body)),
        })),
        None => Ok(json!({
            "dry_run": true,
            "plan": outcome.plan.to_json(&client.config.base_url),
        })),
    }
}

/// Turn tool arguments into a validated request, rejecting unknown keys.
fn build_request(
    route: &Route,
    obj: &serde_json::Map<String, Value>,
) -> AppResult<crate::client::Request> {
    let allowed_params = ops::required_params(route);
    let allowed_query = ops::query_keys(route.op);
    let body = match ops::body(route.op) {
        Body::None => None,
        Body::Fixed(_) | Body::CallerObject => obj.get("body").cloned(),
    };

    let mut params = Vec::new();
    let mut query = Vec::new();
    let mut body = body;

    // Fixed bodies may also be passed as flat keys; both forms are accepted so
    // an agent can supply `{"marketId":"...","positionIndex":0}` directly.
    if let Body::Fixed(keys) = ops::body(route.op) {
        if body.is_none() {
            let mut flat = serde_json::Map::new();
            for k in keys {
                if let Some(v) = obj.get(*k) {
                    flat.insert((*k).to_string(), v.clone());
                }
            }
            if !flat.is_empty() {
                body = Some(Value::Object(flat));
            }
        }
    }

    for (key, value) in obj.iter() {
        match key.as_str() {
            "confirm" | "dry_run" | "body" => {}
            _ if allowed_params.contains(&key.as_str()) => {
                params.push((key.clone(), scalar(value)?));
            }
            _ if allowed_query.contains(&key.as_str()) => {
                query.push((key.clone(), scalar(value)?));
            }
            _ if matches!(ops::body(route.op), Body::Fixed(keys) if keys.contains(&key.as_str())) =>
                {}
            _ => {
                return Err(AppError::usage(format!(
                    "{} has no argument `{key}`",
                    route.op
                )));
            }
        }
    }

    Ok(crate::client::Request {
        params,
        query,
        body,
    })
}

fn scalar(value: &Value) -> AppResult<String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(AppError::usage(
            "path and query parameters must be strings or numbers",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excluded_operations_are_not_listed_as_callable() {
        let names: Vec<&str> = callable().map(|r| r.op).collect();
        for e in EXCLUDED {
            assert!(!names.contains(&e.op), "{} should be excluded", e.op);
        }
    }

    #[test]
    fn excluded_operations_have_a_reason() {
        for e in EXCLUDED {
            assert!(e.reason.len() > 40, "{} has a short reason", e.op);
            assert!(
                routes::ROUTES.iter().any(|r| r.op == e.op),
                "{} is not a route",
                e.op
            );
        }
    }

    #[test]
    fn every_callable_route_has_a_schema() {
        for r in callable() {
            let s = schema(r);
            assert_eq!(s["name"], r.op);
            assert!(s["inputSchema"]["properties"].is_object());
        }
    }

    #[test]
    fn write_schemas_require_confirm() {
        for r in callable().filter(|r| r.risk == Risk::Write) {
            let s = schema(r);
            let req = s["inputSchema"]["required"].as_array().unwrap();
            assert!(req.iter().any(|v| v == "confirm"), "{}", r.op);
        }
    }

    #[test]
    fn unknown_argument_is_rejected() {
        let client = crate::client::Client::new(
            crate::config::explicit(
                "x".into(),
                "y".into(),
                "https://example.test/api",
                "https://example.test",
            ),
            crate::state::State::default(),
        );
        let err = call(&client, "fetchMarkets", &json!({"bogus": 1})).unwrap_err();
        assert!(err.message.contains("bogus"));
    }

    #[test]
    fn write_without_confirm_is_refused_before_any_request() {
        let client = crate::client::Client::new(
            crate::config::explicit(
                "x".into(),
                "y".into(),
                "https://example.test/api",
                "https://example.test",
            ),
            crate::state::State::default(),
        );
        let err = call(
            &client,
            "submitTradeBuy",
            &json!({"body": {"marketId": "m", "positionIndex": 0, "pointAmount": 10}}),
        )
        .unwrap_err();
        assert_eq!(err.exit, Exit::Confirmation);
    }

    #[test]
    fn excluded_operation_is_refused_with_reason() {
        let client = crate::client::Client::new(
            crate::config::explicit(
                "x".into(),
                "y".into(),
                "https://example.test/api",
                "https://example.test",
            ),
            crate::state::State::default(),
        );
        let err = call(&client, "claimAdReward", &json!({"confirm": true})).unwrap_err();
        assert!(err.message.contains("not implemented"));
    }
}
