//! `<bin> mcp`: MCP over stdio.

use std::io::{self, BufRead, Write};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::thread;

use serde_json::{json, Value};

use crate::client::Client;
use crate::error::AppError;
use crate::tool;

pub const PROTOCOL_VERSION: &str = "2025-06-18";

const INSTRUCTIONS: &str = "\
This server exposes operations recovered from a shipped Android application's own API client. \
Every operation in tools/list exists in that client, and each carries the unauthenticated HTTP \
status measured during analysis.

Credentials: run the CLI's `auth import-token` first. This process reads the same state file, so \
no token passes through MCP.

Safety gates: any operation that changes state, spends points or coins, or claims a reward requires \
`confirm: true`; without it the call is refused and nothing is sent. `dry_run: true` renders the \
request without sending it.

Write operations are never retried. Refusals, auth failures, and unknown outcomes are reported with \
distinct exit codes so a caller can tell whether a retry is safe.";

struct CallJob {
    id: Value,
    name: String,
    arguments: Value,
}

pub fn serve(client: Client) -> std::io::Result<()> {
    let client = Arc::new(client);
    let writer = Arc::new(Mutex::new(io::stdout()));
    let (job_tx, job_rx) = channel::<CallJob>();

    // A long-lived server must not die while idle: an access token lasts an
    // hour, and a client that connects once and asks again tomorrow would find
    // an expired session. Renew in the background while the process lives, so
    // the stored session stays current without any request in flight.
    let renewal = {
        let renew_config = client.config.clone();
        thread::spawn(move || renewal_loop(renew_config))
    };

    let worker = {
        let worker_client = client.clone();
        let worker_writer = writer.clone();
        thread::spawn(move || {
            for job in job_rx {
                let payload = match tool::call(&worker_client, &job.name, &job.arguments) {
                    Ok(value) => ok(
                        job.id,
                        json!({
                            "content": [{ "type": "text", "text": pretty(&value) }],
                            "structuredContent": value,
                            "isError": false,
                        }),
                    ),
                    Err(e) => ok(
                        job.id,
                        json!({
                            "content": [{ "type": "text", "text": error_text(&e) }],
                            "isError": true,
                        }),
                    ),
                };
                write_line(&worker_writer, &payload);
            }
        })
    };

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                eprintln!("mcp: stdin read failed: {e}");
                break;
            }
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let value: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                write_line(
                    &writer,
                    &json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("parse error: {e}") }
                    }),
                );
                continue;
            }
        };

        let method = value.get("method").and_then(Value::as_str).unwrap_or("");
        let id = value.get("id").cloned();
        // Notifications carry no id and expect no response.
        let Some(id) = id else { continue };
        let params = value.get("params").cloned().unwrap_or(Value::Null);

        match method {
            "initialize" => write_line(
                &writer,
                &ok(
                    id,
                    json!({
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": { "name": "poyp", "version": env!("CARGO_PKG_VERSION") },
                        "instructions": INSTRUCTIONS,
                    }),
                ),
            ),
            "ping" => write_line(&writer, &ok(id, json!({}))),
            "tools/list" => write_line(&writer, &ok(id, json!({ "tools": tool::list() }))),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let arguments = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if name.is_empty() {
                    write_line(&writer, &err(id, -32602, "tools/call requires a name"));
                    continue;
                }
                if job_tx
                    .send(CallJob {
                        id,
                        name: name.to_string(),
                        arguments,
                    })
                    .is_err()
                {
                    eprintln!("mcp: tool worker stopped");
                    break;
                }
            }
            "" => write_line(&writer, &err(id, -32600, "missing method")),
            other => write_line(
                &writer,
                &err(id, -32601, &format!("method not found: {other}")),
            ),
        }
    }

    // Close the queue and wait for queued tool calls to be answered before
    // the process exits; otherwise piped batches lose their late responses.
    drop(job_tx);
    let _ = worker.join();
    let _ = renewal;
    Ok(())
}

/// How often the background renewal looks at the stored session.
const RENEW_TICK: std::time::Duration = std::time::Duration::from_secs(60);

/// Renew the stored session when it is near expiry, for the life of the server.
///
/// Every step is the same code the CLI uses, including the lock and the
/// ambiguity guard, so a background renewal cannot burn a session that a
/// foreground command is already renewing. Failures are reported once on
/// stderr and then the loop keeps waiting: a transient network fault must not
/// end the server.
fn renewal_loop(config: crate::config::Config) {
    let mut last_error: Option<String> = None;
    loop {
        let state = match crate::state::State::load(&config.state_path) {
            Ok(s) => s,
            Err(e) => {
                let text = e.message;
                if last_error.as_deref() != Some(text.as_str()) {
                    eprintln!("mcp: cannot read the session file: {text}");
                    last_error = Some(text);
                }
                continue;
            }
        };
        // Do not attempt a renewal the client already knows cannot work.
        let blocked = crate::auth::renewal_blocked(&config.publishable_key, &state);
        if blocked.is_none() && !crate::auth::needs_refresh(&state) {
            // Nothing due: wait for the next tick. The first tick happens
            // immediately, so a server started on an expired session renews at
            // once instead of idling for a full period.
            thread::sleep(RENEW_TICK);
            continue;
        }
        let client = Client::new(config.clone(), state);
        match crate::auth::refresh(&client, false) {
            Ok(report) => {
                eprintln!(
                    "mcp: renewed the session in the background ({} chars, {})",
                    report.access_length,
                    report
                        .expires_at
                        .map(|e| format!("expires_at {e}"))
                        .unwrap_or_else(|| "expiry unknown".into())
                );
                last_error = None;
                thread::sleep(RENEW_TICK);
            }
            Err(e) => {
                // NotSent means an earlier attempt is unresolved: stop trying
                // until a human looks, because every retry risks the token.
                if last_error.as_deref() != Some(e.message.as_str()) {
                    eprintln!("mcp: background renewal stopped: {}", e.message);
                    last_error = Some(e.message.clone());
                }
                if e.exit == crate::error::Exit::NotSent {
                    return;
                }
                thread::sleep(RENEW_TICK);
            }
        }
    }
}

fn ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn err(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
}

fn error_text(e: &AppError) -> String {
    pretty(&json!({
        "error": {
            "message": e.message,
            "exit_code": e.exit.code(),
            "category": tool::exit_label(e.exit),
        }
    }))
}

fn write_line(writer: &Arc<Mutex<io::Stdout>>, payload: &Value) {
    let text = serde_json::to_string(payload).unwrap_or_else(|_| "{}".into());
    let mut out = writer.lock().expect("stdout lock");
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
}

/// Handle one request without a worker. Used by tests and by the CLI's
/// `mcp --once` mode.
pub fn dispatch_once(client: &Client, request: &Value) -> Value {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let params = request.get("params").cloned().unwrap_or(Value::Null);
    match method {
        "initialize" => ok(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "poyp", "version": env!("CARGO_PKG_VERSION") },
                "instructions": INSTRUCTIONS,
            }),
        ),
        "ping" => ok(id, json!({})),
        "tools/list" => ok(id, json!({ "tools": tool::list() })),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match tool::call(client, name, &arguments) {
                Ok(value) => ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": pretty(&value) }],
                        "structuredContent": value,
                        "isError": false,
                    }),
                ),
                Err(e) => ok(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": error_text(&e) }],
                        "isError": true,
                    }),
                ),
            }
        }
        other => err(id, -32601, &format!("method not found: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::State;

    fn client() -> Client {
        Client::new(
            crate::config::explicit(
                "x".into(),
                "y".into(),
                "https://example.test/api",
                "https://example.test",
            ),
            State::default(),
        )
    }

    #[test]
    fn initialize_declares_protocol_version_and_tools() {
        let out = dispatch_once(
            &client(),
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        );
        assert_eq!(out["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(out["result"]["capabilities"]["tools"]["listChanged"], false);
        assert_eq!(out["result"]["serverInfo"]["name"], "poyp");
    }

    #[test]
    fn ping_returns_empty_result() {
        let out = dispatch_once(&client(), &json!({"jsonrpc":"2.0","id":2,"method":"ping"}));
        assert_eq!(out["id"], 2);
        assert!(out["result"].is_object());
    }

    #[test]
    fn tools_list_includes_operations_list() {
        let out = dispatch_once(
            &client(),
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
        );
        let tools = out["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "operations_list"));
        assert!(tools.len() > 80, "tools: {}", tools.len());
    }

    #[test]
    fn unknown_method_returns_32601() {
        let out = dispatch_once(&client(), &json!({"jsonrpc":"2.0","id":4,"method":"nope"}));
        assert_eq!(out["error"]["code"], -32601);
    }

    #[test]
    fn confirmation_required_surfaces_as_iserror() {
        let out = dispatch_once(
            &client(),
            &json!({
                "jsonrpc":"2.0","id":5,"method":"tools/call",
                "params": {"name":"submitTradeBuy","arguments":{"body":{"marketId":"m","positionIndex":0,"pointAmount":1}}}
            }),
        );
        assert_eq!(out["result"]["isError"], true);
        let text = out["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("confirmation_required"));
    }
}
