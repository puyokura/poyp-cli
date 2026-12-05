//! Command-line surface.
//!
//! Grammar is flat and hand-parsed so no argument-parser dependency is needed:
//!
//! ```text
//! poyp [--config PATH] [--state PATH] [--table] <command> [args]
//!
//! version | help | operations | doctor | mcp [--once]
//! fetch <op> [--param k=v ...] [--query k=v ...] [--body JSON | --body-stdin]
//! write <op> [same flags] [--dry-run] [--yes]
//! auth import-token [--stdin] [--refresh-token TOKEN] [--dry-run]
//! auth status [--verify]
//! auth logout
//! ```
//!
//! Unrecognised flags are an error, never ignored.

use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;

use serde_json::Value;

use crate::client::Client;
use crate::config::{self, Config};
use crate::error::{AppError, AppResult, Exit};
use crate::routes::{self, Auth, Risk};
use crate::state::State;
use crate::table::{flatten, Table};
use crate::{auth, doctor, mcp, ops, tool};

pub fn run(argv: Vec<String>) -> AppResult<()> {
    // Global flags are accepted in any position, before or after the command,
    // because both orders are natural to type. Everything else is left in
    // `rest` for the command to interpret, so an unknown flag there is an
    // error rather than a silent no-op.
    let mut config_path: Option<PathBuf> = None;
    let mut state_path: Option<PathBuf> = None;
    let mut table = false;
    let mut rest: Vec<String> = Vec::new();

    let mut iter = argv.into_iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => {
                config_path =
                    Some(PathBuf::from(iter.next().ok_or_else(|| {
                        AppError::usage("--config requires a path")
                    })?));
            }
            "--state" => {
                state_path = Some(PathBuf::from(
                    iter.next()
                        .ok_or_else(|| AppError::usage("--state requires a path"))?,
                ));
            }
            "--table" => table = true,
            "--help" | "-h" if rest.is_empty() => rest.push("help".into()),
            "--version" | "-V" if rest.is_empty() => rest.push("version".into()),
            other => rest.push(other.to_string()),
        }
    }

    let cfg = config::resolve(config_path.as_deref(), state_path.as_deref())?;
    let state = State::load(&cfg.state_path)?;
    let ctx = Ctx {
        client: Client::new(cfg, state),
        table,
    };

    match rest.first().map(String::as_str) {
        None => {
            print_help();
            Ok(())
        }
        Some("help") => cmd_help(&ctx, &rest[1..]),
        Some("version") => cmd_version(&rest[1..]),
        Some("operations") => cmd_operations(&ctx, &rest[1..]),
        Some("doctor") => cmd_doctor(&ctx, &rest[1..]),
        Some("mcp") => cmd_mcp(&ctx, &rest[1..]),
        Some("fetch") => cmd_call(&ctx, Risk::Read, &rest[1..]),
        Some("write") => cmd_call(&ctx, Risk::Write, &rest[1..]),
        Some("auth") => cmd_auth(&ctx, &rest[1..]),
        Some(other) if other.starts_with('-') => {
            Err(AppError::usage(format!("unknown flag: {other}")))
        }
        Some(other) => Err(AppError::usage(format!("unknown command: {other}"))),
    }
}

pub struct Ctx {
    pub client: Client,
    pub table: bool,
}

pub fn out_json_pub(value: &Value) -> AppResult<()> {
    out_json(value)
}

pub fn out_table_pub(t: &Table) {
    out_table(t)
}

fn out_json(value: &Value) -> AppResult<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| AppError::usage(format!("cannot serialize output: {e}")))?;
    println!("{text}");
    Ok(())
}

fn out_table(t: &Table) {
    print!("{}", t.render());
}

fn print_help() {
    println!("{}", help_text());
}

fn help_text() -> String {
    let mut s = String::new();
    s.push_str("poyp — headless client for the operations recovered from the shipped app\n\n");
    s.push_str("USAGE\n");
    s.push_str("  poyp [--config PATH] [--state PATH] [--table] <command> [args]\n\n");
    s.push_str("GLOBAL FLAGS\n");
    s.push_str("  --config PATH   config.toml location (default: OS config dir)\n");
    s.push_str("  --state PATH    session file location (default: OS config dir)\n");
    s.push_str("  --table         render tables instead of JSON\n\n");
    s.push_str("COMMANDS\n");
    s.push_str("  version                     print the version\n");
    s.push_str("  operations [--group G]      list callable operations\n");
    s.push_str("  doctor                      configuration, state and reachability checks\n");
    s.push_str("  mcp [--once]                MCP over stdio (initialize/tools/list/tools/call)\n");
    s.push_str("  fetch <op> [flags]          call a read-only operation\n");
    s.push_str("  write <op> [flags]          call a state-changing operation\n");
    s.push_str("  auth import-token [flags]   validate and store a session token\n");
    s.push_str("  auth import-adb [flags]     read the session straight from a device\n");
    s.push_str("  auth refresh                renew the session with the refresh token\n");
    s.push_str("  auth status [--verify]      report the stored session without printing it\n");
    s.push_str("  auth logout                 delete the stored session\n\n");
    s.push_str("CALL FLAGS\n");
    s.push_str("  --param k=v     path parameter (repeatable)\n");
    s.push_str("  --query k=v     query parameter (repeatable, only keys the client sends)\n");
    s.push_str("  --body JSON     request body as a JSON object\n");
    s.push_str("  --body-stdin    read the request body as JSON from stdin\n");
    s.push_str("  --dry-run       render the request and stop\n");
    s.push_str("  --yes           skip the interactive confirmation for write commands\n\n");
    s.push_str("ENVIRONMENT\n");
    s.push_str("  POYP_CONFIG, POYP_STATE     same as --config/--state\n");
    s.push_str("  POYP_BASE_URL, POYP_AUTH_URL overrides for the API/auth hosts\n\n");
    s.push_str("EXIT CODES\n");
    s.push_str("  0 ok   1 usage   2 auth   3 not sent (retryable)\n");
    s.push_str("  4 unknown outcome (may have been applied; do not retry blindly)\n");
    s.push_str("  5 api error   6 confirmation not given / dry run stopped here\n");
    s
}

fn cmd_help(_ctx: &Ctx, args: &[String]) -> AppResult<()> {
    if let Some(topic) = args.first() {
        if topic != "help" && topic != "--help" {
            return Err(AppError::usage(format!("no help for: {topic}")));
        }
    }
    print_help();
    Ok(())
}

fn cmd_version(args: &[String]) -> AppResult<()> {
    if !args.is_empty() {
        return Err(AppError::usage(format!(
            "version takes no arguments: {args:?}"
        )));
    }
    println!("poyp {}", env!("CARGO_PKG_VERSION"));
    Ok(())
}

fn cmd_operations(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    let mut group: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--group" => {
                group = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| AppError::usage("--group requires a value"))?,
                );
                i += 2;
            }
            other => {
                return Err(AppError::usage(format!(
                    "operations: unknown argument {other}"
                )));
            }
        }
    }
    if let Some(g) = &group {
        if !matches!(g.as_str(), "read" | "write" | "other") {
            return Err(AppError::usage(format!("unknown group: {g}")));
        }
    }

    let rows: Vec<_> = tool::callable()
        .filter(|r| {
            group
                .as_deref()
                .map(|g| ops::group(r.op) == g)
                .unwrap_or(true)
        })
        .collect();

    if ctx.table {
        let mut t = Table::new(vec![
            "operation".into(),
            "method".into(),
            "path".into(),
            "auth".into(),
            "risk".into(),
            "unauth".into(),
        ]);
        for r in &rows {
            t.push(vec![
                r.op.to_string(),
                r.method.to_string(),
                r.template.to_string(),
                if r.auth == Auth::Public {
                    "public"
                } else {
                    "user"
                }
                .into(),
                if r.risk == Risk::Write {
                    "write"
                } else {
                    "read"
                }
                .into(),
                r.unauth_status.to_string(),
            ]);
        }
        out_table(&t);
        println!(
            "\n{} operations, {} excluded (not headless-completable)",
            rows.len(),
            tool::EXCLUDED.len()
        );
        for e in tool::EXCLUDED {
            println!("  excluded: {} — {}", e.op, first_sentence(e.reason));
        }
        return Ok(());
    }

    let operations: Vec<Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "name": r.op,
                "method": r.method,
                "path": r.template,
                "auth": if r.auth == Auth::Public { "public" } else { "user" },
                "risk": if r.risk == Risk::Write { "write" } else { "read" },
                "measured_unauth_status": r.unauth_status,
                "query_keys": ops::query_keys(r.op),
                "body_keys": match ops::body(r.op) {
                    ops::Body::Fixed(k) => serde_json::json!(k),
                    ops::Body::CallerObject => serde_json::json!("caller-object"),
                    ops::Body::None => serde_json::json!([]),
                },
                "evidence": r.evidence,
            })
        })
        .collect();

    out_json(&serde_json::json!({
        "operations": operations,
        "excluded": tool::EXCLUDED.iter().map(|e| serde_json::json!({
            "name": e.op,
            "reason": e.reason,
        })).collect::<Vec<_>>(),
    }))
}

fn first_sentence(text: &str) -> &str {
    match text.find(". ") {
        Some(i) => &text[..=i],
        None => text,
    }
}

fn cmd_doctor(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    if !args.is_empty() {
        return Err(AppError::usage(format!(
            "doctor takes no arguments: {args:?}"
        )));
    }
    let report = doctor::run(&ctx.client)?;
    if ctx.table {
        out_table(&report.table());
        println!(
            "\nbase_url {}\nauth_url {}\nconfig   {}\nstate    {}\noverall  {}",
            report.base_url,
            report.auth_url,
            report.config_path,
            report.state_path,
            if report.failed { "FAIL" } else { "OK" }
        );
    } else {
        out_json(&report.to_json())?;
    }
    if report.failed {
        return Err(AppError::new(
            Exit::Api,
            "doctor found at least one failing check",
        ));
    }
    Ok(())
}

fn cmd_mcp(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    let mut once = false;
    for a in args {
        match a.as_str() {
            "--once" => once = true,
            other => {
                return Err(AppError::usage(format!("mcp: unknown argument {other}")));
            }
        }
    }
    if once {
        // Read one request from stdin and print one response, then exit.
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| AppError::usage(format!("cannot read stdin: {e}")))?;
        let request: Value = serde_json::from_str(buf.trim())
            .map_err(|e| AppError::usage(format!("stdin is not a JSON-RPC request: {e}")))?;
        let response = mcp::dispatch_once(&ctx.client, &request);
        println!(
            "{}",
            serde_json::to_string_pretty(&response).unwrap_or_else(|_| "{}".into())
        );
        return Ok(());
    }
    mcp::serve(Client::new(
        ctx.client.config.clone(),
        ctx.client.state.clone(),
    ))
    .map_err(|e| AppError::usage(format!("mcp server failed: {e}")))
}

fn cmd_call(ctx: &Ctx, want: Risk, args: &[String]) -> AppResult<()> {
    let op = args
        .first()
        .ok_or_else(|| AppError::usage("missing operation name; see `poyp help`"))?;
    let route = tool::find_callable(op)?;

    if want == Risk::Write && route.risk == Risk::Read {
        return Err(AppError::usage(format!(
            "{} is read-only; use `poyp fetch {}`",
            route.op, route.op
        )));
    }
    if want == Risk::Read && route.risk == Risk::Write {
        return Err(AppError::usage(format!(
            "{} changes state; use `poyp write {}`",
            route.op, route.op
        )));
    }

    // Arguments are assembled into the same JSON object the MCP surface takes,
    // so both surfaces validate identically.
    let mut obj = serde_json::Map::new();
    let mut dry_run = false;
    let mut yes = false;

    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--yes" => {
                yes = true;
                i += 1;
            }
            "--body-stdin" => {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| AppError::usage(format!("cannot read stdin: {e}")))?;
                let value: Value = serde_json::from_str(buf.trim())
                    .map_err(|e| AppError::usage(format!("stdin is not valid JSON: {e}")))?;
                obj.insert("body".into(), value);
                i += 1;
            }
            "--param" | "--query" => {
                let raw = args
                    .get(i + 1)
                    .cloned()
                    .ok_or_else(|| AppError::usage(format!("{flag} requires k=v")))?;
                let (k, v) = split_pair(flag, &raw)?;
                obj.insert(k, Value::String(v));
                i += 2;
            }
            "--body" => {
                let raw = args
                    .get(i + 1)
                    .cloned()
                    .ok_or_else(|| AppError::usage("--body requires JSON"))?;
                let value: Value = serde_json::from_str(&raw)
                    .map_err(|e| AppError::usage(format!("--body is not valid JSON: {e}")))?;
                obj.insert("body".into(), value);
                i += 2;
            }
            other => {
                return Err(AppError::usage(format!("call: unknown argument {other}")));
            }
        }
    }

    if dry_run {
        obj.insert("dry_run".into(), Value::Bool(true));
    }

    // Confirmation gate: write routes require an interactive `yes` or `--yes`.
    if route.risk == Risk::Write && !dry_run && !yes {
        confirm_interactive()?;
    }
    if route.risk == Risk::Write && yes {
        obj.insert("confirm".into(), Value::Bool(true));
    }

    let result = tool::call(&ctx.client, route.op, &Value::Object(obj))?;

    if ctx.table {
        render_call_table(&result);
        return Ok(());
    }
    out_json(&result)?;

    if result
        .get("dry_run")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(AppError::confirmation("dry run: nothing was sent"));
    }
    Ok(())
}

fn render_call_table(value: &Value) {
    if let Some(plan) = value.get("plan") {
        let mut t = Table::new(vec!["field".into(), "value".into()]);
        t.push(vec!["operation".into(), json_str(plan, "operation")]);
        t.push(vec!["method".into(), json_str(plan, "method")]);
        t.push(vec!["url".into(), flatten(&json_str(plan, "url"))]);
        t.push(vec!["risk".into(), json_str(plan, "risk")]);
        t.push(vec!["dry_run".into(), "true".into()]);
        out_table(&t);
        return;
    }
    let body = value.get("body").cloned().unwrap_or(Value::Null);
    // A list payload renders one row per object; anything else renders as
    // field/value pairs. Neither path truncates a cell.
    let text = crate::table::from_json(&body);
    print!("{text}");
}

fn json_str(value: &Value, key: &str) -> String {
    value
        .get(key)
        .map(|v| match v {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "-".into())
}

fn split_pair(flag: &str, raw: &str) -> AppResult<(String, String)> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| AppError::usage(format!("{flag} expects k=v, got {raw}")))?;
    if k.is_empty() {
        return Err(AppError::usage(format!("{flag} key is empty")));
    }
    Ok((k.to_string(), v.to_string()))
}

/// Prompt on a TTY and require the literal word `yes`.
fn confirm_interactive() -> AppResult<()> {
    if !std::io::stdin().is_terminal() {
        return Err(AppError::confirmation(
            "no terminal for confirmation; pass --yes for writes or --dry-run to preview",
        ));
    }
    eprint!("This changes state. Type `yes` to continue: ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| AppError::usage(format!("cannot read confirmation: {e}")))?;
    if answer.trim() != "yes" {
        return Err(AppError::confirmation("confirmation was not given"));
    }
    Ok(())
}

fn cmd_auth(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    let sub = args
        .first()
        .ok_or_else(|| AppError::usage("usage: auth <import-token|status|logout>"))?;
    let rest = &args[1..];
    match sub.as_str() {
        "import-token" => auth_import(ctx, rest),
        "import-adb" => crate::adbimport::cmd_import_adb(ctx, rest),
        "refresh" => auth_refresh(ctx, rest),
        "status" => auth_status(ctx, rest),
        "logout" => auth_logout(ctx, rest),
        other => Err(AppError::usage(format!("unknown auth subcommand: {other}"))),
    }
}

fn auth_import(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    let mut token_from_stdin = false;
    let mut dry_run = false;
    let mut refresh: Option<String> = None;
    let mut token_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--stdin" => {
                token_from_stdin = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--refresh-token" => {
                refresh = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| AppError::usage("--refresh-token requires a value"))?,
                );
                i += 2;
            }
            "--refresh-token-stdin" => {
                let mut buf = String::new();
                std::io::stdin()
                    .read_to_string(&mut buf)
                    .map_err(|e| AppError::usage(format!("cannot read stdin: {e}")))?;
                refresh = Some(buf.trim().to_string());
                i += 1;
            }
            other if other.starts_with("--") => {
                return Err(AppError::usage(format!(
                    "import-token: unknown flag {other}"
                )));
            }
            other => {
                token_arg = Some(other.to_string());
                i += 1;
            }
        }
    }

    let token = if token_from_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| AppError::usage(format!("cannot read stdin: {e}")))?;
        buf.trim().to_string()
    } else if let Some(t) = token_arg {
        t
    } else {
        return Err(AppError::usage(
            "provide the token as an argument or with --stdin (it is never read from a prompt so it cannot leak into shell history)",
        ));
    };

    let report = auth::import(&ctx.client, &token, refresh.as_deref(), dry_run)?;
    if ctx.table {
        out_table(&report_table(&report));
    } else {
        out_json(&report.to_json())?;
    }
    if dry_run {
        return Err(AppError::confirmation("dry run: the token was not saved"));
    }
    Ok(())
}

fn report_table(report: &auth::ImportReport) -> Table {
    let mut t = Table::new(vec!["field".into(), "value".into()]);
    t.push(vec!["verified".into(), report.verified.to_string()]);
    t.push(vec!["dry_run".into(), report.dry_run.to_string()]);
    t.push(vec!["token_kind".into(), report.kind.into()]);
    t.push(vec!["token_length".into(), report.length.to_string()]);
    t.push(vec![
        "expires_at".into(),
        report
            .expires_at
            .map(|e| e.to_string())
            .unwrap_or_else(|| "-".into()),
    ]);
    t.push(vec![
        "state_path".into(),
        flatten(&report.state_path.display().to_string()),
    ]);
    t
}

fn auth_refresh(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    let mut dry_run = false;
    let mut force = false;
    for a in args {
        match a.as_str() {
            "--dry-run" => dry_run = true,
            "--force" => force = true,
            other => {
                return Err(AppError::usage(format!("refresh: unknown flag {other}")));
            }
        }
    }

    // A session that is still comfortably valid is left alone so an ordinary
    // command never spends a refresh for nothing. --force overrides both that
    // check and the ambiguity guard inside the refresh itself.
    let on_disk = State::load(&ctx.client.config.state_path).unwrap_or_default();
    if !force && !dry_run && !auth::needs_refresh(&on_disk) {
        let report = auth::status(&ctx.client, false)?;
        if ctx.table {
            let mut t = Table::new(vec!["field".into(), "value".into()]);
            t.push(vec!["refreshed".into(), "false".into()]);
            t.push(vec![
                "reason".into(),
                "session is still valid; pass --force to renew anyway".into(),
            ]);
            t.push(vec![
                "seconds_left".into(),
                report
                    .seconds_left
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "-".into()),
            ]);
            out_table(&t);
        } else {
            out_json(&serde_json::json!({
                "refreshed": false,
                "skipped_fresh": true,
                "reason": "session is still valid; pass --force to renew anyway",
                "seconds_left": report.seconds_left,
            }))?;
        }
        return Ok(());
    }

    let report = if force {
        auth::refresh_force(&ctx.client, dry_run)?
    } else {
        auth::refresh(&ctx.client, dry_run)?
    };
    if ctx.table {
        let mut t = Table::new(vec!["field".into(), "value".into()]);
        t.push(vec!["dry_run".into(), report.dry_run.to_string()]);
        t.push(vec!["refreshed".into(), report.refreshed.to_string()]);
        t.push(vec![
            "token_length".into(),
            report.access_length.to_string(),
        ]);
        t.push(vec![
            "refresh_token_length".into(),
            report.refresh_length.to_string(),
        ]);
        t.push(vec![
            "expires_at".into(),
            report
                .expires_at
                .map(|e| e.to_string())
                .unwrap_or_else(|| "-".into()),
        ]);
        t.push(vec![
            "state_path".into(),
            flatten(&report.state_path.display().to_string()),
        ]);
        out_table(&t);
    } else {
        out_json(&report.to_json())?;
    }
    if dry_run {
        return Err(AppError::confirmation("dry run: nothing was sent"));
    }
    Ok(())
}

fn auth_status(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    let mut verify = false;
    for a in args {
        match a.as_str() {
            "--verify" => verify = true,
            other => {
                return Err(AppError::usage(format!("status: unknown flag {other}")));
            }
        }
    }
    let report = auth::status(&ctx.client, verify)?;
    if ctx.table {
        let mut t = Table::new(vec!["field".into(), "value".into()]);
        t.push(vec!["authenticated".into(), report.present.to_string()]);
        t.push(vec![
            "token_kind".into(),
            report.token_kind.clone().unwrap_or_else(|| "-".into()),
        ]);
        t.push(vec!["token_length".into(), report.token_length.to_string()]);
        t.push(vec![
            "refresh_present".into(),
            report.refresh_present.to_string(),
        ]);
        t.push(vec![
            "refresh_length".into(),
            report.refresh_length.to_string(),
        ]);
        t.push(vec![
            "seconds_left".into(),
            report
                .seconds_left
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into()),
        ]);
        t.push(vec![
            "verified".into(),
            report
                .verified
                .map(|b| b.to_string())
                .unwrap_or_else(|| "-".into()),
        ]);
        t.push(vec![
            "state_path".into(),
            flatten(&report.state_path.display().to_string()),
        ]);
        out_table(&t);
    } else {
        out_json(&report.to_json())?;
    }
    // When verification was explicitly requested and the server refused the
    // token, that is an auth failure. Without --verify, a stored token is only
    // reported, so the command still succeeds.
    if verify && report.verified == Some(false) {
        return Err(AppError::auth(format!(
            "the stored token was refused (HTTP {})",
            report
                .verify_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".into())
        )));
    }
    Ok(())
}

fn auth_logout(ctx: &Ctx, args: &[String]) -> AppResult<()> {
    if !args.is_empty() {
        return Err(AppError::usage(format!(
            "logout takes no arguments: {args:?}"
        )));
    }
    let existed = auth::logout(&ctx.client)?;
    let value = serde_json::json!({
        "removed": existed,
        "state_path": ctx.client.config.state_path.display().to_string(),
    });
    if ctx.table {
        let mut t = Table::new(vec!["field".into(), "value".into()]);
        t.push(vec!["removed".into(), existed.to_string()]);
        t.push(vec![
            "state_path".into(),
            flatten(&ctx.client.config.state_path.display().to_string()),
        ]);
        out_table(&t);
    } else {
        out_json(&value)?;
    }
    Ok(())
}

/// Exposed for tests so they can render help without a Client.
pub fn help_for_test() -> String {
    help_text()
}

/// Convenience for tests that need a Config without touching the real OS dir.
pub fn isolated_config(config_path: PathBuf, state_path: PathBuf) -> Config {
    Config {
        config_path,
        state_path,
        base_url: "https://api.example.test/api".to_string(),
        auth_url: "https://auth.example.test".to_string(),
        timeout_secs: 10,
        client_info: config::DEFAULT_CLIENT_INFO.to_string(),
        publishable_key: config::TEST_PUBLISHABLE_KEY.to_string(),
        package: Some("example.package".to_string()),
    }
}

/// Map a route name to its group for the CLI (`fetch` vs `write`).
pub fn group_of(op: &str) -> &'static str {
    routes::find(op)
        .map(|r| ops::group(r.op))
        .unwrap_or("other")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn help_mentions_every_command() {
        let text = help_text();
        for cmd in [
            "version",
            "operations",
            "doctor",
            "mcp",
            "fetch",
            "write",
            "auth",
        ] {
            assert!(text.contains(cmd), "help lacks {cmd}");
        }
    }

    #[test]
    fn split_pair_rejects_missing_equals() {
        assert!(split_pair("--param", "marketId").is_err());
        assert_eq!(split_pair("--param", "marketId=abc").unwrap().1, "abc");
    }

    #[test]
    fn split_pair_keeps_equals_in_value() {
        let (_, v) = split_pair("--query", "cursor=a=b").unwrap();
        assert_eq!(v, "a=b");
    }

    #[test]
    fn unknown_global_flag_is_an_error() {
        let err = run(vec!["--bogus".into()]).unwrap_err();
        assert!(err.message.contains("--bogus"));
    }

    #[test]
    fn global_flags_are_accepted_after_the_command() {
        // `mcp --once --config PATH` must not treat --config as an mcp flag.
        let tmp = std::env::temp_dir().join(format!("poyp-cli-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg = tmp.join("config.toml");
        let st = tmp.join("session.json");
        let parsed = run(vec![
            "version".into(),
            "--config".into(),
            cfg.display().to_string(),
            "--state".into(),
            st.display().to_string(),
        ]);
        // `version` takes no arguments, so the flags must have been stripped.
        assert!(parsed.is_ok(), "{parsed:?}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unknown_command_is_an_error() {
        let err = run(vec!["nope".into()]).unwrap_err();
        assert!(err.message.contains("unknown command"));
    }
}
