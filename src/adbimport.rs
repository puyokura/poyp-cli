//! `auth import-adb`: read the session straight out of an installed app's
//! AsyncStorage database over `adb`.
//!
//! The app stores its auth session in the React Native AsyncStorage SQLite file
//! (`databases/RKStorage`, table `catalystLocalStorage`, key
//! `sb-auth-auth-token`) as a JSON object. Reading it needs the app's UID or
//! root; this module uses `adb exec-out` so the value is captured in-process and
//! never becomes a file on either side.
//!
//! Nothing is printed until the tokens are validated. On failure the message
//! names the failing step and never the values.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::client::Client;
use crate::error::{AppError, AppResult};
use crate::state::{now_secs, State};

/// Storage key the app uses for the auth session (primary evidence: the
/// bundled auth client writes this literal).
const SESSION_KEY: &str = "sb-auth-auth-token";

/// Table AsyncStorage keeps in its SQLite file.
const STORAGE_TABLE: &str = "catalystLocalStorage";

/// A session pulled off the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSession {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub expires_at: Option<i64>,
}

/// Where an adb binary came from, recorded so the report can explain why one
/// was chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdbSource {
    Flag,
    Environment,
    Config,
    Path,
}

impl AdbSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            AdbSource::Flag => "flag",
            AdbSource::Environment => "environment",
            AdbSource::Config => "config.toml",
            AdbSource::Path => "PATH",
        }
    }
}

/// Resolve the installed package to read from.
///
/// There is no built-in default: the package name belongs to the build you are
/// reading, not to this tool. Pass `--package`, set `POYP_PACKAGE`, or put
/// `package` in `config.toml`.
pub fn resolve_package(flag: Option<&str>, config: Option<&str>) -> AppResult<String> {
    let value = flag
        .map(str::to_string)
        .or_else(|| config.map(str::to_string))
        .or_else(|| std::env::var("POYP_PACKAGE").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    value.ok_or_else(|| {
        AppError::usage(
            "no package name given; pass --package, set POYP_PACKAGE, or add `package` to config.toml",
        )
    })
}

/// Resolve the adb executable.
pub fn resolve_adb(
    flag: Option<&Path>,
    config_path: Option<&Path>,
) -> AppResult<(PathBuf, AdbSource)> {
    if let Some(p) = flag {
        return Ok((p.to_path_buf(), AdbSource::Flag));
    }
    if let Ok(p) = std::env::var("POYP_ADB") {
        if !p.trim().is_empty() {
            return Ok((PathBuf::from(p), AdbSource::Environment));
        }
    }
    if let Some(candidate) = config_path {
        if candidate.is_file() {
            return Ok((candidate.to_path_buf(), AdbSource::Config));
        }
    }
    // Fall back to PATH only when no explicit location resolved.
    let probe = Command::new("adb")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if probe.map(|s| s.success()).unwrap_or(false) {
        return Ok((PathBuf::from("adb"), AdbSource::Path));
    }
    Err(AppError::usage(
        "no adb executable found; pass --adb PATH or set POYP_ADB",
    ))
}

/// Run one adb command and capture stdout, mapping a non-zero exit into a
/// message that names the failing step.
fn adb(adb_path: &Path, args: &[&str]) -> AppResult<String> {
    let mut cmd = Command::new(adb_path);
    cmd.args(args);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::usage(format!("cannot run {}: {e}", adb_path.display())))?;
    let mut out = String::new();
    let mut err = String::new();
    if let Some(stdout) = child.stdout.take() {
        let mut r = stdout;
        let _ = r.read_to_string(&mut out);
    }
    if let Some(stderr) = child.stderr.take() {
        let mut r = stderr;
        let _ = r.read_to_string(&mut err);
    }
    let status = child
        .wait()
        .map_err(|e| AppError::usage(format!("adb did not finish: {e}")))?;
    if !status.success() {
        let reason = err.lines().next().unwrap_or("no stderr").trim().to_string();
        return Err(AppError::usage(format!("adb failed: {reason}")));
    }
    Ok(out)
}

/// List attached device serials in the `device` state.
pub fn parse_devices(text: &str) -> Vec<String> {
    text.lines()
        .skip(1) // header line
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let serial = parts.next()?;
            let state = parts.next()?;
            if state == "device" {
                Some(serial.to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Pick the device to use: an explicit serial, or the only attached one.
pub fn pick_device(adb_path: &Path, flag: Option<&str>) -> AppResult<String> {
    if let Some(serial) = flag {
        if !serial.trim().is_empty() {
            return Ok(serial.to_string());
        }
    }
    if let Ok(serial) = std::env::var("POYP_DEVICE") {
        if !serial.trim().is_empty() {
            return Ok(serial);
        }
    }
    let text = adb(adb_path, &["devices"])?;
    let devices = parse_devices(&text);
    match devices.len() {
        1 => Ok(devices.into_iter().next().unwrap_or_default()),
        0 => Err(AppError::usage(
            "no device in the `device` state; start the emulator or pass --device SERIAL",
        )),
        _ => Err(AppError::usage(format!(
            "{} devices are attached ({}); pass --device SERIAL",
            devices.len(),
            devices.join(", ")
        ))),
    }
}

/// Confirm the shell runs as root; `adb shell` alone is often unprivileged.
pub fn is_root_shell(adb_path: &Path, serial: &str) -> AppResult<bool> {
    let text = adb(adb_path, &["-s", serial, "shell", "id"])?;
    Ok(text.contains("uid=0"))
}

/// Build the `sqlite3` query that selects the stored session row.
fn query_sql() -> String {
    format!("select value from {STORAGE_TABLE} where key='{SESSION_KEY}';")
}

/// Read the session JSON from the device without writing any file.
pub fn read_session_row(adb_path: &Path, serial: &str, package: &str) -> AppResult<String> {
    let db = format!("/data/data/{package}/databases/RKStorage");
    let sql = query_sql();
    // `exec-out` streams the value straight back; `su -c` covers builds where
    // adb shell is not already root.
    let text = adb(
        adb_path,
        &[
            "-s",
            serial,
            "exec-out",
            "sh",
            "-c",
            &format!("sqlite3 {db} \"{sql}\" 2>/dev/null || su -c 'sqlite3 {db} \"{sql}\"'"),
        ],
    )?;
    Ok(text)
}

/// Pull the tokens out of the stored JSON object.
///
/// The app wraps a few extra fields (`expires_in`, `token_type`, `user`) around
/// the same names GoTrue returns; only the three that matter are read.
pub fn extract_session(json_text: &str) -> AppResult<DeviceSession> {
    let trimmed = json_text.trim();
    if trimmed.is_empty() {
        return Err(AppError::auth(
            "the device returned no session row; the app is probably signed out",
        ));
    }
    let value: Value = serde_json::from_str(trimmed).map_err(|_| {
        AppError::api("the stored session is not valid JSON; is the app running or signed out?")
    })?;
    let access = value
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::auth("the stored session carries no access_token"))?;
    let refresh = value
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|s| !s.is_empty());
    let expires_at = value.get("expires_at").and_then(Value::as_i64);
    Ok(DeviceSession {
        access_token: access,
        refresh_token: refresh,
        expires_at,
    })
}

/// Report for `auth import-adb`.
#[derive(Debug, Clone)]
pub struct AdbImportReport {
    pub dry_run: bool,
    pub adb_path: PathBuf,
    pub adb_source: AdbSource,
    pub device: String,
    pub package: String,
    /// Whether the shell had root, which is what made the read possible.
    pub root: bool,
    pub access_length: usize,
    pub refresh_present: bool,
    pub refresh_length: usize,
    /// True when the refresh grant was used because the access token expired.
    pub renewed: bool,
    pub expires_at: Option<i64>,
    pub state_path: PathBuf,
}

impl AdbImportReport {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "dry_run": self.dry_run,
            "stored": !self.dry_run,
            "adb_path": self.adb_path.display().to_string(),
            "adb_source": self.adb_source.as_str(),
            "device": self.device,
            "package": self.package,
            "root_shell": self.root,
            "token_present": true,
            "token_length": self.access_length,
            "refresh_token_present": self.refresh_present,
            "refresh_token_length": self.refresh_length,
            "renewed": self.renewed,
            "expires_at": self.expires_at,
            "state_path": self.state_path.display().to_string(),
        })
    }
}

/// Options for the adb import path.
pub struct AdbOptions<'a> {
    pub adb: Option<&'a Path>,
    pub device: Option<&'a str>,
    pub package: &'a str,
    pub dry_run: bool,
}

impl<'a> AdbOptions<'a> {
    pub fn new(adb: Option<&'a Path>, device: Option<&'a str>, package: &'a str) -> Self {
        Self {
            adb,
            device,
            package,
            dry_run: false,
        }
    }
}

/// Read the session from a device, validate it, and store it.
///
/// When the device's access token is expired or inside the renewal margin and
/// a refresh token came with it, the refresh grant runs first so the import
/// yields a live session instead of an expired one. The rotation is persisted
/// immediately: the new refresh token replaces the old, which the service
/// invalidates.
pub fn import_with_options(client: &Client, opts: &AdbOptions<'_>) -> AppResult<AdbImportReport> {
    let (adb_path, adb_source) = resolve_adb(opts.adb, None)?;
    let device = pick_device(&adb_path, opts.device)?;
    let root = is_root_shell(&adb_path, &device)?;
    if !root {
        return Err(AppError::usage(format!(
            "the adb shell on {device} is not root, so {}/databases is unreadable; \
             enable root in the emulator",
            opts.package
        )));
    }

    let row = read_session_row(&adb_path, &device, opts.package)?;
    let session = extract_session(&row)?;

    let device_expiry = session
        .expires_at
        .or_else(|| crate::auth::shape(&session.access_token).expires_at);
    let stale = match device_expiry {
        Some(exp) => exp - now_secs() <= crate::auth::EXPIRY_MARGIN_SECS,
        // Unknown expiry: let validation decide rather than guessing.
        None => false,
    };

    // The device's own tokens seed the previous-state for an exchange.
    let previous = State {
        access_token: session.access_token.clone(),
        refresh_token: session.refresh_token.clone(),
        expires_at: device_expiry,
        imported_at: Some(now_secs()),
        token_kind: Some(crate::auth::shape(&session.access_token).kind.to_string()),
        refreshed_at: None,
        refresh_count: None,
        refresh_intent: None,
        refresh_refused_at: None,
    };

    if stale {
        let Some(refresh_token) = session.refresh_token.as_deref() else {
            return Err(AppError::auth(
                "the device session is expired and carries no refresh token; \
                 open the app and sign in once to refresh it",
            ));
        };
        // A dry run performs no server call at all. The refresh grant rotates
        // the token, and rotating without persisting the result would destroy
        // the only renewable credential on both sides.
        if opts.dry_run {
            return Ok(AdbImportReport {
                dry_run: true,
                adb_path,
                adb_source,
                device,
                package: opts.package.to_string(),
                root,
                access_length: previous.access_token.len(),
                refresh_present: true,
                refresh_length: refresh_token.len(),
                renewed: false,
                expires_at: device_expiry,
                state_path: client.config.state_path.clone(),
            });
        }
        let next = crate::auth::exchange(client, refresh_token, &previous)?;
        next.save(&client.config.state_path)?;
        return Ok(AdbImportReport {
            dry_run: opts.dry_run,
            adb_path,
            adb_source,
            device,
            package: opts.package.to_string(),
            root,
            access_length: next.access_token.len(),
            refresh_present: next.refresh_token.is_some(),
            refresh_length: next.refresh_token.as_deref().map(str::len).unwrap_or(0),
            renewed: true,
            expires_at: next.expires_at,
            state_path: client.config.state_path.clone(),
        });
    }

    let imported = crate::auth::import(
        client,
        &session.access_token,
        session.refresh_token.as_deref(),
        opts.dry_run,
    )?;
    Ok(AdbImportReport {
        dry_run: opts.dry_run,
        adb_path,
        adb_source,
        device,
        package: opts.package.to_string(),
        root,
        access_length: imported.length,
        refresh_present: imported.refresh_present,
        refresh_length: imported.refresh_length,
        renewed: false,
        expires_at: imported.expires_at,
        state_path: imported.state_path,
    })
}

/// CLI entry point: `auth import-adb`.
pub fn cmd_import_adb(ctx: &crate::cli::Ctx, args: &[String]) -> AppResult<()> {
    let mut adb_path: Option<PathBuf> = None;
    let mut device: Option<String> = None;
    let mut package: Option<String> = None;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--adb" => {
                adb_path = Some(PathBuf::from(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| AppError::usage("--adb requires a path"))?,
                ));
                i += 2;
            }
            "--device" | "-s" => {
                device = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| AppError::usage("--device requires a serial"))?,
                );
                i += 2;
            }
            "--package" => {
                package = Some(
                    args.get(i + 1)
                        .cloned()
                        .ok_or_else(|| AppError::usage("--package requires a name"))?,
                );
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            other => {
                return Err(AppError::usage(format!(
                    "import-adb: unknown argument {other}"
                )));
            }
        }
    }

    let package = resolve_package(package.as_deref(), ctx.client.config.package.as_deref())?;
    let opts = AdbOptions {
        adb: adb_path.as_deref(),
        device: device.as_deref(),
        package: &package,
        dry_run,
    };
    let report = import_with_options(&ctx.client, &opts)?;

    if ctx.table {
        let mut t = crate::table::Table::new(vec!["field".into(), "value".into()]);
        t.push(vec!["dry_run".into(), report.dry_run.to_string()]);
        t.push(vec![
            "adb".into(),
            crate::table::flatten(&report.adb_path.display().to_string()),
        ]);
        t.push(vec!["adb_source".into(), report.adb_source.as_str().into()]);
        t.push(vec!["device".into(), report.device.clone()]);
        t.push(vec!["package".into(), report.package.clone()]);
        t.push(vec!["root_shell".into(), report.root.to_string()]);
        t.push(vec![
            "token_length".into(),
            report.access_length.to_string(),
        ]);
        t.push(vec![
            "refresh_token_length".into(),
            report.refresh_length.to_string(),
        ]);
        t.push(vec!["renewed".into(), report.renewed.to_string()]);
        t.push(vec![
            "expires_at".into(),
            report
                .expires_at
                .map(|e| e.to_string())
                .unwrap_or_else(|| "-".into()),
        ]);
        t.push(vec![
            "state_path".into(),
            crate::table::flatten(&report.state_path.display().to_string()),
        ]);
        crate::cli::out_table_pub(&t);
    } else {
        crate::cli::out_json_pub(&report.to_json())?;
    }
    if dry_run {
        return Err(AppError::confirmation(
            "dry run: the device session was not stored",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_devices_in_the_device_state() {
        let text = "List of devices attached\n127.0.0.1:5037\tdevice product:p3q\nemulator-5554\toffline\n\n";
        assert_eq!(parse_devices(text), vec!["127.0.0.1:5037"]);
    }

    #[test]
    fn extracts_a_complete_session() {
        let json = r#"{"access_token":"a.b.c","expires_at":1000000000,"refresh_token":"r1","user":{"id":"u"}}"#;
        let s = extract_session(json).unwrap();
        assert_eq!(s.access_token, "a.b.c");
        assert_eq!(s.refresh_token.as_deref(), Some("r1"));
        assert_eq!(s.expires_at, Some(1000000000));
    }

    #[test]
    fn rejects_a_missing_access_token() {
        let err = extract_session(r#"{"refresh_token":"r1"}"#).unwrap_err();
        assert_eq!(err.exit, crate::error::Exit::Auth);
    }

    #[test]
    fn rejects_an_empty_row() {
        let err = extract_session("   ").unwrap_err();
        assert!(err.message.contains("signed out"));
    }

    #[test]
    fn rejects_non_json() {
        let err = extract_session("SQLITE_ERROR").unwrap_err();
        assert_eq!(err.exit, crate::error::Exit::Api);
    }

    #[test]
    fn tolerates_a_session_without_a_refresh_token() {
        let s = extract_session(r#"{"access_token":"a.b.c"}"#).unwrap();
        assert!(s.refresh_token.is_none());
        assert!(s.expires_at.is_none());
    }
}
