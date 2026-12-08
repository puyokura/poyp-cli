//! Session acquisition and renewal.
//!
//! ## What the app does (primary evidence, from the app's own auth client)
//!
//! Sign-in uses a native-provider ID token:
//! `POST {auth}/token?grant_type=id_token` with `provider` = `google`/`apple`.
//! Producing that ID token needs the platform SDK and a human, so this client
//! never tries it.
//!
//! Continued login uses the refresh grant:
//! `POST {auth}/token?grant_type=refresh_token`, body `{ "refresh_token": ... }`,
//! returning the same session shape as a fresh login (access token, rotated
//! refresh token, `expires_in`, `expires_at`). The client stores
//! `{access_token, refresh_token, expires_in, expires_at, user}` under
//! AsyncStorage key `sb-auth-auth-token`.
//!
//! The bundled GoTrue client refreshes on a 30 s tick, and treats a session as
//! needing renewal when it expires within three ticks: `90 s`. This module uses
//! the same 90 s margin, so an operation never starts on a token that is about
//! to die mid-flight.
//!
//! ## Behaviour
//!
//! * `validate` — one round trip that decides whether a token is accepted.
//! * `refresh`  — the refresh grant, with rotation: the returned refresh token
//!   replaces the stored one.
//! * `ensure`   — refresh before a request when the stored token is expired or
//!   inside the margin. Called once per command, never inside a retry of a
//!   write request: the operation itself is sent at most once.
//!
//! The auth service requires the public publishable key in an `apikey` header;
//! without it every call answers `401 {"message":"No API key found in request"}`.

use serde_json::Value;

use crate::client::Client;
use crate::error::{AppError, AppResult, Exit};
use crate::http::Call;
use crate::state::{now_secs, State};

/// Renewal margin, matching the bundled client's `EXPIRY_MARGIN_MS`
/// (3 ticks × 30 s).
pub const EXPIRY_MARGIN_SECS: i64 = 90;

/// Result of a validation round trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenVerdict {
    Accepted,
    Rejected { status: u16, detail: String },
}

impl TokenVerdict {
    pub fn accepted(&self) -> bool {
        matches!(self, TokenVerdict::Accepted)
    }
}

/// Check one bearer token against a protected read route.
pub fn validate(client: &Client, token: &str) -> AppResult<TokenVerdict> {
    let url = format!("{}/me/profile", client.config.base_url);
    let call = Call {
        method: "GET".into(),
        url,
        body: None,
        bearer: Some(token.to_string()),
        ..Default::default()
    };
    let response = client.transport().send(&call)?;
    if (200..300).contains(&response.status) {
        return Ok(TokenVerdict::Accepted);
    }
    Ok(TokenVerdict::Rejected {
        status: response.status,
        detail: detail(&response.body),
    })
}

fn detail(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(m) = v.get("message").and_then(Value::as_str) {
            return m.to_string();
        }
        if let Some(m) = v.get("msg").and_then(Value::as_str) {
            return m.to_string();
        }
        if let Some(e) = v.get("error").and_then(Value::as_str) {
            return e.to_string();
        }
    }
    format!("{} bytes", body.len())
}

/// Shape information about a token, without revealing any of its characters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenShape {
    pub length: usize,
    /// `jwt` when it has three dot-separated base64url segments, `opaque`
    /// otherwise. This is a shape check only; the signature is not verified.
    pub kind: &'static str,
    /// `exp` claim when the token is a JWT and the claim is a number.
    pub expires_at: Option<i64>,
}

pub fn shape(token: &str) -> TokenShape {
    let parts: Vec<&str> = token.split('.').collect();
    let is_jwt = parts.len() == 3 && parts.iter().all(|p| !p.is_empty());
    let expires_at = if is_jwt { decode_exp(parts[1]) } else { None };
    TokenShape {
        length: token.len(),
        kind: if is_jwt { "jwt" } else { "opaque" },
        expires_at,
    }
}

/// Decode the base64url `exp` claim of a JWT payload without verifying it.
fn decode_exp(payload: &str) -> Option<i64> {
    let bytes = base64url_decode(payload)?;
    let text = String::from_utf8(bytes).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    value.get("exp")?.as_i64()
}

pub fn base64url_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for ch in input.chars() {
        let val: u32 = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '-' => 62,
            '_' => 63,
            '=' => continue,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Validate and persist an imported token.
///
/// `refresh_token` is optional but strongly recommended: without it the session
/// expires an hour after issue and cannot be renewed.
pub fn import(
    client: &Client,
    token: &str,
    refresh_token: Option<&str>,
    dry_run: bool,
) -> AppResult<ImportReport> {
    let token = token.trim();
    if token.is_empty() {
        return Err(AppError::usage("the token is empty"));
    }
    let token_shape = shape(token);
    if let Some(exp) = token_shape.expires_at {
        if exp <= now_secs() {
            return Err(AppError::auth(format!(
                "the token expired {} seconds ago; nothing was saved",
                now_secs() - exp
            )));
        }
    }

    let verdict = validate(client, token)?;
    if !verdict.accepted() {
        let TokenVerdict::Rejected { status, detail } = verdict else {
            unreachable!()
        };
        return Err(AppError::new(
            Exit::Auth,
            format!("the server rejected the token (HTTP {status}: {detail}); nothing was saved"),
        ));
    }

    let refresh = refresh_token
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if refresh.is_none() {
        // Still a working session; the caller just loses renewal.
        eprintln!(
            "note: no refresh token was supplied, so this session cannot be renewed \
             and will fail about an hour from now"
        );
    }

    let state = State {
        access_token: token.to_string(),
        refresh_token: refresh,
        expires_at: token_shape.expires_at,
        imported_at: Some(now_secs()),
        token_kind: Some(token_shape.kind.to_string()),
        refreshed_at: None,
        refresh_count: None,
        refresh_intent: None,
        refresh_refused_at: None,
    };
    if !dry_run {
        state.save(&client.config.state_path)?;
    }

    Ok(ImportReport {
        dry_run,
        verified: true,
        length: token_shape.length,
        kind: token_shape.kind,
        expires_at: state.expires_at,
        refresh_present: state.refresh_token.is_some(),
        refresh_length: state.refresh_token.as_deref().map(str::len).unwrap_or(0),
        state_path: client.config.state_path.clone(),
    })
}

#[derive(Debug, Clone)]
pub struct ImportReport {
    pub dry_run: bool,
    pub verified: bool,
    pub length: usize,
    pub kind: &'static str,
    pub expires_at: Option<i64>,
    pub refresh_present: bool,
    pub refresh_length: usize,
    pub state_path: std::path::PathBuf,
}

impl ImportReport {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "dry_run": self.dry_run,
            "verified": self.verified,
            "stored": !self.dry_run,
            "token_present": true,
            "token_length": self.length,
            "token_kind": self.kind,
            "expires_at": self.expires_at,
            "refresh_token_present": self.refresh_present,
            "refresh_token_length": self.refresh_length,
            "state_path": self.state_path.display().to_string(),
        })
    }
}

/// What a renewal produced, plus the new state it was written into.
#[derive(Debug, Clone)]
pub struct RefreshReport {
    pub dry_run: bool,
    pub refreshed: bool,
    /// True when the previous token was already usable, so no request was made.
    pub skipped_fresh: bool,
    pub access_length: usize,
    pub refresh_length: usize,
    pub expires_at: Option<i64>,
    pub state_path: std::path::PathBuf,
}

impl RefreshReport {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "dry_run": self.dry_run,
            "refreshed": self.refreshed,
            "skipped_fresh": self.skipped_fresh,
            "token_present": true,
            "token_length": self.access_length,
            "refresh_token_present": self.refresh_length > 0,
            "refresh_token_length": self.refresh_length,
            "expires_at": self.expires_at,
            "state_path": self.state_path.display().to_string(),
        })
    }
}

/// Whether the stored session needs renewal now.
pub fn needs_refresh(state: &State) -> bool {
    if state.access_token.is_empty() || state.refresh_token.is_none() {
        return false; // nothing to renew with; the caller decides
    }
    match state.expires_at {
        // Unknown expiry: try once, because a stale token will 401 anyway.
        None => true,
        Some(exp) => exp - now_secs() <= EXPIRY_MARGIN_SECS,
    }
}

/// Exchange a refresh token for a new session and persist it atomically.
///
/// Order of operations, and why each step exists:
///
/// 1. Take the cross-process lock, so two commands cannot both send a grant
///    for the same token.
/// 2. Re-read the state from disk. Whoever held the lock before may have just
///    renewed, and the in-memory copy is then stale.
/// 3. If a previous attempt left an unresolved intent, stop instead of sending:
///    that token may already be consumed, and sending it again is exactly what
///    burns the session.
/// 4. Write the intent to disk *before* the request leaves. If this process
///    dies mid-flight, the next run sees the record and refuses to resend.
/// 5. Send once, with no retry.
/// 6. Persist the rotated pair before returning, so a caller that stops here
///    has already stored it.
pub fn refresh(client: &Client, dry_run: bool) -> AppResult<RefreshReport> {
    let state = &client.state;
    let Some(refresh_token) = state.refresh_token.clone() else {
        return Err(AppError::auth(
            "no refresh token is stored; run `auth import-token --refresh-token ...` \
             or `auth import-adb`",
        ));
    };
    if refresh_token.trim().is_empty() {
        return Err(AppError::auth("the stored refresh token is empty"));
    }
    if dry_run {
        return Ok(RefreshReport {
            dry_run: true,
            refreshed: false,
            skipped_fresh: false,
            access_length: state.access_token.len(),
            refresh_length: refresh_token.len(),
            expires_at: state.expires_at,
            state_path: client.config.state_path.clone(),
        });
    }

    refresh_locked(client, false)
}

/// The real renewal, with the lock held and a deliberate override available.
///
/// `force` is the operator's way out of an ambiguous intent: it says "I know
/// the previous attempt may have consumed this token; send anyway". Nothing
/// else bypasses the guard.
fn refresh_locked(client: &Client, force: bool) -> AppResult<RefreshReport> {
    let _lock = crate::lock::Lock::acquire(&client.config.state_path)?;

    // Step 2: the file, not the copy this process started with.
    let current = State::load(&client.config.state_path)?;
    let Some(refresh_token) = current.refresh_token.clone() else {
        return Err(AppError::auth("no refresh token is stored"));
    };

    // Step 2a: a refused token is dead. Sending it again cannot succeed and
    // only churns the service, so stop until a new session is imported.
    if !force {
        if let Some(refused_at) = current.refresh_refused_at {
            return Err(AppError::auth(format!(
                "the stored refresh token was refused at {refused_at}; take a new session with \
                 `auth import-adb` (or resend once deliberately with `auth refresh --force`)"
            )));
        }
    }

    // Step 2b: someone else may have renewed while this process waited for the
    // lock. Their token is now the only live one, so sending this one would
    // either fail or burn the series. Report the stored session instead.
    if !force && current.access_token != client.state.access_token && !needs_refresh(&current) {
        return Ok(RefreshReport {
            dry_run: false,
            refreshed: false,
            skipped_fresh: true,
            access_length: current.access_token.len(),
            refresh_length: current.refresh_token.as_deref().map(str::len).unwrap_or(0),
            expires_at: current.expires_at,
            state_path: client.config.state_path.clone(),
        });
    }

    // Step 3: an unresolved intent blocks the send.
    if !force {
        if let Some(intent) = current.refresh_intent.as_ref() {
            // A successful renewal bumps the count and clears the intent, so
            // an unchanged count proves the stored token is the one that was
            // sent and may have been consumed.
            if intent.refresh_count_before == current.refresh_count.unwrap_or(0) {
                return Err(AppError::not_sent(format!(
                    "a renewal sent {}s ago never received a response, so the stored \
                     refresh token may already be consumed; refusing to send it again. \
                     Run `auth status --verify`: if the access token still works, keep using \
                     it; otherwise take a fresh session with `auth import-adb`, or send once \
                     more deliberately with `auth refresh --force`",
                    now_secs() - intent.started_at
                )));
            }
            // The count moved on, so a later renewal already succeeded and its
            // token is in the file. Drop the stale record and continue.
        }
    }

    // Step 4a: refuse before writing the intent when the request cannot
    // leave. A configuration fault is not an ambiguous attempt.
    if client.config.publishable_key.trim().is_empty() {
        return Err(AppError::usage(
            "no publishable key is configured, and the auth service requires one; \
             set `publishable_key` in config.toml or POYP_PUBLISHABLE_KEY",
        ));
    }

    // Step 4b: write the intent before the request can leave.
    let mut pending = current.clone();
    pending.refresh_intent = Some(crate::state::RefreshIntent {
        started_at: now_secs(),
        refresh_count_before: current.refresh_count.unwrap_or(0),
    });
    pending.save(&client.config.state_path)?;

    // Step 5: one attempt, no retry.
    let outcome = exchange(client, &refresh_token, &current);
    match outcome {
        Ok(next) => {
            // Step 6: the rotation is stored before this function returns.
            next.save(&client.config.state_path)?;
            Ok(RefreshReport {
                dry_run: false,
                refreshed: true,
                skipped_fresh: false,
                access_length: next.access_token.len(),
                refresh_length: next.refresh_token.as_deref().map(str::len).unwrap_or(0),
                expires_at: next.expires_at,
                state_path: client.config.state_path.clone(),
            })
        }
        Err(e) => {
            // The intent must survive only when the token might have been
            // consumed. Three cases differ, and conflating them either burns
            // the session or deadlocks it:
            //
            // * Auth (2): the service answered and refused. The token is dead
            //   either way, so the intent is cleared and the refusal recorded.
            // * NotSent (3): the request never left this host. The token was
            //   not consumed, so keeping the intent would block a safe retry.
            // * Unknown/Api: the request may have reached the service. Keep the
            //   intent; that is what stops the next run from resending.
            if e.exit == Exit::Auth {
                let mut refused = State::load(&client.config.state_path)?;
                refused.refresh_intent = None;
                refused.refresh_refused_at = Some(now_secs());
                let _ = refused.save(&client.config.state_path);
            } else if e.exit == Exit::NotSent || e.exit == Exit::Usage {
                // Nothing left this host, so the token cannot have been
                // consumed and the next attempt must be allowed.
                let mut safe = State::load(&client.config.state_path)?;
                safe.refresh_intent = None;
                let _ = safe.save(&client.config.state_path);
            }
            Err(e)
        }
    }
}

/// Force a renewal even when a previous attempt left an ambiguous intent.
pub fn refresh_force(client: &Client, dry_run: bool) -> AppResult<RefreshReport> {
    if dry_run {
        return refresh(client, true);
    }
    refresh_locked(client, true)
}

/// Perform the grant and return the state to persist, without writing it.
///
/// Kept separate so `auth import-adb` can renew from a device-supplied refresh
/// token that is not yet in the state file.
pub fn exchange(client: &Client, refresh_token: &str, previous: &State) -> AppResult<State> {
    if client.config.publishable_key.trim().is_empty() {
        // A missing key is a local configuration fault, not a refused credential.
        // Classifying it as Auth would mark the stored token refused and stop
        // every later attempt, which is exactly the dead end this fix removes.
        return Err(AppError::usage(
            "no publishable key is configured, and the auth service requires one; \
             set `publishable_key` in config.toml or POYP_PUBLISHABLE_KEY",
        ));
    }
    let url = format!(
        "{}/auth/v1/token?grant_type=refresh_token",
        client.config.auth_url
    );
    let call = Call {
        method: "POST".into(),
        url,
        body: Some(serde_json::json!({ "refresh_token": refresh_token })),
        bearer: None,
        api_key: Some(client.config.publishable_key.clone()),
    };
    let response = client.transport().send(&call)?;

    if !(200..300).contains(&response.status) {
        // A rejected refresh token ends renewal for this session. The state
        // file is left alone so `auth status` can still describe it.
        let detail = refresh_error(&response.body);
        return Err(AppError::auth(format!(
            "the refresh token was refused (HTTP {}): {detail}",
            response.status
        )));
    }

    let body: Value = serde_json::from_str(&response.body)
        .map_err(|e| AppError::api(format!("the refresh response is not JSON: {e}")))?;
    let access = body
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::api("the refresh response carries no access_token"))?;
    let rotated = body
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let expires_at = body
        .get("expires_at")
        .and_then(Value::as_i64)
        .or_else(|| shape(access).expires_at)
        .or_else(|| {
            body.get("expires_in")
                .and_then(Value::as_i64)
                .map(|secs| now_secs() + secs)
        });

    Ok(State {
        access_token: access.to_string(),
        // Keep the previous token only when the server did not rotate.
        refresh_token: rotated.or_else(|| previous.refresh_token.clone()),
        expires_at,
        imported_at: previous.imported_at.or(Some(now_secs())),
        token_kind: Some(shape(access).kind.to_string()),
        refreshed_at: Some(now_secs()),
        refresh_count: Some(previous.refresh_count.unwrap_or(0).saturating_add(1)),
        // The response resolved the intent: the new token is now the only one
        // the service will accept, and the record of the attempt is obsolete.
        refresh_intent: None,
        refresh_refused_at: None,
    })
}

fn refresh_error(body: &str) -> String {
    if let Ok(v) = serde_json::from_str::<Value>(body) {
        if let Some(m) = v.get("msg").and_then(Value::as_str) {
            // The service answers "Already Used" when a refresh token was
            // consumed elsewhere. Say what that means instead of only quoting
            // the code, because the fix is to take a fresh session.
            if m.contains("Already Used") {
                return format!("{m} — take a fresh session with `auth import-adb`");
            }
            return m.to_string();
        }
        if let Some(m) = v.get("message").and_then(Value::as_str) {
            return m.to_string();
        }
        if let Some(code) = v.get("error_code").and_then(Value::as_str) {
            return code.to_string();
        }
    }
    format!("{} bytes", body.len())
}

/// Renew when the stored session is expired or within the margin, returning the
/// state a request should use.
///
/// This runs at most once, strictly before the single request it precedes. It
/// is never a retry of a request that already failed, so a write cannot be
/// replayed because of a token problem: `None` means "use the stored state
/// as-is", `Some((state, report))` means "the file was rewritten; use this".
///
/// Two outcomes are deliberate:
///
/// * A refused refresh token is an `Auth` error and nothing is sent.
/// * An unresolved earlier attempt is a `NotSent` error and nothing is sent.
///
/// Neither is a hard failure the caller should treat as "no session"; both say
/// *no request was sent*, which is what a write needs to hear.
pub fn ensure_state(client: &Client) -> AppResult<Option<(State, RefreshReport)>> {
    // Read the file: another process may already have renewed while this one
    // was starting up.
    let on_disk = State::load(&client.config.state_path).unwrap_or_default();
    if !needs_refresh(&on_disk) {
        if on_disk.access_token != client.state.access_token {
            let report = RefreshReport {
                dry_run: false,
                refreshed: false,
                skipped_fresh: true,
                access_length: on_disk.access_token.len(),
                refresh_length: on_disk.refresh_token.as_deref().map(str::len).unwrap_or(0),
                expires_at: on_disk.expires_at,
                state_path: client.config.state_path.clone(),
            };
            return Ok(Some((on_disk, report)));
        }
        return Ok(None);
    }
    let report = refresh(client, false)?;
    let state = State::load(&client.config.state_path)?;
    Ok(Some((state, report)))
}

/// Non-secret view of the stored session.
#[derive(Debug, Clone)]
pub struct StatusReport {
    pub present: bool,
    pub token_length: usize,
    pub token_kind: Option<String>,
    pub refresh_present: bool,
    pub refresh_length: usize,
    pub expires_at: Option<i64>,
    pub seconds_left: Option<i64>,
    pub state_path: std::path::PathBuf,
    pub verified: Option<bool>,
    pub verify_status: Option<u16>,
    pub refreshed_at: Option<i64>,
    pub refresh_count: Option<u32>,
    /// True when the stored token is expired or inside the renewal margin.
    pub renewal_due: bool,
    /// True when a renewal was sent but never resolved, so the stored refresh
    /// token may already be consumed.
    pub refresh_unresolved: bool,
    /// Unix seconds of the last refusal, when the service rejected the token.
    pub refresh_refused_at: Option<i64>,
    /// Why renewal cannot run right now, when it cannot. `None` means a
    /// renewal would be attempted.
    pub renewal_blocked: Option<&'static str>,
}

impl StatusReport {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "authenticated": self.present,
            "token_present": self.present,
            "token_length": self.token_length,
            "token_kind": self.token_kind,
            "refresh_token_present": self.refresh_present,
            "refresh_token_length": self.refresh_length,
            "expires_at": self.expires_at,
            "seconds_left": self.seconds_left,
            "renewal_due": self.renewal_due,
            "renewable": self.refresh_present && self.renewal_blocked.is_none(),
            "refreshed_at": self.refreshed_at,
            "refresh_count": self.refresh_count,
            "refresh_unresolved": self.refresh_unresolved,
            "refresh_refused_at": self.refresh_refused_at,
            "renewal_blocked": self.renewal_blocked,
            "state_path": self.state_path.display().to_string(),
            "verified": self.verified,
            "verify_status": self.verify_status,
        })
    }
}

/// Why a renewal cannot run right now, if it cannot.
///
/// Three blocks are possible, and each has a different fix:
/// a missing auth key (configuration), a token the service already refused
/// (take a new session), and an unresolved earlier attempt (decide with
/// `--force` or import again).
pub fn renewal_blocked(publishable_key: &str, state: &State) -> Option<&'static str> {
    if publishable_key.trim().is_empty() {
        return Some("no publishable key configured");
    }
    if state.refresh_refused_at.is_some() {
        return Some("the stored refresh token was refused");
    }
    if state.has_unresolved_refresh() {
        return Some("an earlier renewal never received a response");
    }
    None
}

/// Report on the stored session without printing any of its values.
pub fn status(client: &Client, verify: bool) -> AppResult<StatusReport> {
    let state = &client.state;
    let mut report = StatusReport {
        present: !state.is_empty(),
        token_length: state.access_token.len(),
        token_kind: state.token_kind.clone(),
        refresh_present: state.refresh_token.is_some(),
        refresh_length: state.refresh_token.as_deref().map(str::len).unwrap_or(0),
        expires_at: state.expires_at,
        seconds_left: state.seconds_left(now_secs()),
        state_path: client.config.state_path.clone(),
        verified: None,
        verify_status: None,
        refreshed_at: state.refreshed_at,
        refresh_count: state.refresh_count,
        renewal_due: needs_refresh(state),
        refresh_unresolved: state.has_unresolved_refresh(),
        refresh_refused_at: state.refresh_refused_at,
        renewal_blocked: renewal_blocked(&client.config.publishable_key, state),
    };
    if verify && report.present {
        let verdict = validate(client, &state.access_token)?;
        match verdict {
            TokenVerdict::Accepted => report.verified = Some(true),
            TokenVerdict::Rejected { status, .. } => {
                report.verified = Some(false);
                report.verify_status = Some(status);
            }
        }
    }
    Ok(report)
}

/// Delete the stored session.
pub fn logout(client: &Client) -> AppResult<bool> {
    let existed = !client.state.is_empty() || client.config.state_path.exists();
    State::remove(&client.config.state_path)?;
    Ok(existed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_shape_is_detected_without_verification() {
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3OTU3OTQ1ODV9.sig";
        let s = shape(token);
        assert_eq!(s.kind, "jwt");
        assert_eq!(s.expires_at, Some(1795794585));
        assert_eq!(s.length, token.len());
    }

    #[test]
    fn opaque_shape_has_no_expiry() {
        let s = shape("not.a.jwt.at.all");
        assert_eq!(s.kind, "opaque");
        assert_eq!(s.expires_at, None);
    }

    #[test]
    fn base64url_decodes_url_safe_alphabet() {
        let decoded = base64url_decode("eyJleHAiOjF9").unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), r#"{"exp":1}"#);
    }

    #[test]
    fn empty_token_is_rejected_by_shape() {
        assert_eq!(shape("").kind, "opaque");
    }

    #[test]
    fn renewal_margin_matches_the_bundled_client() {
        // 3 ticks of 30 s.
        assert_eq!(EXPIRY_MARGIN_SECS, 90);
    }

    #[test]
    fn needs_refresh_uses_the_margin() {
        let now = now_secs();
        let base = State {
            access_token: "a".into(),
            refresh_token: Some("r".into()),
            expires_at: Some(now + 3600),
            ..Default::default()
        };
        assert!(!needs_refresh(&base));

        let soon = State {
            expires_at: Some(now + 60),
            ..base.clone()
        };
        assert!(needs_refresh(&soon));

        let expired = State {
            expires_at: Some(now - 5),
            ..base.clone()
        };
        assert!(needs_refresh(&expired));

        // Without a refresh token there is nothing to do.
        let no_refresh = State {
            refresh_token: None,
            expires_at: Some(now - 5),
            ..base.clone()
        };
        assert!(!needs_refresh(&no_refresh));

        // An unknown expiry asks for one attempt.
        let unknown = State {
            expires_at: None,
            ..base
        };
        assert!(needs_refresh(&unknown));
    }
}
