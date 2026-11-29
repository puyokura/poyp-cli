//! Configuration and state file locations.
//!
//! Defaults follow OS conventions:
//!   Windows  %APPDATA%<sep>poyp
//!   macOS    ~/Library/Application Support/poyp
//!   Linux    $XDG_CONFIG_HOME/poyp (or ~/.config/poyp)
//!
//! Overrides, highest priority first: `--config`/`--state` flags, then
//! `POYP_CONFIG`/`POYP_STATE`, then the OS default. Nothing outside these paths
//! is written.

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::error::{AppError, AppResult};

#[derive(Debug, Clone)]
pub struct Config {
    /// Where `config.toml` lives.
    pub config_path: PathBuf,
    /// Where the auth state lives.
    pub state_path: PathBuf,
    /// Base URL of the application API, without a trailing slash.
    pub base_url: String,
    /// Base URL of the auth service, without a trailing slash.
    pub auth_url: String,
    /// Per-request timeout in seconds.
    pub timeout_secs: u64,
    /// Project name used in the `x-client-info` header.
    pub client_info: String,
    /// Public publishable key the auth service requires in an `apikey` header.
    /// Empty when not configured; session renewal then fails with a hint.
    pub publishable_key: String,
    /// Package name `auth import-adb` reads from, when not given on the command
    /// line. There is no built-in default.
    pub package: Option<String>,
}

/// Unknown keys are rejected rather than ignored: a typo in `config.toml`
/// should fail loudly instead of silently falling back to a default host.
#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_info: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub publishable_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// Service endpoints this client targets, so it works with no config file.
/// Both are overridable.
pub const DEFAULT_BASE_URL: &str = "https://api.poyp.app/api";
pub const DEFAULT_AUTH_URL: &str = "https://auth.poyp.app";
pub const DEFAULT_CLIENT_INFO: &str = "poyp-app";
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
/// Placeholder key used only by unit tests, which never reach the network.
pub const TEST_PUBLISHABLE_KEY: &str = "sb_publishable_placeholder-for-tests";

fn os_config_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("poyp");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("poyp");
        }
    }
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
        return PathBuf::from(xdg).join("poyp");
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".config").join("poyp");
    }
    PathBuf::from(".poyp")
}

/// Resolve every path involved in a run, honouring flags and environment.
pub fn resolve(config_flag: Option<&Path>, state_flag: Option<&Path>) -> AppResult<Config> {
    let default_dir = os_config_dir();
    let config_path = match config_flag {
        Some(p) => p.to_path_buf(),
        None => match env::var_os("POYP_CONFIG") {
            Some(p) => PathBuf::from(p),
            None => default_dir.join("config.toml"),
        },
    };
    let state_path = match state_flag {
        Some(p) => p.to_path_buf(),
        None => match env::var_os("POYP_STATE") {
            Some(p) => PathBuf::from(p),
            None => default_dir.join("session.json"),
        },
    };

    let file = load_file_config(&config_path)?;

    let base_url = file
        .base_url
        .or_else(|| env::var("POYP_BASE_URL").ok())
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
        .trim_end_matches('/')
        .to_string();
    let auth_url = file
        .auth_url
        .or_else(|| env::var("POYP_AUTH_URL").ok())
        .unwrap_or_else(|| DEFAULT_AUTH_URL.to_string())
        .trim_end_matches('/')
        .to_string();
    let timeout_secs = file
        .timeout_secs
        .unwrap_or(DEFAULT_TIMEOUT_SECS)
        .clamp(1, 600);
    let client_info = file
        .client_info
        .unwrap_or_else(|| DEFAULT_CLIENT_INFO.to_string());
    let publishable_key = file
        .publishable_key
        .or_else(|| env::var("POYP_PUBLISHABLE_KEY").ok())
        .unwrap_or_default();

    let package = file.package.or_else(|| env::var("POYP_PACKAGE").ok());

    Ok(Config {
        config_path,
        state_path,
        base_url,
        auth_url,
        timeout_secs,
        client_info,
        publishable_key,
        package,
    })
}

/// A configuration for tests and for the mock server: explicit paths and hosts,
/// no filesystem or environment lookup.
pub fn explicit(
    config_path: PathBuf,
    state_path: PathBuf,
    base_url: &str,
    auth_url: &str,
) -> Config {
    Config {
        config_path,
        state_path,
        base_url: base_url.trim_end_matches('/').to_string(),
        auth_url: auth_url.trim_end_matches('/').to_string(),
        timeout_secs: 5,
        client_info: DEFAULT_CLIENT_INFO.to_string(),
        publishable_key: TEST_PUBLISHABLE_KEY.to_string(),
        package: None,
    }
}

pub fn load_file_config(path: &Path) -> AppResult<FileConfig> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str(&text)
            .map_err(|e| AppError::usage(format!("cannot parse {}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(FileConfig::default()),
        Err(e) => Err(AppError::usage(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

/// Write a file through a temporary sibling + rename so an interrupted run
/// cannot leave a truncated file behind.
pub fn write_atomic(path: &Path, bytes: &[u8], private: bool) -> AppResult<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::usage(format!("cannot create {}: {e}", parent.display())))?;
            restrict_dir(parent);
        }
    }
    let tmp = path.with_extension("tmp-write");
    {
        let mut f = fs::File::create(&tmp)
            .map_err(|e| AppError::usage(format!("cannot create {}: {e}", tmp.display())))?;
        f.write_all(bytes)
            .map_err(|e| AppError::usage(format!("cannot write {}: {e}", tmp.display())))?;
        f.flush().ok();
    }
    if private {
        restrict_file(&tmp);
    }
    fs::rename(&tmp, path)
        .map_err(|e| AppError::usage(format!("cannot replace {}: {e}", path.display())))?;
    Ok(())
}

#[cfg(unix)]
fn restrict_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) {}

#[cfg(unix)]
fn restrict_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o700);
        let _ = fs::set_permissions(path, perms);
    }
}

#[cfg(not(unix))]
fn restrict_dir(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_trailing_slash() {
        let file = FileConfig {
            base_url: Some("https://example.test/api/".into()),
            ..Default::default()
        };
        assert_eq!(
            file.base_url.unwrap().trim_end_matches('/'),
            "https://example.test/api"
        );
    }

    #[test]
    fn unknown_config_key_is_rejected() {
        let err = toml::from_str::<FileConfig>("base_url = \"x\"\nbogus = 1\n");
        assert!(err.is_err(), "unknown keys must fail");
    }

    #[test]
    fn atomic_write_creates_parent() {
        let dir = std::env::temp_dir().join("poyp-config-test");
        let path = dir.join("nested").join("x.toml");
        let _ = fs::remove_dir_all(&dir);
        write_atomic(&path, b"a = 1\n", true).expect("write");
        assert_eq!(fs::read_to_string(&path).unwrap(), "a = 1\n");
        let _ = fs::remove_dir_all(&dir);
    }
}
