//! Cross-process exclusive lock around session renewal.
//!
//! Surveying the issue: two commands started at the same time both see an
//! expired token, both send the refresh grant, and the slower one overwrites
//! the faster one's rotation (or trips the service's reuse detection). The lock
//! makes exactly one of them send; the others wait, re-read the state, and
//! find the renewal already done.
//!
//! The lock is a sibling file created with `create_new`, which is atomic on
//! every platform this ships for. A lock left behind by a killed process is
//! reclaimed only after it is clearly stale, and the file records the PID and
//! start time so a future reader can judge that.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::error::{AppError, AppResult};
use crate::state::now_secs;

/// A stale lock is reclaimed after this long. It must exceed the transport
/// timeout, because a slow-but-alive renewal still holds a valid lock.
const STALE_AFTER_SECS: i64 = 180;

/// How long a second process waits for the first one's renewal to finish.
const WAIT_BUDGET: Duration = Duration::from_secs(30);

/// Sibling path for the lock of a given state file.
pub fn lock_path(state_path: &Path) -> PathBuf {
    let mut name = state_path
        .file_name()
        .map(|s| s.to_os_string())
        .unwrap_or_default();
    name.push(".lock");
    state_path.with_file_name(name)
}

pub struct Lock {
    path: PathBuf,
    acquired: bool,
}

impl Lock {
    /// Acquire the lock, or fail with a "someone else is renewing" error.
    ///
    /// Waiting is deliberate: the common case is two commands racing on an
    /// expired token, and the loser should reuse the winner's fresh session
    /// rather than send a second grant.
    pub fn acquire(state_path: &Path) -> AppResult<Lock> {
        let path = lock_path(state_path);
        let deadline = Instant::now() + WAIT_BUDGET;

        loop {
            match try_create(&path) {
                Ok(()) => {
                    return Ok(Lock {
                        path,
                        acquired: true,
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    if reclaim_if_stale(&path) {
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(AppError::not_sent(format!(
                            "another poyp process is renewing the session (lock {}); \
                             nothing was sent. Retry once it finishes",
                            path.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
                Err(e) => {
                    return Err(AppError::usage(format!(
                        "cannot create lock {}: {e}",
                        path.display()
                    )))
                }
            }
        }
    }

    /// Release the lock. Dropping the guard does the same; this exists for
    /// call sites that want the release to happen at a known point.
    pub fn release(mut self) {
        self.drop_lock();
    }

    fn drop_lock(&mut self) {
        if self.acquired {
            let _ = fs::remove_file(&self.path);
            self.acquired = false;
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        self.drop_lock();
    }
}

fn try_create(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let _ = writeln!(
        file,
        "{{\"pid\":{},\"at\":{}}}",
        std::process::id(),
        now_secs()
    );
    Ok(())
}

/// Remove a lock that is provably abandoned, and report whether it was.
fn reclaim_if_stale(path: &Path) -> bool {
    let age_secs = match fs::metadata(path).and_then(|m| m.modified()) {
        Ok(m) => {
            let secs = m
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            now_secs() - secs
        }
        Err(_) => return false,
    };
    if age_secs <= STALE_AFTER_SECS {
        return false;
    }
    fs::remove_file(path).is_ok()
}

/// Read the PID recorded in a lock file, for diagnostics. Never used to kill.
pub fn lock_owner(path: &Path) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(text.trim()).ok()?;
    value.get("pid")?.as_u64().map(|p| p as u32)
}

/// Create a lock file directly, for tests that need to simulate a holder.
#[cfg(test)]
pub fn plant(path: &Path) -> AppResult<std::fs::File> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| AppError::usage(format!("cannot plant lock: {e}")))?;
    let _ = writeln!(
        file,
        "{{\"pid\":{},\"at\":{}}}",
        std::process::id(),
        now_secs()
    );
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("poyp-lock-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn lock_path_is_a_sibling_of_the_state_file() {
        let p = lock_path(Path::new("/tmp/session.json"));
        assert_eq!(p, Path::new("/tmp/session.json.lock"));
    }

    #[test]
    fn a_second_acquisition_is_refused_not_silently_granted() {
        let dir = tmp_dir("excl");
        let state = dir.join("session.json");
        let first = Lock::acquire(&state).expect("first lock");
        // The second call would block for the whole wait budget; use the
        // underlying create to prove exclusivity without a 30 s test.
        assert!(try_create(&lock_path(&state)).is_err());
        drop(first);
        assert!(try_create(&lock_path(&state)).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn release_removes_the_file() {
        let dir = tmp_dir("release");
        let state = dir.join("session.json");
        let lock = Lock::acquire(&state).expect("lock");
        let path = lock_path(&state);
        assert!(path.exists());
        lock.release();
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stale_lock_is_reclaimed() {
        let dir = tmp_dir("stale");
        let state = dir.join("session.json");
        let path = lock_path(&state);
        let _ = plant(&path).expect("plant");
        // Backdate it well past the reclaim threshold.
        let old = std::time::SystemTime::now() - Duration::from_secs(STALE_AFTER_SECS as u64 + 60);
        let _ = filetime_set(&path, old);
        assert!(reclaim_if_stale(&path), "a stale lock must be reclaimed");
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fresh_lock_is_not_reclaimed() {
        let dir = tmp_dir("fresh");
        let state = dir.join("session.json");
        let path = lock_path(&state);
        let _ = plant(&path).expect("plant");
        assert!(!reclaim_if_stale(&path));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn owner_pid_is_readable() {
        let dir = tmp_dir("owner");
        let state = dir.join("session.json");
        let path = lock_path(&state);
        let _ = plant(&path).expect("plant");
        assert_eq!(lock_owner(&path), Some(std::process::id()));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Set a file's mtime without a dependency. Windows and unix both expose
    /// this through `File::set_modified` only on newer toolchains, so write the
    /// time by recreating the file with an older timestamp where possible.
    fn filetime_set(path: &Path, when: std::time::SystemTime) -> std::io::Result<()> {
        let file = OpenOptions::new().write(true).open(path)?;
        file.set_modified(when)
    }
}
