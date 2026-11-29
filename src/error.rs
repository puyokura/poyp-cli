//! Process exit codes.
//!
//! The numeric values are part of the CLI contract and are asserted in tests.
//! They separate "the request was never sent" from "the request may have
//! landed" so a caller can decide whether a retry is safe.

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// Success.
    Ok = 0,
    /// Usage, configuration or local I/O problem; nothing was sent.
    Usage = 1,
    /// The server rejected the credential; carry a new token.
    Auth = 2,
    /// Not sent (connection never established, or the method is idempotent and
    /// the failure happened in transit). Retrying is safe.
    NotSent = 3,
    /// The request may have reached the server and its outcome is unknown.
    /// Do not retry blindly; check state first.
    Unknown = 4,
    /// The server answered with a definitive non-2xx response.
    Api = 5,
    /// The confirmation gate was not satisfied, or the dry run ended here.
    Confirmation = 6,
}

impl Exit {
    pub fn code(self) -> i32 {
        self as i32
    }
}

#[derive(Debug)]
pub struct AppError {
    pub exit: Exit,
    pub message: String,
}

impl AppError {
    pub fn new(exit: Exit, message: impl Into<String>) -> Self {
        Self {
            exit,
            message: message.into(),
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(Exit::Usage, message)
    }
    pub fn auth(message: impl Into<String>) -> Self {
        Self::new(Exit::Auth, message)
    }
    pub fn not_sent(message: impl Into<String>) -> Self {
        Self::new(Exit::NotSent, message)
    }
    pub fn unknown(message: impl Into<String>) -> Self {
        Self::new(Exit::Unknown, message)
    }
    pub fn api(message: impl Into<String>) -> Self {
        Self::new(Exit::Api, message)
    }
    pub fn confirmation(message: impl Into<String>) -> Self {
        Self::new(Exit::Confirmation, message)
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for AppError {}

pub type AppResult<T> = Result<T, AppError>;
