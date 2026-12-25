//! Structured error taxonomy for `rs-fints`.
//!
//! Every fallible operation in this crate returns [`Result<T>`] (`std::result::Result<T, FinTSError>`).
//!
//! # Handling Bank Errors
//!
//! When a bank responds with one or more `9xxx` return codes, `rs-fints` selects the most
//! actionable code via FinTS priority rules (see [`crate::ResponseCodes::primary_error`]),
//! maps it to an [`ErrorCategory`], and returns [`FinTSError::Bank`]:
//!
//! | [`ErrorCategory`] | Typical Codes | Recommended Caller Action |
//! |---|---|---|
//! | [`ErrorCategory::WrongPin`] | `9942`, `9910` | Prompt user for credentials; avoid automated retries to prevent account lockout. |
//! | [`ErrorCategory::AccountLocked`] | `9930`, `9931` | Stop retrying; instruct user to unlock online banking with their bank. |
//! | [`ErrorCategory::WrongTan`] | `9941` | When retryable, `Dialog::submit_tan` returns `Step::NeedTan` with `challenge.rejected`; only fatal `9941` surfaces here. |
//! | [`ErrorCategory::TanExpired`] / [`ErrorCategory::TanAlreadyUsed`] | `9951`, `9943` | Restart the order to obtain a fresh TAN challenge. |
//! | [`ErrorCategory::InvalidSystemId`] | `9391` | Reset `system_id` and re-run [`crate::synchronise`]. |
//! | [`ErrorCategory::ScaRequired`] | `9075` | `rs-fints` retries once automatically and learns the requirement (except in PIN-only `"999"` dialogs such as the `ing` preset, which neither learn nor retry); if accompanied by `9800`, reopen dialog with updated [`crate::SessionState`]. |
//! | [`ErrorCategory::Temporary`] | `9040`, `9955`, `9999` | Retry later with backoff. |
//! | [`ErrorCategory::OutcomeUnknown`] | `9000` | Treat status as indeterminate; do not assume success or failure blindly. |
//!
//! # Handling Transport Errors
//!
//! Network, TLS, redirect, and framing errors are wrapped in [`FinTSError::Transport`]
//! with a structured [`TransportErrorKind`] (e.g., [`TransportErrorKind::RedirectBlocked`]
//! when a server attempts an HTTP `3xx` redirect on a PIN-bearing request).

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::return_code::ReturnCode;
use crate::wire::WireError;

/// Convenience result alias for `rs-fints` operations.
pub type Result<T> = std::result::Result<T, FinTSError>;

/// FinTS business order categories used during BPD version negotiation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OrderKind {
    /// Account balance query (`HKSAL` / `HISAL`).
    Balance,
    /// CAMT.052 statement query (`HKCAZ` / `HICAZ`).
    CamtTransactions,
    /// Legacy SWIFT MT940 statement query (`HKKAZ` / `HIKAZ`).
    Mt940Transactions,
    /// TAN media discovery (`HKTAB` / `HITAB`).
    TanMedia,
    /// SEPA account connection query (`HKSPA` / `HISPA`).
    SepaAccounts,
    /// Two-step TAN control segment (`HKTAN` / `HITAN`).
    Tan,
}

impl fmt::Display for OrderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Balance => "HKSAL (Balance)",
            Self::CamtTransactions => "HKCAZ (CAMT Transactions)",
            Self::Mt940Transactions => "HKKAZ (MT940 Transactions)",
            Self::TanMedia => "HKTAB (TAN Media)",
            Self::SepaAccounts => "HKSPA (SEPA Accounts)",
            Self::Tan => "HKTAN (TAN)",
        };
        f.write_str(name)
    }
}

/// High-level semantic classification of a bank-returned `9xxx` error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCategory {
    /// PIN or user credential rejected (e.g., `9942`, `9910`).
    WrongPin,
    /// Account or access is locked (e.g., `9930`, `9931`).
    AccountLocked,
    /// Submitted TAN was invalid (e.g., `9941`).
    WrongTan,
    /// Challenge or TAN expired (e.g., `9951`).
    TanExpired,
    /// TAN was already consumed (e.g., `9943`).
    TanAlreadyUsed,
    /// Bank rejected the cached `system_id` (`9391`); caller must resynchronise.
    InvalidSystemId,
    /// Strong Customer Authentication is required (`9075`).
    ScaRequired,
    /// Transient server or processing condition that may succeed on retry.
    Temporary,
    /// Requested job or feature is not supported by the bank or account.
    Unsupported,
    /// Order outcome is unknown (e.g., `9000`); do not blindly retry mutating orders.
    OutcomeUnknown,
    /// Any other bank-reported error.
    Other,
}

/// Classification of transport-layer failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportErrorKind {
    /// DNS hostname resolution failed.
    Dns,
    /// TCP connection establishment failed.
    Connect,
    /// TLS handshake or certificate verification failed.
    Tls,
    /// Request or response timed out.
    Timeout,
    /// Server returned a non-2xx HTTP status code.
    HttpStatus(u16),
    /// Server responded with an HTTP `3xx` redirect, which is blocked for PIN safety.
    RedirectBlocked(u16),
    /// Configured URL does not use HTTPS (and is not explicitly permitted).
    InsecureUrl,
    /// Response body could not be Base64-decoded.
    Base64Decode,
    /// Uncategorized transport failure.
    Other,
}

impl fmt::Display for TransportErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns => f.write_str("DNS resolution error"),
            Self::Connect => f.write_str("connection error"),
            Self::Tls => f.write_str("TLS error"),
            Self::Timeout => f.write_str("request timed out"),
            Self::HttpStatus(code) => write!(f, "HTTP status {code}"),
            Self::RedirectBlocked(code) => write!(f, "HTTP redirect {code} blocked"),
            Self::InsecureUrl => f.write_str("insecure non-HTTPS URL rejected"),
            Self::Base64Decode => f.write_str("response Base64 decode failed"),
            Self::Other => f.write_str("transport error"),
        }
    }
}

/// Error returned by a `Transport` implementation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{kind}: {message}")]
pub struct TransportError {
    /// Structured error classification.
    pub kind: TransportErrorKind,
    /// Human-readable diagnostic message (must never contain credentials).
    pub message: String,
}

impl TransportError {
    /// Create a new [`TransportError`] with the given kind and message.
    #[must_use]
    pub fn new(kind: TransportErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Bank-returned error bundle selected from `HIRMG`/`HIRMS` return codes.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("bank error ({category:?}): {primary}")]
pub struct BankError {
    /// Highest-priority `9xxx` error selected from the bank response.
    pub primary: ReturnCode,
    /// High-level semantic error category derived from `primary`.
    pub category: ErrorCategory,
    /// Complete list of all return codes (`0xxx`/`3xxx`/`9xxx`) in the response.
    pub all_codes: Vec<ReturnCode>,
}

impl BankError {
    /// Return all codes reported by the bank in the failing response.
    #[must_use]
    pub fn all_codes(&self) -> &[ReturnCode] {
        &self.all_codes
    }
}

/// Top-level error type for all `rs-fints` operations.
#[derive(Debug, Error)]
pub enum FinTSError {
    /// Caller supplied invalid configuration or input parameters.
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),

    /// Low-level FinTS 3.0 wire syntax error.
    #[error("wire codec error: {0}")]
    Wire(#[from] WireError),

    /// Bank returned a malformed or incomplete FinTS response.
    #[error("invalid bank response: {0}")]
    InvalidResponse(String),

    /// Failed to encode or decode a typed FinTS segment.
    #[error("segment codec error: {0}")]
    Codec(String),

    /// Bank Parameter Data (BPD) is missing; synchronise before issuing orders.
    #[error("bank parameter data (BPD) is missing; synchronise first")]
    NoBpd,

    /// Bank and client have no common segment version for the requested order.
    #[error(
        "version mismatch for {order}: bank offered {offered:?}, client implements {implemented:?}"
    )]
    VersionMismatch {
        /// Order that failed version negotiation.
        order: OrderKind,
        /// Segment versions advertised in the bank's BPD.
        offered: Vec<u16>,
        /// Segment versions implemented by `rs-fints`.
        implemented: Vec<u16>,
    },

    /// Bank rejected the message or order with one or more `9xxx` return codes.
    #[error(transparent)]
    Bank(Box<BankError>),

    /// Transport-layer failure while exchanging FinTS messages.
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),

    /// Persisted session or paused-dialog JSON has an unsupported or invalid format.
    #[error("invalid persisted state format: {0}")]
    StateFormat(String),

    /// Attempted to thaw a paused dialog with mismatched bank, URL, or user identity.
    #[error("paused dialog mismatch: {0}")]
    ThawMismatch(String),

    /// Decoupled TAN polling reached the bank's maximum allowed poll count.
    #[error("decoupled TAN polling exceeded bank limit of {max_polls} polls")]
    DecoupledMaxPolls {
        /// Maximum poll count advertised by the bank in `HITANS`.
        max_polls: u32,
    },

    /// Requested operation is not supported by the bank or account.
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),

    /// Operation was called in an invalid dialog lifecycle state.
    #[error("invalid dialog state: {0}")]
    InvalidState(String),

    /// Account addressing data required by the negotiated segment version is missing.
    #[error("account addressing error: {0}")]
    Addressing(String),

    /// Failed to parse a financial payload (CAMT.052, MT940, etc.).
    #[error("payload parse error: {0}")]
    Parse(String),

    /// Bank returned a touchdown token that was already seen in this pagination loop.
    #[error("pagination cycle detected: repeated touchdown token")]
    PaginationCycle,

    /// Statement pagination exceeded the configured page limit.
    #[error("pagination limit exceeded after {max_pages} pages")]
    PaginationLimitExceeded {
        /// Maximum number of pages permitted by `FetchOptions`.
        max_pages: usize,
    },

    /// Outgoing segment is not permitted on a read-only FinTS dialog.
    #[error("segment '{segment}' is not permitted on a read-only dialog")]
    ReadOnlyViolation {
        /// Disallowed outgoing FinTS segment code (e.g., `HKCCS`, `HKIPZ`).
        segment: String,
    },
}
