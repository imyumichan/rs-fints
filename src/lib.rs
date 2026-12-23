//! Pure-Rust FinTS 3.0 PIN/TAN client library for German banks.
//!
//! `rs-fints` implements a sans-I/O FinTS 3.0 protocol core with pluggable async
//! transport, exact decimal arithmetic, strict secret redaction/zeroization, and
//! caller-driven dialog state transitions.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

pub mod error;
pub mod return_code;
pub mod secret;
pub mod types;

#[cfg(feature = "tooling")]
pub mod segments;
#[cfg(not(feature = "tooling"))]
#[allow(dead_code)]
pub(crate) mod segments;

#[cfg(feature = "tooling")]
pub mod wire;
#[cfg(not(feature = "tooling"))]
#[allow(dead_code)]
pub(crate) mod wire;

pub use error::{
    BankError, ErrorCategory, FinTSError, OrderKind, Result, TransportError, TransportErrorKind,
};
pub use return_code::{Notice, ResponseCodes, ReturnCode, ReturnCodeKind, ReturnCodeScope};
pub use secret::{Pin, Tan};
pub use types::{
    Account, AccountCapabilities, AccountKey, Bic, Blz, Clock, Credentials, Currency, DateRange,
    Iban, Money, ProductId, ProductVersion, SecurityFunction, SystemClock, SystemId, UserId,
};
pub use wire::WireError;
