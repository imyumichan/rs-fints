//! Pure-Rust FinTS 3.0 PIN/TAN client library for German banks.
//!
//! `rs-fints` implements a sans-I/O FinTS 3.0 protocol core with pluggable async
//! transport, exact decimal arithmetic, strict secret redaction/zeroization, and
//! caller-driven dialog state transitions.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

pub mod banks;
pub mod error;
pub mod formats;
pub mod jobs;
pub mod return_code;
pub mod secret;
#[cfg(feature = "trace")]
pub mod trace;
pub mod transport;
pub mod types;

#[cfg(feature = "tooling")]
pub mod protocol;
#[cfg(not(feature = "tooling"))]
#[allow(dead_code)]
pub(crate) mod protocol;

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

pub use banks::directory::{BankDirectory, BankEntry, CsvBankDirectory};
pub use banks::quirks::{Quirk, QuirkPipeline};
pub use banks::{
    BankConfig, BankProfile, BookingIdSource, InitMode, TanOverride, UserIdRule, profile_for_blz,
};
pub use error::{
    BankError, ErrorCategory, FinTSError, OrderKind, Result, TransportError, TransportErrorKind,
};
pub use formats::{
    Counterparty, FetchCompleteness, RawDocument, StatementFormat, StatementResult, Transaction,
    TransactionStatus, TxDetail,
};
pub use jobs::open::{Opened, fetch_tan_media, open, synchronise};
pub use jobs::transactions::FetchOptions;
pub use jobs::{CancelOutcome, Completed, Dialog, PendingResume, ResumableJob, Resume, Step};
pub use protocol::params::{Bpd, TanMedium, TanMethod, Upd, accounts_from_upd};
pub use protocol::session::{
    PAUSED_DIALOG_FORMAT, PausedDialog, PendingJobState, PendingTanMeta, PendingTransactionsState,
    SESSION_STATE_FORMAT, SessionState,
};
pub use protocol::tan::{TanChallenge, TanRejection, TaskReference};
pub use protocol::{BankClient, BankClientBuilder};
pub use return_code::{Notice, ResponseCodes, ReturnCode, ReturnCodeKind, ReturnCodeScope};
pub use secret::{Pin, Tan};
pub use segments::balance::{AccountBalance, BalanceEntry};
pub use segments::tan::{TanMedia, TanProcess};
pub use segments::transactions::SepaAccount;
#[cfg(feature = "trace")]
pub use trace::{
    MaskedExchange, MaskedTrace, RecordingTransport, ReplayTransport, TRACE_FORMAT, TraceMasker,
    mask_fints_message,
};
#[cfg(feature = "http")]
pub use transport::HttpTransport;
pub use transport::{BoxFuture, Transport};
pub use types::{
    Account, AccountCapabilities, AccountKey, Bic, Blz, Clock, Credentials, Currency, DateRange,
    Iban, Money, ProductId, ProductVersion, SecurityFunction, SystemClock, SystemId, UserId,
};
pub use wire::WireError;
