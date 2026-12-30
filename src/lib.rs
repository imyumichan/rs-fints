//! Pure-Rust FinTS 3.0 PIN/TAN client library for German banks.
//!
//! `rs-fints` implements a sans-I/O FinTS 3.0 banking protocol core with a
//! pluggable async [`Transport`], exact `rust_decimal::Decimal` financial arithmetic,
//! strict secret redaction and zeroization, and caller-driven Strong Customer
//! Authentication (SCA) state transitions.
//!
//! # Features
//!
//! - Synchronisation (`HKSYN:3` / `HISYN:4`) and BPD/UPD caching ([`synchronise`])
//! - Two-step TAN method negotiation (`HITANS:5–7`, `HKTAN:6–7`) and TAN media discovery
//!   ([`fetch_tan_media`], `HKTAB:4–5`)
//! - Dialog initialization (`HKIDN:2`, `HKVVB:3`) with login SCA support ([`open`])
//! - SEPA account discovery and enrichment ([`Dialog::fetch_sepa_accounts`], `HKSPA:1–3`)
//! - Account balances ([`Dialog::balance`], `HKSAL:5–7`)
//! - Booked and pending transactions ([`Dialog::transactions`]) via ISO 20022
//!   `CAMT.052.001.02`–`.08` (`HKCAZ:1`) or SWIFT `MT940`/`MT942` (`HKKAZ:5–7`) with
//!   `3040` pagination, cycle detection, and partial-failure preservation
//! - Cross-process dialog suspension and resumption ([`Dialog::freeze`] / [`Dialog::thaw`])
//! - Structurally masked trace recording and offline replay (`trace` feature)
//!
//! # Prerequisites: DK Product Registration
//!
//! German FinTS 3.0 servers require every client application to transmit a Deutsche
//! Kreditwirtschaft (DK) registered Product ID ([`ProductId`], max 25 characters) and
//! version ([`ProductVersion`], max 5 characters) in `HKVVB:3`. Register your application
//! with the DK FinTS registration portal before connecting to production banks.
//!
//! # Typical Workflow
//!
//! 1. Construct a [`BankConfig`] (manually or via [`CsvBankDirectory`]) and build a
//!    [`BankClient`] using [`BankClient::builder`].
//! 2. Load a persisted [`SessionState`] (or create a fresh [`SessionState::new`]).
//! 3. If `!state.can_skip_sync()`, call [`synchronise`] to obtain a bank-assigned
//!    [`SystemId`], BPD/UPD, and `3920` allowed [`SecurityFunction`] codes.
//! 4. Pick a two-step [`SecurityFunction`] from `state.allowed_security_functions` and
//!    (when [`TanMethod::needs_tan_medium`] is `true`) discover a medium name with
//!    [`fetch_tan_media`], storing both on `state.tan_method` and `state.tan_medium`.
//! 5. Open a dialog with [`open`], drive any [`Step::NeedTan`] challenge via
//!    [`Dialog::submit_tan`] or [`Dialog::poll`], execute banking jobs
//!    ([`Dialog::fetch_sepa_accounts`], [`Dialog::balance`], [`Dialog::transactions`]),
//!    and finish with [`Dialog::end`] to persist the updated [`SessionState`].
//!
//! # Quick Start
//!
//! ## Validating Inputs and Persisting Session State
//!
//! ```
//! use rs_fints::{BankConfig, Blz, DateRange, Iban, ProductId, ProductVersion, SessionState, UserId};
//! use jiff::civil::Date;
//!
//! let blz = Blz::new("12030000")?;
//! let iban = Iban::new("de89 3704 0044 0532 0130 00")?;
//! assert_eq!(iban.as_str(), "DE89370400440532013000");
//!
//! let bank = BankConfig::new(blz.clone(), "https://fints.example/fints")?;
//! assert_eq!(bank.effective_profile().id, "default");
//!
//! let _product = ProductId::new("MYAPP0001")?;
//! let _version = ProductVersion::new("1.0")?;
//! let _range = DateRange::new(
//!     Some(Date::constant(2026, 1, 1)),
//!     Some(Date::constant(2026, 1, 31)),
//! )?;
//!
//! let state = SessionState::new(blz, UserId::new("alice")?);
//! assert!(!state.can_skip_sync());
//! let json = state.to_json()?;
//! let restored = SessionState::from_json(&json)?;
//! assert_eq!(state, restored);
//! # Ok::<(), rs_fints::FinTSError>(())
//! ```
//!
//! ## End-to-End Async Dialog with Caller-Driven SCA
//!
//! `rs-fints` never sleeps internally, reads stdin, or invokes hidden callbacks. Every
//! operation that can trigger Strong Customer Authentication returns [`Step<T>`]:
//!
//! ```no_run
//! use std::sync::Arc;
//! use rs_fints::{
//!     BankClient, BankConfig, Blz, Credentials, DateRange, Dialog, FetchOptions, Pin,
//!     ProductId, ProductVersion, SessionState, Step, Tan, Transport, UserId, open,
//!     synchronise,
//! };
//!
//! async fn run_sync_and_fetch(transport: Arc<dyn Transport>) -> rs_fints::Result<SessionState> {
//!     let blz = Blz::new("12030000")?;
//!     let bank = BankConfig::new(blz.clone(), "https://fints.example/fints")?;
//!     let client = BankClient::builder(
//!         ProductId::new("MYAPP0001")?,
//!         ProductVersion::new("1.0")?,
//!         bank,
//!     )
//!     .with_transport(transport)
//!     .build()?;
//!
//!     let creds = Credentials::new(UserId::new("alice")?, Pin::new("12345")?);
//!     let initial = SessionState::new(blz, creds.user_id.clone());
//!
//!     // 1. Synchronise once to obtain system_id, BPD, and allowed TAN methods.
//!     let mut state = synchronise(&client, &creds, &initial).await?.value;
//!     if let Some(sf) = state.allowed_security_functions.first().cloned() {
//!         state.tan_method = Some(sf);
//!     }
//!
//!     // 2. Open a normal dialog (may return Step::NeedTan for login SCA).
//!     let (mut dialog, step) = open(&client, &creds, &state).await?;
//!     let opened = match step {
//!         Step::Done(done) => done.value,
//!         Step::NeedTan { challenge, resume } => {
//!             if challenge.decoupled {
//!                 // Caller decides when to poll (respecting `challenge.not_before`).
//!                 match dialog.poll(resume).await? {
//!                     Step::Done(done) => done.value,
//!                     Step::NeedTan { .. } | _ => return dialog.end().await,
//!                 }
//!             } else {
//!                 let tan = Tan::new("123456")?;
//!                 match dialog.submit_tan(resume, &tan).await? {
//!                     Step::Done(done) => done.value,
//!                     Step::NeedTan { .. } | _ => return dialog.end().await,
//!                 }
//!             }
//!         }
//!         _ => return dialog.end().await,
//!     };
//!
//!     // 3. Query balance and statements for the first discovered account.
//!     if let Some(account) = opened.accounts.first().cloned() {
//!         if let Step::Done(bal) = dialog.balance(&account).await? {
//!             let _booked = bal.value.booked.money;
//!         }
//!         let _tx_step = dialog
//!             .transactions(&account, DateRange::unbounded(), FetchOptions::default())
//!             .await?;
//!     }
//!
//!     // 4. Cleanly close the dialog with HKEND:1 and return updated SessionState.
//!     dialog.end().await
//! }
//! ```
//!
//! ## Pausing and Resuming Across Processes (`freeze` / `thaw`)
//!
//! Stateless web backends and mobile apps can suspend an open [`Dialog`] while waiting
//! for a user to enter a TAN or approve a pushTAN notification:
//!
//! ```no_run
//! use rs_fints::{
//!     BankClient, Credentials, Dialog, FinTSError, PausedDialog, PendingResume, ResumableJob,
//!     Resume, Step, Tan,
//! };
//!
//! async fn advance<T: ResumableJob>(
//!     dialog: &mut Dialog,
//!     resume: Resume<T>,
//!     tan: Option<&Tan>,
//! ) -> rs_fints::Result<bool> {
//!     let step = match tan {
//!         Some(tan) => dialog.submit_tan(resume, tan).await?,
//!         None => dialog.poll(resume).await?,
//!     };
//!     Ok(matches!(step, Step::NeedTan { .. }))
//! }
//!
//! async fn resume_in_next_request(
//!     paused_json: &str,
//!     client: &BankClient,
//!     creds: &Credentials,
//!     tan: Option<&Tan>,
//! ) -> rs_fints::Result<Option<String>> {
//!     let paused = PausedDialog::from_json(paused_json)?;
//!     let (mut dialog, pending) = Dialog::thaw(paused, client, creds)?;
//!
//!     let still_pending = match pending {
//!         // After Open completes, callers can also run jobs before closing.
//!         Some(PendingResume::Open(resume)) => advance(&mut dialog, resume, tan).await?,
//!         Some(PendingResume::SepaAccounts(resume)) => advance(&mut dialog, resume, tan).await?,
//!         Some(PendingResume::Balance(resume)) => advance(&mut dialog, resume, tan).await?,
//!         Some(PendingResume::Transactions(resume)) => advance(&mut dialog, resume, tan).await?,
//!         None => false,
//!         _ => {
//!             return Err(FinTSError::UnsupportedOperation(
//!                 "unsupported pending resume variant".into(),
//!             ));
//!         }
//!     };
//!
//!     if still_pending {
//!         return Ok(Some(dialog.freeze()?.to_json()?));
//!     }
//!     let _state = dialog.end().await?;
//!     Ok(None)
//! }
//! ```
//!
//! # Security and Safety Guarantees
//!
//! - **No `unsafe` code:** the crate enforces `#![forbid(unsafe_code)]`.
//! - **No library panics:** `#![deny(clippy::unwrap_used, clippy::expect_used)]` applies
//!   to all non-test library code.
//! - **Zeroized, non-serializable secrets:** [`Pin`] and [`Tan`] wrap
//!   `zeroize::Zeroizing<String>`, never implement `serde::Serialize`, and redact their
//!   values in `Debug` and `Display`. Outgoing PIN/TAN wire buffers are also zeroized on drop.
//! - **Pure-Rust TLS & redirect blocking:** when the `http` feature is enabled,
//!   `HttpTransport` uses `rustls` exclusively (OpenSSL and `native-tls` are banned),
//!   unconditionally blocks all `3xx` redirects so PIN-bearing POST payloads are never
//!   forwarded, and rejects non-`https://` URLs before sending any bytes (with non-HTTP(S)
//!   schemes and non-loopback `http://` unconditionally blocked, and plaintext loopback
//!   `http://` to `127.0.0.1`, `[::1]`, or `localhost` permitted only via explicit opt-in
//!   `HttpTransport::allow_insecure_loopback_for_tests`).
//! - **Read-only wire allowlist:** `DialogCore::exchange_with_quirks` enforces an explicit
//!   allowlist of read-only FinTS business segments (and `HKTAN` referenced order codes)
//!   before envelope wrapping or transport I/O, rejecting disallowed segments with
//!   [`FinTSError::ReadOnlyViolation`].
//! - **State persistence security contract:** [`SessionState`] and [`PausedDialog`] never
//!   contain a PIN or TAN, but do contain bank metadata and dialog identifiers. Always
//!   encrypt and authenticate serialized JSON blobs (AEAD / HMAC bound to user/tenant
//!   identity) before persisting or storing them outside trusted memory.
//!
//! # Error Handling
//!
//! All fallible operations return [`Result<T>`] (`std::result::Result<T, FinTSError>`).
//! Bank-level `9xxx` rejections are surfaced as [`FinTSError::Bank`] carrying a
//! [`BankError`] whose [`BankError::primary`] code is chosen via FinTS priority rules
//! (credential errors before generic `9050`/`9800`) and classified into an
//! [`ErrorCategory`] for programmatic recovery (e.g., [`ErrorCategory::InvalidSystemId`]
//! signals that the caller must re-run [`synchronise`]).
//!
//! # Cargo Feature Flags
//!
//! | Feature | Default | Description |
//! |---|---|---|
//! | `http` | **Yes** | Enables built-in `HttpTransport` (`reqwest` + `rustls`, Base64 framing, redirect blocking). Disable with `default-features = false` for a pure sans-I/O build. |
//! | `trace` | No | Enables the `trace` module: best-effort structural trace masker (`mask_fints_message`, `TraceMasker`), `RecordingTransport`, and `ReplayTransport`. |
//! | `tooling` | No | Exposes low-level `protocol`, `segments`, and `wire` modules for diagnostics, custom codecs, and test harnesses. |
//!
//! # Module Map
//!
//! - [`jobs`] — [`Dialog`], [`Step`], [`Resume`], [`PendingResume`], [`synchronise`],
//!   [`open`], [`fetch_tan_media`], balances, and paginated statements
//! - [`types`] — validated domain types ([`Blz`], [`Iban`], [`Bic`], [`Money`], [`DateRange`],
//!   [`Account`], [`Credentials`], [`Clock`])
//! - [`secret`] — zeroized, redacted [`Pin`] and [`Tan`] wrappers
//! - [`formats`] — exact-decimal `CAMT.052` ([`formats::camt052`]), `MT940`/`MT942`
//!   ([`formats::mt940`]), and DK SEPA `:86:` ([`formats::tag86`]) parsers
//! - [`banks`] — generic default and opt-in [`BankProfile`] presets, [`BankConfig`],
//!   [`CsvBankDirectory`], and the 3-stage [`QuirkPipeline`]
//! - [`transport`] — object-safe async [`Transport`] trait and optional `HttpTransport`
//! - [`error`] & [`return_code`] — [`FinTSError`], [`BankError`], [`ErrorCategory`], and
//!   `HIRMG`/`HIRMS` return code parser
//! - `trace` *(feature = `trace`)* — structural trace masking, recording, and offline replay
//! - `protocol`, `segments`, `wire` *(feature = `tooling`)* — low-level FinTS 3.0 codecs

#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::dbg_macro
)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::dbg_macro
    )
)]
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
    BankConfig, BankProfile, BookingIdSource, InitMode, ProfileMaturity, TanOverride, UserIdRule,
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

// Compile-check Rust examples in top-level Markdown guides during `cargo test --doc`.
// Feature gates match each guide's snippets (`sca-and-session-lifecycle.md` is sans-I/O;
// `README.md`/`getting-started.md` require `http`; `troubleshooting.md` requires `http` + `trace`),
// so all guides are exercised under `--no-default-features`, default, and `--all-features` doctest runs.
#[cfg(doctest)]
mod external_docs {
    #[cfg(feature = "http")]
    #[doc = include_str!("../README.md")]
    mod readme {}

    #[cfg(feature = "http")]
    #[doc = include_str!("../docs/getting-started.md")]
    mod getting_started {}

    #[doc = include_str!("../docs/sca-and-session-lifecycle.md")]
    mod sca_and_session_lifecycle {}

    #[cfg(all(feature = "http", feature = "trace"))]
    #[doc = include_str!("../docs/troubleshooting.md")]
    mod troubleshooting {}
}
