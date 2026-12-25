//! 1-command masked FinTS 3.0 bank diagnostic CLI library facade (`fints-diagnose`).
//!
//! Built strictly on `rs-fints`'s stable public API (with the `trace` feature for
//! structural masking and offline replay, never `tooling`).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

pub mod args;
pub mod io;
pub mod output;
pub mod runner;

pub use args::{
    BalanceArgs, CliArgs, CliError, Command, DEFAULT_MAX_PAGES, DEFAULT_PRODUCT_VERSION,
    DEFAULT_REPLAY_PIN, DEFAULT_REPLAY_PRODUCT_ID, DEFAULT_REPLAY_URL, DEFAULT_REPLAY_USER,
    DiagnoseArgs, FetchArgs, FormatPreference, ParseOutcome, ProfilePreset, README_HELP_END_MARKER,
    README_HELP_START_MARKER, parse_args_from, usage_text,
};
pub use io::{
    BoxFuture, IoError, Prompt, Sleeper, TerminalPrompt, TokioSleeper, write_private_file,
};
pub use output::{
    AccountBalanceItem, AccountFetchItem, AccountSummary, AccountsReport, ActionRequiredReport,
    BalanceReport, CamtCapability, CapabilityMatrix, CliEnvelope, DateRangeSummary, DiagnoseReport,
    DialogOpenSummary, ErrorReport, FetchReport, HipinsSummary, MaskedAccountSummary,
    NoticeSummary, OUTPUT_SCHEMA, OrderCapability, OutputStatus, ProfileReport, RawDocumentBase64,
    ReturnCodeSummary, SessionSummary, TanMediaDiscoveryReport, TanMediumSummary, TanMethodSummary,
    TanOverrideReport, TanRejectionReport, format_account_label, format_profile_maturity,
    mask_account_number_display, mask_iban_display,
};
pub use runner::{CliExitCode, RunOutput, run_with_env, select_tan_method};
