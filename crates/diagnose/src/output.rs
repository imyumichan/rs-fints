//! Versioned `"fints-diagnose/1"` JSON output models and aligned plain-text renderers.
//!
//! [`DiagnoseReport`] is designed for issue reports: `user_id` and `system_id` are reduced
//! to booleans, IBANs and national account numbers are masked, account holder names and
//! bank-supplied mobile numbers are omitted, and `3072` user/customer ID parameters are
//! redacted. User-chosen TAN device names (`TanMediumSummary::name` /
//! `SessionSummary::selected_tan_medium`) are kept so callers can pass `--tan-medium`;
//! review them before posting `diagnose` output publicly.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rs_fints::{
    Account, AccountBalance, AccountCapabilities, BankProfile, BookingIdSource, Bpd, DateRange,
    ErrorCategory, FetchCompleteness, FinTSError, Iban, InitMode, Notice, OrderKind,
    ProfileMaturity, RawDocument, ReturnCode, SecurityFunction, SessionState, StatementFormat,
    TanChallenge, TanMedia, TanMedium, TanOverride, TanRejection, Transaction, TransactionStatus,
    UserIdRule,
};
use serde::{Deserialize, Serialize};

/// Versioned JSON schema identifier emitted by `fints-diagnose --json`.
pub const OUTPUT_SCHEMA: &str = "fints-diagnose/1";

/// High-level execution status inside [`CliEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputStatus {
    /// Command completed successfully (exit code `0`).
    Ok,
    /// Command completed with partial results (exit code `3`).
    Partial,
    /// TAN or decoupled approval is required in `--non-interactive` mode, or a decoupled
    /// challenge disallows automatic polling (`auto_polling_allowed == Some(false)`) (exit code `2`).
    ActionRequired,
    /// Command failed with a configuration, transport, protocol, or bank error (exit code `1`).
    Error,
}

/// Top-level versioned `"fints-diagnose/1"` JSON envelope emitted on `stdout`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliEnvelope<T> {
    /// Schema identifier (`"fints-diagnose/1"`).
    pub schema: String,
    /// Subcommand name (`"diagnose"`, `"accounts"`, `"balance"`, `"fetch"`, or `"cli"`).
    pub command: String,
    /// Execution status (`"ok"`, `"partial"`, `"action_required"`, `"error"`).
    pub status: OutputStatus,
    /// Path of the masked trace file written via `--trace-out`, if any.
    pub trace_written: Option<String>,
    /// Command-specific payload, when available (retained on partial/action_required/diagnose failures).
    pub data: Option<T>,
    /// Actionable TAN or decoupled approval details when `status == OutputStatus::ActionRequired`.
    pub action_required: Option<ActionRequiredReport>,
    /// Structured error details when `status == OutputStatus::Error` or partial failure occurred.
    pub error: Option<ErrorReport>,
}

impl<T> CliEnvelope<T> {
    /// Construct a new [`CliEnvelope`] tagged with [`OUTPUT_SCHEMA`].
    #[must_use]
    pub fn new(command: impl Into<String>, status: OutputStatus) -> Self {
        Self {
            schema: OUTPUT_SCHEMA.to_owned(),
            command: command.into(),
            status,
            trace_written: None,
            data: None,
            action_required: None,
            error: None,
        }
    }
}

const REDACTED_PARAM: &str = "<redacted>";

fn sanitize_code_parameters(code: &str, parameters: &[String]) -> Vec<String> {
    if code == "3072" {
        parameters
            .iter()
            .map(|p| {
                if p.is_empty() {
                    String::new()
                } else {
                    REDACTED_PARAM.to_owned()
                }
            })
            .collect()
    } else {
        parameters.to_vec()
    }
}

/// Single bank return code summary (`HIRMG` / `HIRMS`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnCodeSummary {
    /// 4-digit FinTS return code.
    pub code: String,
    /// Bank-supplied status text.
    pub text: String,
    /// Optional positional parameters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
}

impl From<&ReturnCode> for ReturnCodeSummary {
    fn from(rc: &ReturnCode) -> Self {
        Self {
            code: rc.code.clone(),
            text: rc.text.clone(),
            parameters: sanitize_code_parameters(&rc.code, &rc.parameters),
        }
    }
}

/// Non-fatal `3xxx` bank notice summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoticeSummary {
    /// 4-digit FinTS warning code.
    pub code: String,
    /// Bank-supplied notice text.
    pub text: String,
    /// Optional positional parameters.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parameters: Vec<String>,
}

impl From<&Notice> for NoticeSummary {
    fn from(n: &Notice) -> Self {
        Self {
            code: n.code.clone(),
            text: n.text.clone(),
            parameters: sanitize_code_parameters(&n.code, &n.parameters),
        }
    }
}

/// Structured error report included in JSON envelopes and per-account results.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReport {
    /// Machine-readable error kind (e.g. `"bank_error"`, `"transport_error"`, `"invalid_config"`).
    pub kind: String,
    /// Human-readable error message.
    pub message: String,
    /// Optional FinTS bank [`ErrorCategory`] label.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Optional primary `9xxx` FinTS return code.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_code: Option<String>,
    /// All return codes returned by the bank on a `FinTSError::Bank`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub return_codes: Vec<ReturnCodeSummary>,
}

impl ErrorReport {
    /// Construct a generic [`ErrorReport`] with the given `kind` and `message`.
    #[must_use]
    pub fn simple(kind: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            message: message.into(),
            category: None,
            primary_code: None,
            return_codes: Vec::new(),
        }
    }

    /// Convert a [`FinTSError`] into a structured [`ErrorReport`].
    #[must_use]
    pub fn from_fints_error(err: &FinTSError) -> Self {
        match err {
            FinTSError::Bank(bank_err) => Self {
                kind: "bank_error".to_owned(),
                message: bank_err.to_string(),
                category: Some(format_error_category(bank_err.category).to_owned()),
                primary_code: Some(bank_err.primary.code.clone()),
                return_codes: bank_err
                    .all_codes
                    .iter()
                    .map(ReturnCodeSummary::from)
                    .collect(),
            },
            FinTSError::Transport(_) => Self::simple("transport_error", err.to_string()),
            FinTSError::InvalidConfig(_) => Self::simple("invalid_config", err.to_string()),
            FinTSError::Wire(_) => Self::simple("wire_error", err.to_string()),
            FinTSError::InvalidResponse(_) => Self::simple("invalid_response", err.to_string()),
            FinTSError::Codec(_) => Self::simple("codec_error", err.to_string()),
            FinTSError::NoBpd => Self::simple("no_bpd", err.to_string()),
            FinTSError::VersionMismatch { .. } => Self::simple("version_mismatch", err.to_string()),
            FinTSError::StateFormat(_) => Self::simple("state_format", err.to_string()),
            FinTSError::ThawMismatch(_) => Self::simple("thaw_mismatch", err.to_string()),
            FinTSError::DecoupledMaxPolls { .. } => {
                Self::simple("decoupled_max_polls", err.to_string())
            }
            FinTSError::UnsupportedOperation(_) => {
                Self::simple("unsupported_operation", err.to_string())
            }
            FinTSError::InvalidState(_) => Self::simple("invalid_state", err.to_string()),
            FinTSError::Addressing(_) => Self::simple("addressing_error", err.to_string()),
            FinTSError::Parse(_) => Self::simple("parse_error", err.to_string()),
            FinTSError::PaginationCycle => Self::simple("pagination_cycle", err.to_string()),
            FinTSError::PaginationLimitExceeded { .. } => {
                Self::simple("pagination_limit_exceeded", err.to_string())
            }
            FinTSError::ReadOnlyViolation { .. } => {
                Self::simple("read_only_violation", err.to_string())
            }
        }
    }
}

/// Details of a retryable `9941` TAN rejection inside [`ActionRequiredReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanRejectionReport {
    /// FinTS return code (typically `"9941"`).
    pub code: String,
    /// Human-readable bank error text.
    pub text: String,
    /// Optional remaining TAN attempts reported by the bank.
    pub attempts_left: Option<u32>,
}

impl From<&TanRejection> for TanRejectionReport {
    fn from(rej: &TanRejection) -> Self {
        Self {
            code: rej.code.clone(),
            text: rej.text.clone(),
            attempts_left: rej.attempts_left,
        }
    }
}

/// Structured SCA continuation details returned when exit code `2` (`action_required`) occurs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequiredReport {
    /// Challenge kind: `"manual_tan"` or `"decoupled_approval"`.
    pub kind: String,
    /// Bank-assigned task reference (`Auftragsreferenz`).
    pub task_reference: String,
    /// `true` for decoupled pushTAN (`3955`), `false` for manual TAN (`0030`).
    pub decoupled: bool,
    /// Optional bank challenge prompt text.
    pub challenge_text: Option<String>,
    /// Whether `challenge_text` contains structured HTML-like markup.
    pub challenge_markup: bool,
    /// Optional media kind (`"image"`, `"flicker"`, or `"raw_hhduc"`).
    pub media_kind: Option<String>,
    /// Optional image MIME type when `media_kind == Some("image")`.
    pub media_mime_type: Option<String>,
    /// Optional media payload length in bytes.
    pub media_bytes_len: Option<usize>,
    /// Earliest recommended UTC timestamp before polling, if decoupled.
    pub not_before: Option<String>,
    /// Whether the bank permits automatic polling (`HITANS:7`).
    pub auto_polling_allowed: Option<bool>,
    /// Challenge expiration timestamp, if provided by the bank.
    pub valid_until: Option<String>,
    /// Remaining decoupled polls permitted, if bounded.
    pub polls_remaining: Option<u32>,
    /// Prior retryable `9941` rejection details, if any.
    pub rejected: Option<TanRejectionReport>,
    /// Actionable next-step guidance for the caller.
    pub hint: String,
}

impl ActionRequiredReport {
    /// Build an [`ActionRequiredReport`] from an active [`TanChallenge`].
    #[must_use]
    pub fn from_challenge(challenge: &TanChallenge, hint: impl Into<String>) -> Self {
        let (media_kind, media_mime_type, media_bytes_len) = match &challenge.media {
            Some(TanMedia::Image { mime_type, data }) => (
                Some("image".to_owned()),
                Some(mime_type.clone()),
                Some(data.len()),
            ),
            Some(TanMedia::Flicker(code)) => (Some("flicker".to_owned()), None, Some(code.len())),
            None => match &challenge.raw_hhduc {
                Some(raw) => (Some("raw_hhduc".to_owned()), None, Some(raw.len())),
                None => (None, None, None),
            },
        };

        Self {
            kind: if challenge.decoupled {
                "decoupled_approval".to_owned()
            } else {
                "manual_tan".to_owned()
            },
            task_reference: challenge.task_reference.as_str().to_owned(),
            decoupled: challenge.decoupled,
            challenge_text: challenge.challenge_text.clone(),
            challenge_markup: challenge.challenge_markup,
            media_kind,
            media_mime_type,
            media_bytes_len,
            not_before: challenge.not_before.map(|ts| ts.to_string()),
            auto_polling_allowed: challenge.auto_polling_allowed,
            valid_until: challenge.valid_until.map(|dt| dt.to_string()),
            polls_remaining: challenge.polls_remaining,
            rejected: challenge.rejected.as_ref().map(TanRejectionReport::from),
            hint: hint.into(),
        }
    }
}

/// Serializable summary of an explicit per-order `HKTAN` override on [`BankProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanOverrideReport {
    /// FinTS order code (e.g. `"HKIDN"`, `"HKSAL"`).
    pub order_code: String,
    /// Override policy (`"always"` or `"never"`).
    pub policy: String,
}

/// Serializable summary of the active [`BankProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileReport {
    /// Stable profile identifier (e.g. `"dkb"`, `"ing"`, `"default"`).
    pub id: String,
    /// Verification maturity (`"provisional"` or `"verified"`).
    pub maturity: String,
    /// Dialog initialization mode (`"standard"` or `"direct_pin_only"`).
    pub init_mode: String,
    /// Security function used when `init_mode == "direct_pin_only"`.
    pub direct_pin_only_sec_func: Option<String>,
    /// Wire user-ID normalization rule.
    pub user_id_rule: String,
    /// Booking ID extraction strategy.
    pub booking_id_source: String,
    /// Explicit per-order `HKTAN` attachment overrides.
    pub tan_overrides: Vec<TanOverrideReport>,
}

impl ProfileReport {
    /// Build a [`ProfileReport`] from a [`BankProfile`].
    #[must_use]
    pub fn from_profile(profile: &BankProfile) -> Self {
        let (init_mode, direct_pin_only_sec_func) = match profile.init_mode {
            InitMode::Standard => ("standard".to_owned(), None),
            InitMode::DirectPinOnly { security_function } => (
                "direct_pin_only".to_owned(),
                Some(security_function.to_owned()),
            ),
        };

        let user_id_rule = match profile.user_id_rule {
            UserIdRule::AsIs => "as_is",
            UserIdRule::Append001If9Or10Digits => "append_001_if_9_or_10_digits",
        };

        let booking_id_source = match profile.booking_id_source {
            BookingIdSource::None => "none",
            BookingIdSource::CamtEntryAcctSvcrRef => "camt_entry_acct_svcr_ref",
        };

        let tan_overrides = profile
            .tan_overrides
            .iter()
            .map(|&(code, ov)| TanOverrideReport {
                order_code: code.to_owned(),
                policy: match ov {
                    TanOverride::Always => "always".to_owned(),
                    TanOverride::Never => "never".to_owned(),
                },
            })
            .collect();

        Self {
            id: profile.id.to_owned(),
            maturity: format_profile_maturity(profile.maturity).to_owned(),
            init_mode,
            direct_pin_only_sec_func,
            user_id_rule: user_id_rule.to_owned(),
            booking_id_source: booking_id_source.to_owned(),
            tan_overrides,
        }
    }
}

/// Map [`ProfileMaturity`] cleanly to lowercase JSON strings (`"provisional"` / `"verified"`).
#[must_use]
pub fn format_profile_maturity(maturity: ProfileMaturity) -> &'static str {
    match maturity {
        ProfileMaturity::Provisional => "provisional",
        ProfileMaturity::Verified => "verified",
        _ => "unknown",
    }
}

/// Redacted session state summary (never exposes raw `user_id` or `system_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Whether a user ID is configured (`true`; raw value intentionally redacted).
    pub has_user_id: bool,
    /// Whether the bank reported a changed user ID via `3072`.
    pub user_id_changed: bool,
    /// Whether the bank assigned a non-`"0"` `Kundensystem-ID` (raw value intentionally redacted).
    pub has_system_id: bool,
    /// Cached BPD version from `HIBPA:3`.
    pub bpd_version: u32,
    /// Cached UPD version from `HIUPA:4` (`0` = dialog-only / absent).
    pub upd_version: u32,
    /// Security functions allowed for this user via return code `3920`.
    pub allowed_security_functions: Vec<String>,
    /// Selected security function for normal dialog initialization.
    pub selected_tan_method: Option<String>,
    /// Selected TAN medium designation, if any.
    pub selected_tan_medium: Option<String>,
}

impl SessionSummary {
    /// Build a redacted [`SessionSummary`] from a [`SessionState`].
    #[must_use]
    pub fn from_state(state: &SessionState) -> Self {
        Self {
            has_user_id: !state.user_id.as_str().is_empty(),
            user_id_changed: state.previous_user_id.is_some(),
            has_system_id: !state.system_id.is_unassigned(),
            bpd_version: state.bpd_version,
            upd_version: state.upd_version,
            allowed_security_functions: state
                .allowed_security_functions
                .iter()
                .map(|sf| sf.as_str().to_owned())
                .collect(),
            selected_tan_method: state.tan_method.as_ref().map(|sf| sf.as_str().to_owned()),
            selected_tan_medium: state.tan_medium.clone(),
        }
    }
}

/// Version negotiation result for a single FinTS business [`OrderKind`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrderCapability {
    /// FinTS segment order code (`"HKSAL"`, `"HKCAZ"`, `"HKKAZ"`, `"HKSPA"`, `"HKTAB"`, `"HKTAN"`).
    pub order: String,
    /// Human-readable order description.
    pub description: String,
    /// Whether `rs-fints` and the bank share a mutually supported segment version.
    pub supported: bool,
    /// Highest negotiated segment version, if `supported == true`.
    pub negotiated_version: Option<u16>,
    /// Segment versions advertised by the bank's BPD.
    pub offered_versions: Vec<u16>,
    /// Segment versions implemented by `rs-fints`.
    pub implemented_versions: Vec<u16>,
    /// Whether `HIPINS:1` marks this order as requiring a TAN (`None` if not listed in `HIPINS`).
    pub hipins_tan_required: Option<bool>,
}

/// CAMT.052 capability details extracted from `HICAZS:1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CamtCapability {
    /// Highest supported `camt.052.001.02`–`.08` URN selected by `rs-fints`, if any.
    pub selected_supported_descriptor: Option<String>,
    /// Highest `camt.052.001.<NN>` URN advertised by the bank (even if > `.08`).
    pub highest_advertised_descriptor: Option<String>,
    /// All CAMT descriptors advertised in `HICAZS` (deduplicated).
    pub all_descriptors: Vec<String>,
    /// Maximum CAMT history horizon in days (`HICAZS`), if reported.
    pub days_stored: Option<u32>,
}

/// Decoded `HIPINS:1` summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HipinsSummary {
    /// Minimum PIN length advertised by `HIPINS`, if any.
    pub min_pin_len: Option<u32>,
    /// Maximum PIN length advertised by `HIPINS`, if any.
    pub max_pin_len: Option<u32>,
    /// Maximum TAN length advertised by `HIPINS`, if any.
    pub max_tan_len: Option<u32>,
    /// Deterministic sorted map of order code → `tan_required`.
    pub job_tan_required: BTreeMap<String, bool>,
}

/// `HITANS` two-step TAN method cross-referenced against return code `3920`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanMethodSummary {
    /// Security function code (e.g. `"921"`).
    pub sec_func: String,
    /// Human-readable procedure name.
    pub name: String,
    /// Technical procedure identifier.
    pub tech_id: String,
    /// Highest `HITANS` segment version providing this method.
    pub hitans_version: u16,
    /// TAN process variant.
    pub tan_process: String,
    /// Optional ZKA TAN procedure identifier.
    pub zka_id: Option<String>,
    /// Whether this security function appeared in the user's `3920` list.
    pub allowed_by_3920: bool,
    /// Negotiated `HKTAN` version (`6` or `7`) for this method, if supported.
    pub hktan_version: Option<u16>,
    /// Whether `HITANS` indicates decoupled pushTAN capability.
    pub decoupled_capable: bool,
    /// Raw TAN medium requirement (`0` = none, `1` = optional, `2` = required).
    pub tan_medium_req: u8,
    /// `true` when `tan_medium_req == 2`.
    pub needs_tan_medium: bool,
    /// Whether cancelling an active TAN task is allowed.
    pub cancel_allowed: bool,
    /// Maximum decoupled polls (`HITANS:7`), if advertised.
    pub max_polls: Option<u32>,
    /// Seconds to wait before the first decoupled poll (`HITANS:7`).
    pub wait_before_first_poll: Option<u32>,
    /// Seconds to wait between subsequent decoupled polls (`HITANS:7`).
    pub wait_before_next_poll: Option<u32>,
    /// Whether automatic polling is permitted (`HITANS:7`).
    pub auto_polling_allowed: Option<bool>,
}

/// Full BPD capability matrix built from [`Bpd`] and `3920` security functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityMatrix {
    /// Per-order version negotiation matrix across all read-only [`OrderKind`] variants.
    pub orders: Vec<OrderCapability>,
    /// CAMT.052 descriptors and history retention.
    pub camt: CamtCapability,
    /// Maximum MT940 history horizon in days (`HIKAZS`), if reported.
    pub mt940_days_stored: Option<u32>,
    /// Whether `HISPAS` allows national account details inside `KTI`.
    pub national_account_allowed: bool,
    /// Decoded `HIPINS:1` summary, if present.
    pub hipins: Option<HipinsSummary>,
    /// `HITANS` two-step TAN methods cross-referenced with `3920`.
    pub tan_methods: Vec<TanMethodSummary>,
    /// Codes and versions of non-critical BPD segments preserved as raw.
    pub unparsed_bpd_segments: Vec<String>,
}

impl CapabilityMatrix {
    /// Construct a [`CapabilityMatrix`] from parsed [`Bpd`] and `3920` allowed methods.
    #[must_use]
    pub fn from_bpd(bpd: &Bpd, allowed_3920: &[SecurityFunction]) -> Self {
        let orders = [
            (OrderKind::Balance, "HKSAL", "Account balance"),
            (OrderKind::CamtTransactions, "HKCAZ", "CAMT.052 statements"),
            (OrderKind::Mt940Transactions, "HKKAZ", "MT940 statements"),
            (OrderKind::SepaAccounts, "HKSPA", "SEPA accounts"),
            (OrderKind::TanMedia, "HKTAB", "TAN media discovery"),
            (OrderKind::Tan, "HKTAN", "Two-step TAN"),
        ]
        .into_iter()
        .map(|(kind, code, desc)| build_order_capability(bpd, kind, code, desc))
        .collect();

        let mut all_descriptors = Vec::new();
        for hicazs in &bpd.hicazs {
            for desc in &hicazs.camt_descriptors {
                if !all_descriptors.contains(desc) {
                    all_descriptors.push(desc.clone());
                }
            }
        }

        let camt = CamtCapability {
            selected_supported_descriptor: bpd
                .select_supported_camt052_descriptor()
                .map(str::to_owned),
            highest_advertised_descriptor: bpd.select_camt_descriptor().map(str::to_owned),
            all_descriptors,
            days_stored: bpd.days_stored_camt(),
        };

        let hipins = bpd.hipins.as_ref().map(|h| HipinsSummary {
            min_pin_len: h.min_pin_len,
            max_pin_len: h.max_pin_len,
            max_tan_len: h.max_tan_len,
            job_tan_required: h
                .job_tan_required
                .iter()
                .map(|(k, &v)| (k.clone(), v))
                .collect(),
        });

        let tan_methods = bpd
            .tan_methods
            .iter()
            .map(|m| TanMethodSummary {
                sec_func: m.sec_func.as_str().to_owned(),
                name: m.name.clone(),
                tech_id: m.tech_id.clone(),
                hitans_version: m.hitans_version,
                tan_process: m.tan_process.clone(),
                zka_id: m.zka_id.clone(),
                allowed_by_3920: allowed_3920.contains(&m.sec_func),
                hktan_version: bpd.negotiate_hktan_version(&m.sec_func).ok(),
                decoupled_capable: m.is_decoupled_capable(),
                tan_medium_req: m.tan_medium_req,
                needs_tan_medium: m.needs_tan_medium(),
                cancel_allowed: m.cancel_allowed,
                max_polls: m.max_polls,
                wait_before_first_poll: m.wait_before_first_poll,
                wait_before_next_poll: m.wait_before_next_poll,
                auto_polling_allowed: m.auto_polling_allowed,
            })
            .collect();

        let mut unparsed_bpd_segments = Vec::new();
        for seg in &bpd.unparsed_segments {
            let label = format!("{}:{}", seg.code, seg.version);
            if !unparsed_bpd_segments.contains(&label) {
                unparsed_bpd_segments.push(label);
            }
        }

        Self {
            orders,
            camt,
            mt940_days_stored: bpd.days_stored_mt940(),
            national_account_allowed: bpd.national_account_allowed(),
            hipins,
            tan_methods,
            unparsed_bpd_segments,
        }
    }
}

fn build_order_capability(
    bpd: &Bpd,
    kind: OrderKind,
    order_code: &str,
    description: &str,
) -> OrderCapability {
    let (mut offered, implemented): (Vec<u16>, Vec<u16>) = match kind {
        OrderKind::Balance => (
            bpd.hisals.iter().map(|s| s.version).collect(),
            vec![5, 6, 7],
        ),
        OrderKind::CamtTransactions => (bpd.hicazs.iter().map(|s| s.version).collect(), vec![1]),
        OrderKind::Mt940Transactions => (
            bpd.hikazs.iter().map(|s| s.version).collect(),
            vec![5, 6, 7],
        ),
        OrderKind::TanMedia => (bpd.hitabs.iter().map(|s| s.version).collect(), vec![4, 5]),
        OrderKind::SepaAccounts => (
            bpd.hispas.iter().map(|s| s.version).collect(),
            vec![1, 2, 3],
        ),
        OrderKind::Tan => (bpd.hitans_versions.clone(), vec![6, 7]),
    };
    offered.sort_unstable();
    offered.dedup();

    let negotiated_version = bpd.negotiate_version(kind).ok();
    let hipins_tan_required = bpd
        .hipins
        .as_ref()
        .and_then(|h| h.job_tan_required.get(order_code).copied());

    OrderCapability {
        order: order_code.to_owned(),
        description: description.to_owned(),
        supported: negotiated_version.is_some(),
        negotiated_version,
        offered_versions: offered,
        implemented_versions: implemented,
        hipins_tan_required,
    }
}

/// Summary of a discovered TAN medium (`HITAB`).
///
/// Bank-supplied mobile phone numbers (`TanMedium::mobile_masked`) are intentionally
/// omitted to avoid leaking partial phone numbers in diagnostic reports. Review
/// user-chosen device names (`name`) before sharing `diagnose` output publicly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanMediumSummary {
    /// Medium designation (`Bezeichnung des TAN-Mediums`).
    pub name: String,
    /// Optional medium class (`"M"`, `"G"`, `"A"`, ...).
    pub class: Option<String>,
    /// Optional medium status (`1` = active, `2` = available, `0` = used).
    pub status: Option<u8>,
    /// Optional associated security function code.
    pub security_function: Option<String>,
}

impl From<&TanMedium> for TanMediumSummary {
    fn from(m: &TanMedium) -> Self {
        Self {
            name: m.name.clone(),
            class: m.class.clone(),
            status: m.status,
            security_function: m
                .security_function
                .as_ref()
                .map(|sf| sf.as_str().to_owned()),
        }
    }
}

/// Outcome of the optional `fetch_tan_media` step during `diagnose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanMediaDiscoveryReport {
    /// Step status: `"ok"`, `"skipped"`, or `"error"`.
    pub status: String,
    /// Explanation when `status == "skipped"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Discovered TAN media entries.
    pub media: Vec<TanMediumSummary>,
    /// Error details when `status == "error"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorReport>,
}

impl TanMediaDiscoveryReport {
    /// Successful TAN media discovery outcome.
    #[must_use]
    pub fn ok(media: &[TanMedium]) -> Self {
        Self {
            status: "ok".to_owned(),
            reason: None,
            media: media.iter().map(TanMediumSummary::from).collect(),
            error: None,
        }
    }

    /// Skipped TAN media discovery outcome.
    #[must_use]
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            status: "skipped".to_owned(),
            reason: Some(reason.into()),
            media: Vec::new(),
            error: None,
        }
    }

    /// Failed TAN media discovery outcome.
    #[must_use]
    pub fn error(err: ErrorReport) -> Self {
        Self {
            status: "error".to_owned(),
            reason: None,
            media: Vec::new(),
            error: Some(err),
        }
    }
}

/// Masked account summary emitted by `diagnose` (no raw IBAN, account number, or owner name).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaskedAccountSummary {
    /// Masked IBAN (e.g. `"DE89****3000"`), if present.
    pub masked_iban: Option<String>,
    /// Masked national account number (e.g. `"****5678"`), if present.
    pub masked_account_number: Option<String>,
    /// Optional subaccount discriminator (`Unterkontomerkmal`).
    pub subaccount: Option<String>,
    /// ISO 4217 currency code, if reported.
    pub currency: Option<String>,
    /// Bank product name (e.g. `"Girokonto"`), if reported.
    pub product_name: Option<String>,
    /// Supported read-only capabilities and history horizon.
    pub capabilities: AccountCapabilities,
}

impl MaskedAccountSummary {
    /// Construct a masked summary from an [`Account`], hiding full IBAN, account number, and owner name.
    #[must_use]
    pub fn from_account(acct: &Account) -> Self {
        Self {
            masked_iban: acct.iban.as_ref().map(mask_iban_display),
            masked_account_number: acct
                .account_number
                .as_deref()
                .map(mask_account_number_display),
            subaccount: acct.subaccount.clone(),
            currency: acct.currency.as_ref().map(|c| c.as_str().to_owned()),
            product_name: acct.product_name.clone(),
            capabilities: acct.capabilities,
        }
    }
}

/// Mask an [`Iban`] for diagnostic display (`"DE89370400440532013000"` → `"DE89****3000"`).
#[must_use]
pub fn mask_iban_display(iban: &Iban) -> String {
    let raw = iban.as_str();
    if raw.len() <= 8 || !raw.is_ascii() {
        return "****".to_owned();
    }
    let prefix = &raw[..4];
    let suffix = &raw[raw.len() - 4..];
    format!("{prefix}****{suffix}")
}

/// Mask a national account number for diagnostic display (`"0012345678"` → `"****5678"`).
#[must_use]
pub fn mask_account_number_display(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= 4 || !trimmed.is_ascii() {
        return "****".to_owned();
    }
    let suffix = &trimmed[trimmed.len() - 4..];
    format!("****{suffix}")
}

/// Outcome of the normal dialog `open` step during `diagnose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DialogOpenSummary {
    /// Step status: `"ok"`, `"skipped"`, `"action_required"`, or `"error"`.
    pub status: String,
    /// Explanation when `status == "skipped"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Number of discovered accounts.
    pub account_count: usize,
    /// Masked account summaries (safe for issue reports).
    pub accounts: Vec<MaskedAccountSummary>,
    /// Unconsumed `3xxx` notices returned during `open`.
    pub notices: Vec<NoticeSummary>,
    /// Error details when `status == "error"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorReport>,
}

impl DialogOpenSummary {
    /// Successful dialog open summary with masked accounts.
    #[must_use]
    pub fn ok(accounts: &[Account], notices: &[Notice]) -> Self {
        Self {
            status: "ok".to_owned(),
            reason: None,
            account_count: accounts.len(),
            accounts: accounts
                .iter()
                .map(MaskedAccountSummary::from_account)
                .collect(),
            notices: notices.iter().map(NoticeSummary::from).collect(),
            error: None,
        }
    }

    /// Skipped dialog open summary.
    #[must_use]
    pub fn skipped(reason: impl Into<String>) -> Self {
        Self {
            status: "skipped".to_owned(),
            reason: Some(reason.into()),
            account_count: 0,
            accounts: Vec::new(),
            notices: Vec::new(),
            error: None,
        }
    }

    /// Action-required dialog open summary (paused on TAN in `--non-interactive` mode).
    #[must_use]
    pub fn action_required() -> Self {
        Self {
            status: "action_required".to_owned(),
            reason: None,
            account_count: 0,
            accounts: Vec::new(),
            notices: Vec::new(),
            error: None,
        }
    }

    /// Failed dialog open summary.
    #[must_use]
    pub fn error(err: ErrorReport) -> Self {
        Self {
            status: "error".to_owned(),
            reason: None,
            account_count: 0,
            accounts: Vec::new(),
            notices: Vec::new(),
            error: Some(err),
        }
    }
}

/// Output payload for the `diagnose` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnoseReport {
    /// Target bank 8-digit BLZ.
    pub blz: String,
    /// FinTS HTTPS endpoint URL.
    pub endpoint_url: String,
    /// Whether the invocation ran offline via `--replay`.
    pub replay_mode: bool,
    /// Whether `--sync-only` was requested.
    pub sync_only: bool,
    /// Bank display name from `HIBPA:3`, if BPD was returned.
    pub bank_name: Option<String>,
    /// Effective [`BankProfile`] settings and maturity.
    pub profile: ProfileReport,
    /// Redacted session state summary (`user_id` and `system_id` redacted to booleans).
    pub session: SessionSummary,
    /// BPD capability matrix, if BPD was returned.
    pub capabilities: Option<CapabilityMatrix>,
    /// Unconsumed `3xxx` notices from `synchronise`.
    pub sync_notices: Vec<NoticeSummary>,
    /// Optional `fetch_tan_media` outcome.
    pub tan_media_discovery: Option<TanMediaDiscoveryReport>,
    /// Optional normal dialog `open` outcome (with masked accounts).
    pub dialog_open: Option<DialogOpenSummary>,
}

/// Full discovered account entry emitted by the `accounts` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSummary {
    /// Normalized IBAN, if available.
    pub iban: Option<String>,
    /// Normalized SWIFT BIC, if available.
    pub bic: Option<String>,
    /// 8-digit BLZ, if available.
    pub blz: Option<String>,
    /// National account number, if available.
    pub account_number: Option<String>,
    /// Optional subaccount discriminator.
    pub subaccount: Option<String>,
    /// Account currency, if reported.
    pub currency: Option<String>,
    /// Account holder display name, if reported.
    pub owner_name: Option<String>,
    /// Bank product name, if reported.
    pub product_name: Option<String>,
    /// Supported read-only capabilities and history horizon.
    pub capabilities: AccountCapabilities,
}

impl From<&Account> for AccountSummary {
    fn from(acct: &Account) -> Self {
        Self {
            iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
            bic: acct.bic.as_ref().map(|b| b.as_str().to_owned()),
            blz: acct.blz.as_ref().map(|b| b.as_str().to_owned()),
            account_number: acct.account_number.clone(),
            subaccount: acct.subaccount.clone(),
            currency: acct.currency.as_ref().map(|c| c.as_str().to_owned()),
            owner_name: acct.owner_name.clone(),
            product_name: acct.product_name.clone(),
            capabilities: acct.capabilities,
        }
    }
}

/// Output payload for the `accounts` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountsReport {
    /// Target bank 8-digit BLZ.
    pub blz: String,
    /// Whether `HKSPA` SEPA account enrichment completed.
    pub sepa_enriched: bool,
    /// Discovered accounts.
    pub accounts: Vec<AccountSummary>,
    /// Unconsumed `3xxx` notices collected during discovery.
    pub notices: Vec<NoticeSummary>,
    /// Optional non-fatal error if `HKSPA` failed after `HIUPD` accounts were already obtained.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sepa_error: Option<ErrorReport>,
}

/// Per-account outcome inside [`BalanceReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountBalanceItem {
    /// Human-readable account identifier (IBAN or `BLZ/account_number`, with optional `:subaccount`).
    pub account_label: String,
    /// Account IBAN, if available.
    pub iban: Option<String>,
    /// National account number, if available.
    pub account_number: Option<String>,
    /// Subaccount discriminator, if present.
    pub subaccount: Option<String>,
    /// Product name from UPD, if available.
    pub product_name: Option<String>,
    /// Decoded balance when the query succeeded.
    pub balance: Option<AccountBalance>,
    /// Unconsumed `3xxx` notices from `HKSAL`.
    pub notices: Vec<NoticeSummary>,
    /// Per-account error when this account failed without dropping other accounts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorReport>,
}

/// Output payload for the `balance` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalanceReport {
    /// Target bank 8-digit BLZ.
    pub blz: String,
    /// Per-account balance query results.
    pub results: Vec<AccountBalanceItem>,
}

/// Inclusive civil date range summary inside [`FetchReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DateRangeSummary {
    /// Optional inclusive start date (`YYYY-MM-DD`).
    pub from: Option<String>,
    /// Optional inclusive end date (`YYYY-MM-DD`).
    pub to: Option<String>,
}

impl From<DateRange> for DateRangeSummary {
    fn from(range: DateRange) -> Self {
        Self {
            from: range.from().map(|d| d.to_string()),
            to: range.to().map(|d| d.to_string()),
        }
    }
}

/// Base64-encoded raw statement document emitted when `--include-raw` is passed to `fetch`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDocumentBase64 {
    /// Wire statement format (`Camt052`, `Mt940`, or `Mt942`).
    pub format: StatementFormat,
    /// `true` when returned in the pending/intraday slot.
    pub pending: bool,
    /// Standard Base64-encoded raw statement bytes.
    pub data_b64: String,
}

impl From<&RawDocument> for RawDocumentBase64 {
    fn from(doc: &RawDocument) -> Self {
        Self {
            format: doc.format,
            pending: doc.pending,
            data_b64: STANDARD.encode(&doc.bytes),
        }
    }
}

/// Per-account outcome inside [`FetchReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountFetchItem {
    /// Human-readable account identifier.
    pub account_label: String,
    /// Account IBAN, if available.
    pub iban: Option<String>,
    /// National account number, if available.
    pub account_number: Option<String>,
    /// Subaccount discriminator, if present.
    pub subaccount: Option<String>,
    /// Exact [`FetchCompleteness`] reported by `rs-fints`, if fetch returned a result.
    pub completeness: Option<FetchCompleteness>,
    /// Count of parsed transactions.
    pub transaction_count: usize,
    /// Count of raw statement documents received.
    pub raw_document_count: usize,
    /// Parsed transactions across all fetched pages.
    pub transactions: Vec<Transaction>,
    /// Base64-encoded raw statement documents (present only when `--include-raw` is set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_documents: Option<Vec<RawDocumentBase64>>,
    /// Unconsumed `3xxx` notices collected across pages.
    pub notices: Vec<NoticeSummary>,
    /// Per-account error if page 1 failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorReport>,
}

/// Output payload for the `fetch` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchReport {
    /// Target bank 8-digit BLZ.
    pub blz: String,
    /// Requested inclusive date range.
    pub date_range: DateRangeSummary,
    /// Per-account transaction fetch results.
    pub results: Vec<AccountFetchItem>,
}

/// Format a human-readable account label for `balance` and `fetch` results.
#[must_use]
pub fn format_account_label(acct: &Account) -> String {
    let base = if let Some(iban) = &acct.iban {
        iban.as_str().to_owned()
    } else if let (Some(blz), Some(num)) = (&acct.blz, &acct.account_number) {
        format!("{blz}/{num}")
    } else if let Some(num) = &acct.account_number {
        num.clone()
    } else {
        "unknown-account".to_owned()
    };

    match &acct.subaccount {
        Some(sub) if !sub.is_empty() => format!("{base}:{sub}"),
        _ => base,
    }
}

/// Serialize a [`CliEnvelope`] as pretty-printed JSON with a trailing newline.
#[must_use]
pub fn render_json_envelope<T: Serialize>(envelope: &CliEnvelope<T>) -> String {
    match serde_json::to_string_pretty(envelope) {
        Ok(mut s) => {
            s.push('\n');
            s
        }
        Err(err) => {
            let mut fallback: CliEnvelope<()> =
                CliEnvelope::new(envelope.command.clone(), OutputStatus::Error);
            fallback.trace_written.clone_from(&envelope.trace_written);
            fallback.error = Some(ErrorReport::simple("serialization_error", err.to_string()));
            let mut json = serde_json::to_string(&fallback).unwrap_or_else(|_| {
                "{\"schema\":\"fints-diagnose/1\",\"command\":\"cli\",\"status\":\"error\",\"trace_written\":null,\"data\":null,\"action_required\":null,\"error\":{\"kind\":\"serialization_error\",\"message\":\"failed to serialize JSON output\"}}".to_owned()
            });
            json.push('\n');
            json
        }
    }
}

/// Render a [`CliEnvelope<DiagnoseReport>`] as aligned plain text.
#[must_use]
pub fn render_text_diagnose(env: &CliEnvelope<DiagnoseReport>) -> String {
    let mut out = String::new();
    if let Some(report) = &env.data {
        let _ = writeln!(out, "FinTS Bank Diagnostic Report (BLZ {})", report.blz);
        let _ = writeln!(
            out,
            "Bank:          {}",
            report.bank_name.as_deref().unwrap_or("(unknown)")
        );
        let _ = writeln!(out, "Endpoint:      {}", report.endpoint_url);
        let _ = writeln!(
            out,
            "Profile:       {} [maturity: {}, init_mode: {}, user_id_rule: {}, booking_id: {}]",
            report.profile.id,
            report.profile.maturity,
            report.profile.init_mode,
            report.profile.user_id_rule,
            report.profile.booking_id_source
        );
        let _ = writeln!(
            out,
            "Session:       user_id={} system_id={} bpd_v={} upd_v={} tan_method={} tan_medium={}",
            if report.session.has_user_id {
                "set"
            } else {
                "unset"
            },
            if report.session.has_system_id {
                "assigned"
            } else {
                "unassigned"
            },
            report.session.bpd_version,
            report.session.upd_version,
            report.session.selected_tan_method.as_deref().unwrap_or("-"),
            report.session.selected_tan_medium.as_deref().unwrap_or("-"),
        );
        let _ = writeln!(
            out,
            "3920 Allowed:  {}",
            if report.session.allowed_security_functions.is_empty() {
                "(none)".to_owned()
            } else {
                report.session.allowed_security_functions.join(", ")
            }
        );

        if let Some(caps) = &report.capabilities {
            out.push('\n');
            out.push_str("Order Capabilities:\n");
            let rows: Vec<Vec<String>> = caps
                .orders
                .iter()
                .map(|o| {
                    vec![
                        o.order.clone(),
                        o.description.clone(),
                        if o.supported { "yes" } else { "no" }.to_owned(),
                        o.negotiated_version
                            .map_or_else(|| "-".to_owned(), |v| format!("v{v}")),
                        format_u16_list(&o.offered_versions),
                        match o.hipins_tan_required {
                            Some(true) => "yes".to_owned(),
                            Some(false) => "no".to_owned(),
                            None => "-".to_owned(),
                        },
                    ]
                })
                .collect();
            render_table(
                &mut out,
                &[
                    "ORDER",
                    "DESCRIPTION",
                    "SUPPORTED",
                    "NEGOTIATED",
                    "OFFERED",
                    "HIPINS_TAN",
                ],
                &rows,
            );

            out.push('\n');
            let _ = writeln!(
                out,
                "CAMT.052:      selected={} highest={} days_stored={}",
                caps.camt
                    .selected_supported_descriptor
                    .as_deref()
                    .unwrap_or("-"),
                caps.camt
                    .highest_advertised_descriptor
                    .as_deref()
                    .unwrap_or("-"),
                caps.camt
                    .days_stored
                    .map_or_else(|| "-".to_owned(), |d| d.to_string()),
            );
            let _ = writeln!(
                out,
                "MT940 / KTI:   mt940_days_stored={} national_account_allowed={}",
                caps.mt940_days_stored
                    .map_or_else(|| "-".to_owned(), |d| d.to_string()),
                caps.national_account_allowed,
            );

            if !caps.tan_methods.is_empty() {
                out.push('\n');
                out.push_str("TAN Methods (HITANS x 3920):\n");
                let tan_rows: Vec<Vec<String>> = caps
                    .tan_methods
                    .iter()
                    .map(|m| {
                        vec![
                            m.sec_func.clone(),
                            m.name.clone(),
                            format!("v{}", m.hitans_version),
                            m.hktan_version
                                .map_or_else(|| "-".to_owned(), |v| format!("v{v}")),
                            if m.allowed_by_3920 { "yes" } else { "no" }.to_owned(),
                            if m.decoupled_capable { "yes" } else { "no" }.to_owned(),
                            m.tan_medium_req.to_string(),
                        ]
                    })
                    .collect();
                render_table(
                    &mut out,
                    &[
                        "CODE",
                        "NAME",
                        "HITANS",
                        "HKTAN",
                        "3920",
                        "DECOUPLED",
                        "MEDIUM_REQ",
                    ],
                    &tan_rows,
                );
            }
        }

        if !report.sync_notices.is_empty() {
            out.push('\n');
            out.push_str("Sync notices:\n");
            for notice in &report.sync_notices {
                let _ = writeln!(out, "  - {} {}", notice.code, notice.text);
            }
        }

        if let Some(tm) = &report.tan_media_discovery {
            out.push('\n');
            let _ = writeln!(
                out,
                "TAN Media Discovery: {} ({} media)",
                tm.status,
                tm.media.len()
            );
            if let Some(reason) = &tm.reason {
                let _ = writeln!(out, "  Reason: {reason}");
            }
            for m in &tm.media {
                let _ = writeln!(
                    out,
                    "  - {} (class={}, status={}, sec_func={})",
                    m.name,
                    m.class.as_deref().unwrap_or("-"),
                    m.status.map_or_else(|| "-".to_owned(), |s| s.to_string()),
                    m.security_function.as_deref().unwrap_or("-"),
                );
            }
            if let Some(err) = &tm.error {
                let _ = writeln!(out, "  Error: {}", err.message);
            }
        }

        if let Some(open_sum) = &report.dialog_open {
            out.push('\n');
            let _ = writeln!(
                out,
                "Dialog Open: {} ({} accounts)",
                open_sum.status, open_sum.account_count
            );
            if let Some(reason) = &open_sum.reason {
                let _ = writeln!(out, "  Reason: {reason}");
            }
            if !open_sum.accounts.is_empty() {
                let acct_rows: Vec<Vec<String>> = open_sum
                    .accounts
                    .iter()
                    .map(|a| {
                        vec![
                            a.masked_iban.clone().unwrap_or_else(|| "-".to_owned()),
                            a.masked_account_number
                                .clone()
                                .unwrap_or_else(|| "-".to_owned()),
                            a.currency.clone().unwrap_or_else(|| "-".to_owned()),
                            a.product_name.clone().unwrap_or_else(|| "-".to_owned()),
                            format_caps(&a.capabilities),
                        ]
                    })
                    .collect();
                render_table(
                    &mut out,
                    &[
                        "MASKED_IBAN",
                        "MASKED_ACCT",
                        "CCY",
                        "PRODUCT",
                        "CAPABILITIES",
                    ],
                    &acct_rows,
                );
            }
            if !open_sum.notices.is_empty() {
                out.push_str("  Open notices:\n");
                for notice in &open_sum.notices {
                    let _ = writeln!(out, "    - {} {}", notice.code, notice.text);
                }
            }
            if let Some(err) = &open_sum.error {
                let _ = writeln!(out, "  Error: {}", err.message);
            }
        }
    }

    append_envelope_footer(
        &mut out,
        env.action_required.as_ref(),
        env.error.as_ref(),
        env.trace_written.as_deref(),
    );
    out
}

/// Render a [`CliEnvelope<AccountsReport>`] as an aligned plain-text table.
#[must_use]
pub fn render_text_accounts(env: &CliEnvelope<AccountsReport>) -> String {
    let mut out = String::new();
    if let Some(report) = &env.data {
        let _ = writeln!(
            out,
            "Accounts for BLZ {} (SEPA enriched: {})",
            report.blz, report.sepa_enriched
        );
        if report.accounts.is_empty() {
            out.push_str("(no accounts discovered)\n");
        } else {
            let rows: Vec<Vec<String>> = report
                .accounts
                .iter()
                .map(|a| {
                    vec![
                        a.iban.clone().unwrap_or_else(|| "-".to_owned()),
                        a.account_number.clone().unwrap_or_else(|| "-".to_owned()),
                        a.subaccount.clone().unwrap_or_else(|| "-".to_owned()),
                        a.currency.clone().unwrap_or_else(|| "-".to_owned()),
                        a.product_name.clone().unwrap_or_else(|| "-".to_owned()),
                        format_caps(&a.capabilities),
                    ]
                })
                .collect();
            render_table(
                &mut out,
                &["IBAN", "ACCOUNT", "SUB", "CCY", "PRODUCT", "CAPABILITIES"],
                &rows,
            );
        }
        if let Some(err) = &report.sepa_error {
            let _ = writeln!(out, "SEPA enrichment warning: {}", err.message);
        }
    }
    append_envelope_footer(
        &mut out,
        env.action_required.as_ref(),
        env.error.as_ref(),
        env.trace_written.as_deref(),
    );
    out
}

/// Render a [`CliEnvelope<BalanceReport>`] as an aligned plain-text table.
#[must_use]
pub fn render_text_balance(env: &CliEnvelope<BalanceReport>) -> String {
    let mut out = String::new();
    if let Some(report) = &env.data {
        let _ = writeln!(out, "Account Balances for BLZ {}", report.blz);
        let rows: Vec<Vec<String>> = report
            .results
            .iter()
            .map(|item| match (&item.balance, &item.error) {
                (Some(bal), _) => vec![
                    item.account_label.clone(),
                    format!("{} {}", bal.booked.money.amount, bal.booked.money.currency),
                    bal.booked.date.to_string(),
                    bal.pending.as_ref().map_or_else(
                        || "-".to_owned(),
                        |p| format!("{} {}", p.money.amount, p.money.currency),
                    ),
                    bal.available.as_ref().map_or_else(
                        || "-".to_owned(),
                        |m| format!("{} {}", m.amount, m.currency),
                    ),
                    "ok".to_owned(),
                ],
                (None, Some(err)) => vec![
                    item.account_label.clone(),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                    format!("ERROR: {}", err.message),
                ],
                (None, None) => vec![
                    item.account_label.clone(),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                    "-".to_owned(),
                ],
            })
            .collect();
        render_table(
            &mut out,
            &[
                "ACCOUNT",
                "BOOKED",
                "DATE",
                "PENDING",
                "AVAILABLE",
                "STATUS",
            ],
            &rows,
        );
    }
    append_envelope_footer(
        &mut out,
        env.action_required.as_ref(),
        env.error.as_ref(),
        env.trace_written.as_deref(),
    );
    out
}

/// Render a [`CliEnvelope<FetchReport>`] as aligned plain-text sections.
#[must_use]
pub fn render_text_fetch(env: &CliEnvelope<FetchReport>) -> String {
    let mut out = String::new();
    if let Some(report) = &env.data {
        let _ = writeln!(
            out,
            "Transactions for BLZ {} (from: {}, to: {})",
            report.blz,
            report.date_range.from.as_deref().unwrap_or("*"),
            report.date_range.to.as_deref().unwrap_or("*"),
        );

        for item in &report.results {
            out.push('\n');
            let completeness = match &item.completeness {
                Some(FetchCompleteness::Complete) => "complete".to_owned(),
                Some(FetchCompleteness::TruncatedByBankHistory { days_stored }) => {
                    format!("truncated_by_bank_history ({days_stored} days)")
                }
                Some(FetchCompleteness::PartialFailure {
                    pages_fetched,
                    error,
                }) => format!("partial_failure (pages={pages_fetched}: {error})"),
                None => "error".to_owned(),
            };
            let _ = writeln!(
                out,
                "Account: {} | completeness: {} | transactions: {}",
                item.account_label, completeness, item.transaction_count
            );

            if let Some(err) = &item.error {
                let _ = writeln!(out, "  Error: {}", err.message);
                continue;
            }

            if item.transactions.is_empty() {
                out.push_str("  (no transactions)\n");
                continue;
            }

            let rows: Vec<Vec<String>> = item
                .transactions
                .iter()
                .map(|tx| {
                    let date = tx
                        .booking_date
                        .or(tx.value_date)
                        .or(tx.report_date_fallback)
                        .map_or_else(|| "-".to_owned(), |d| d.to_string());
                    let ccy = tx
                        .currency
                        .as_ref()
                        .map_or_else(|| "-".to_owned(), |c| c.as_str().to_owned());
                    let status = match &tx.status {
                        TransactionStatus::Booked => "booked",
                        TransactionStatus::Pending => "pending",
                        TransactionStatus::Info => "info",
                        TransactionStatus::Unknown(s) => s.as_str(),
                    };
                    let party = tx
                        .counterparty
                        .as_ref()
                        .and_then(|c| c.name.as_deref())
                        .unwrap_or("-");
                    let remit = tx.remittance.as_deref().unwrap_or("-");
                    vec![
                        date,
                        tx.amount.to_string(),
                        ccy,
                        status.to_owned(),
                        truncate_cell(party, 28),
                        truncate_cell(remit, 48),
                    ]
                })
                .collect();
            render_table(
                &mut out,
                &[
                    "DATE",
                    "AMOUNT",
                    "CCY",
                    "STATUS",
                    "COUNTERPARTY",
                    "REMITTANCE",
                ],
                &rows,
            );
        }
    }
    append_envelope_footer(
        &mut out,
        env.action_required.as_ref(),
        env.error.as_ref(),
        env.trace_written.as_deref(),
    );
    out
}

/// Render a standalone plain-text error (e.g. CLI argument validation failure).
#[must_use]
pub fn render_text_error(err: &ErrorReport, trace_written: Option<&str>) -> String {
    let mut out = String::new();
    append_envelope_footer(&mut out, None, Some(err), trace_written);
    out
}

fn append_envelope_footer(
    out: &mut String,
    action: Option<&ActionRequiredReport>,
    err: Option<&ErrorReport>,
    trace_written: Option<&str>,
) {
    if let Some(act) = action {
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(
            out,
            "Action Required ({}): task_ref={}",
            act.kind, act.task_reference
        );
        if let Some(text) = &act.challenge_text {
            let _ = writeln!(out, "  Challenge: {text}");
        }
        if let Some(rej) = &act.rejected {
            let _ = writeln!(out, "  Rejected:  {} {}", rej.code, rej.text);
        }
        let _ = writeln!(out, "  Hint:      {}", act.hint);
    }

    if let Some(e) = err {
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "Error [{}]: {}", e.kind, e.message);
        if !e.return_codes.is_empty() {
            for rc in &e.return_codes {
                let _ = writeln!(out, "  - {} {}", rc.code, rc.text);
            }
        }
    }

    if let Some(path) = trace_written {
        if !out.is_empty() {
            out.push('\n');
        }
        let _ = writeln!(out, "Masked trace written to: {path}");
    }
}

fn render_table(out: &mut String, headers: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if let Some(w) = widths.get_mut(i) {
                let len = cell.chars().count();
                if len > *w {
                    *w = len;
                }
            }
        }
    }

    for (i, h) in headers.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        let width = widths.get(i).copied().unwrap_or(0);
        let _ = write!(out, "{h:<width$}");
    }
    out.push('\n');

    for (i, &w) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        for _ in 0..w {
            out.push('-');
        }
    }
    out.push('\n');

    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            let width = widths.get(i).copied().unwrap_or(0);
            let _ = write!(out, "{cell:<width$}");
        }
        out.push('\n');
    }
}

fn format_u16_list(values: &[u16]) -> String {
    if values.is_empty() {
        "-".to_owned()
    } else {
        values
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    }
}

fn format_caps(caps: &AccountCapabilities) -> String {
    let mut list = Vec::new();
    if caps.balance {
        list.push("balance");
    }
    if caps.camt {
        list.push("camt");
    }
    if caps.mt940 {
        list.push("mt940");
    }
    if list.is_empty() {
        "-".to_owned()
    } else {
        list.join(",")
    }
}

fn truncate_cell(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    if cleaned.chars().count() <= max_chars {
        return cleaned;
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = cleaned.chars().take(keep).collect();
    out.push_str("...");
    out
}

fn format_error_category(cat: ErrorCategory) -> &'static str {
    match cat {
        ErrorCategory::WrongPin => "wrong_pin",
        ErrorCategory::AccountLocked => "account_locked",
        ErrorCategory::WrongTan => "wrong_tan",
        ErrorCategory::TanExpired => "tan_expired",
        ErrorCategory::TanAlreadyUsed => "tan_already_used",
        ErrorCategory::InvalidSystemId => "invalid_system_id",
        ErrorCategory::ScaRequired => "sca_required",
        ErrorCategory::Temporary => "temporary",
        ErrorCategory::Unsupported => "unsupported",
        ErrorCategory::OutcomeUnknown => "outcome_unknown",
        ErrorCategory::Other => "other",
    }
}

#[cfg(test)]
mod tests {
    use rs_fints::{BankError, ReturnCodeScope};
    use serde::ser::{Error as _, Serializer};

    use super::*;

    fn sample_diagnose_report(
        sync_notices: Vec<NoticeSummary>,
        open_notices: Vec<NoticeSummary>,
    ) -> DiagnoseReport {
        DiagnoseReport {
            blz: "12030000".to_owned(),
            endpoint_url: "https://bank.invalid/fints".to_owned(),
            replay_mode: false,
            sync_only: false,
            bank_name: Some("Test Bank".to_owned()),
            profile: ProfileReport {
                id: "dkb".to_owned(),
                maturity: "provisional".to_owned(),
                init_mode: "standard".to_owned(),
                direct_pin_only_sec_func: None,
                user_id_rule: "as_is".to_owned(),
                booking_id_source: "none".to_owned(),
                tan_overrides: Vec::new(),
            },
            session: SessionSummary {
                has_user_id: true,
                user_id_changed: false,
                has_system_id: true,
                bpd_version: 24,
                upd_version: 7,
                allowed_security_functions: vec!["921".to_owned()],
                selected_tan_method: Some("921".to_owned()),
                selected_tan_medium: Some("iPhone-Push".to_owned()),
            },
            capabilities: None,
            sync_notices,
            tan_media_discovery: None,
            dialog_open: Some(DialogOpenSummary {
                status: "ok".to_owned(),
                reason: None,
                account_count: 0,
                accounts: Vec::new(),
                notices: open_notices,
                error: None,
            }),
        }
    }

    #[test]
    fn return_code_summary_redacts_3072_params_and_preserves_empty_and_other_codes() {
        let rc_3072 = ReturnCode {
            code: "3072".to_owned(),
            text: "Die Benutzerkennung wurde geändert.".to_owned(),
            scope: ReturnCodeScope::Message,
            reference_element: None,
            parameters: vec![
                "secret-new-user".to_owned(),
                String::new(),
                "secret-new-cust".to_owned(),
            ],
        };
        let rc_3920 = ReturnCode {
            code: "3920".to_owned(),
            text: "Zugelassene Zwei-Schritt-Verfahren".to_owned(),
            scope: ReturnCodeScope::Segment {
                number: 3,
                order_code: Some("HKIDN".to_owned()),
            },
            reference_element: None,
            parameters: vec!["921".to_owned(), "922".to_owned()],
        };

        let sum_3072 = ReturnCodeSummary::from(&rc_3072);
        let sum_3920 = ReturnCodeSummary::from(&rc_3920);

        assert_eq!(sum_3072.parameters, vec!["<redacted>", "", "<redacted>"]);
        assert_eq!(sum_3920.parameters, vec!["921", "922"]);
    }

    #[test]
    fn notice_summary_redacts_3072_params_and_preserves_empty_and_other_codes() {
        let notice_3072 = Notice {
            code: "3072".to_owned(),
            text: "Die Benutzerkennung wurde geändert.".to_owned(),
            parameters: vec![String::new(), "secret-user-42".to_owned()],
            scope: ReturnCodeScope::Message,
        };
        let notice_3920 = Notice {
            code: "3920".to_owned(),
            text: "Zugelassene Zwei-Schritt-Verfahren".to_owned(),
            parameters: vec!["921".to_owned()],
            scope: ReturnCodeScope::Message,
        };

        let sum_3072 = NoticeSummary::from(&notice_3072);
        let sum_3920 = NoticeSummary::from(&notice_3920);

        assert_eq!(sum_3072.parameters, vec!["", "<redacted>"]);
        assert_eq!(sum_3920.parameters, vec!["921"]);
    }

    #[test]
    fn error_report_from_fints_error_redacts_3072_in_all_codes_and_serialized_json() {
        let primary = ReturnCode {
            code: "9942".to_owned(),
            text: "PIN ungültig.".to_owned(),
            scope: ReturnCodeScope::Message,
            reference_element: None,
            parameters: Vec::new(),
        };
        let code_3072 = ReturnCode {
            code: "3072".to_owned(),
            text: "Die Benutzerkennung wurde geändert.".to_owned(),
            scope: ReturnCodeScope::Message,
            reference_element: None,
            parameters: vec!["secret-new-user".to_owned(), "secret-new-cust".to_owned()],
        };
        let err = FinTSError::Bank(Box::new(BankError {
            primary: primary.clone(),
            category: ErrorCategory::WrongPin,
            all_codes: vec![primary, code_3072],
        }));

        let report = ErrorReport::from_fints_error(&err);
        let json = serde_json::to_string(&report).unwrap();

        assert!(!json.contains("secret-new-user"));
        assert!(!json.contains("secret-new-cust"));
        let summary_3072 = report
            .return_codes
            .iter()
            .find(|rc| rc.code == "3072")
            .unwrap();
        assert_eq!(summary_3072.parameters, vec!["<redacted>", "<redacted>"]);
    }

    #[test]
    fn render_text_diagnose_renders_sync_and_open_notices_when_populated() {
        let mut env = CliEnvelope::new("diagnose", OutputStatus::Ok);
        env.data = Some(sample_diagnose_report(
            vec![NoticeSummary {
                code: "3050".to_owned(),
                text: "BPD nicht mehr aktuell".to_owned(),
                parameters: Vec::new(),
            }],
            vec![NoticeSummary {
                code: "3060".to_owned(),
                text: "Bitte beachten Sie die enthaltenen Warnungen.".to_owned(),
                parameters: Vec::new(),
            }],
        ));

        let rendered = render_text_diagnose(&env);

        assert!(rendered.contains("Sync notices:\n  - 3050 BPD nicht mehr aktuell\n"));
        assert!(rendered.contains(
            "  Open notices:\n    - 3060 Bitte beachten Sie die enthaltenen Warnungen.\n"
        ));
    }

    #[test]
    fn render_text_diagnose_omits_notice_headings_when_empty() {
        let mut env = CliEnvelope::new("diagnose", OutputStatus::Ok);
        env.data = Some(sample_diagnose_report(Vec::new(), Vec::new()));

        let rendered = render_text_diagnose(&env);

        assert!(!rendered.contains("Sync notices:"));
        assert!(!rendered.contains("Open notices:"));
    }

    #[test]
    fn tan_medium_summary_omits_mobile_masked_from_serialized_json() {
        let medium = TanMedium {
            name: "iPhone-Push".to_owned(),
            class: Some("M".to_owned()),
            status: Some(1),
            security_function: Some(SecurityFunction::new("921").unwrap()),
            valid_from: None,
            valid_to: None,
            mobile_masked: Some("+491701234567".to_owned()),
        };

        let summary = TanMediumSummary::from(&medium);
        let json = serde_json::to_string(&summary).unwrap();

        assert!(!json.contains("mobile_masked"));
        assert!(!json.contains("+491701234567"));
        assert!(json.contains("\"name\":\"iPhone-Push\""));
    }

    #[test]
    fn render_json_envelope_fallback_escapes_special_characters_and_preserves_metadata() {
        struct FailingSerialize;

        impl Serialize for FailingSerialize {
            fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(S::Error::custom("boom \"quoted\" \\backslash\nnext line"))
            }
        }

        let mut env = CliEnvelope::new("diagnose \"quoted\"", OutputStatus::Ok);
        env.trace_written = Some("/tmp/trace \"1\".json".to_owned());
        env.data = Some(FailingSerialize);

        let rendered = render_json_envelope(&env);
        let parsed: CliEnvelope<serde_json::Value> = serde_json::from_str(&rendered).unwrap();

        assert_eq!(parsed.schema, OUTPUT_SCHEMA);
        assert_eq!(parsed.command, "diagnose \"quoted\"");
        assert_eq!(parsed.status, OutputStatus::Error);
        assert_eq!(
            parsed.trace_written.as_deref(),
            Some("/tmp/trace \"1\".json")
        );
        assert!(parsed.data.is_none());
        let err = parsed.error.unwrap();
        assert_eq!(err.kind, "serialization_error");
        assert_eq!(err.message, "boom \"quoted\" \\backslash\nnext line");
    }

    #[test]
    fn error_report_maps_all_fints_error_variants_and_error_categories() {
        use rs_fints::{TransportError, TransportErrorKind, WireError};

        let category_cases = [
            (ErrorCategory::WrongPin, "wrong_pin"),
            (ErrorCategory::AccountLocked, "account_locked"),
            (ErrorCategory::WrongTan, "wrong_tan"),
            (ErrorCategory::TanExpired, "tan_expired"),
            (ErrorCategory::TanAlreadyUsed, "tan_already_used"),
            (ErrorCategory::InvalidSystemId, "invalid_system_id"),
            (ErrorCategory::ScaRequired, "sca_required"),
            (ErrorCategory::Temporary, "temporary"),
            (ErrorCategory::Unsupported, "unsupported"),
            (ErrorCategory::OutcomeUnknown, "outcome_unknown"),
            (ErrorCategory::Other, "other"),
        ];
        for (cat, expected) in category_cases {
            assert_eq!(format_error_category(cat), expected);
        }

        let primary = ReturnCode {
            code: "9075".to_owned(),
            text: "SCA erforderlich".to_owned(),
            scope: ReturnCodeScope::Message,
            reference_element: None,
            parameters: Vec::new(),
        };
        let variant_cases: Vec<(FinTSError, &str)> = vec![
            (
                FinTSError::Bank(Box::new(BankError {
                    primary: primary.clone(),
                    category: ErrorCategory::ScaRequired,
                    all_codes: vec![primary],
                })),
                "bank_error",
            ),
            (
                FinTSError::Transport(TransportError::new(
                    TransportErrorKind::Timeout,
                    "timed out",
                )),
                "transport_error",
            ),
            (FinTSError::InvalidConfig("bad".into()), "invalid_config"),
            (
                FinTSError::Wire(WireError::UnexpectedEof("segment")),
                "wire_error",
            ),
            (
                FinTSError::InvalidResponse("missing HIRMG".into()),
                "invalid_response",
            ),
            (FinTSError::Codec("bad seg".into()), "codec_error"),
            (FinTSError::NoBpd, "no_bpd"),
            (
                FinTSError::VersionMismatch {
                    order: OrderKind::Balance,
                    offered: vec![4],
                    implemented: vec![5, 6, 7],
                },
                "version_mismatch",
            ),
            (FinTSError::StateFormat("bad json".into()), "state_format"),
            (
                FinTSError::ThawMismatch("blz mismatch".into()),
                "thaw_mismatch",
            ),
            (
                FinTSError::DecoupledMaxPolls { max_polls: 10 },
                "decoupled_max_polls",
            ),
            (
                FinTSError::UnsupportedOperation("nope".into()),
                "unsupported_operation",
            ),
            (FinTSError::InvalidState("ended".into()), "invalid_state"),
            (
                FinTSError::Addressing("missing iban".into()),
                "addressing_error",
            ),
            (FinTSError::Parse("invalid xml".into()), "parse_error"),
            (FinTSError::PaginationCycle, "pagination_cycle"),
            (
                FinTSError::PaginationLimitExceeded { max_pages: 5 },
                "pagination_limit_exceeded",
            ),
            (
                FinTSError::ReadOnlyViolation {
                    segment: "HKCCS".into(),
                },
                "read_only_violation",
            ),
        ];

        for (err, expected_kind) in variant_cases {
            let report = ErrorReport::from_fints_error(&err);
            assert_eq!(report.kind, expected_kind);
            assert!(!report.message.is_empty());
            if expected_kind == "bank_error" {
                assert_eq!(report.category.as_deref(), Some("sca_required"));
                assert_eq!(report.primary_code.as_deref(), Some("9075"));
                assert_eq!(report.return_codes.len(), 1);
            } else {
                assert!(report.category.is_none());
                assert!(report.primary_code.is_none());
                assert!(report.return_codes.is_empty());
            }
        }
    }

    #[test]
    fn action_required_report_from_challenge_covers_flicker_and_raw_hhduc() {
        use rs_fints::TaskReference;

        let flicker_code = "0F8105123456041234";
        let flicker_challenge = TanChallenge {
            task_reference: TaskReference::new("REF-FLICKER").unwrap(),
            challenge_text: Some("Hold reader".to_owned()),
            challenge_markup: false,
            media: Some(TanMedia::Flicker(flicker_code.to_owned())),
            raw_hhduc: Some(flicker_code.as_bytes().to_vec()),
            decoupled: false,
            not_before: None,
            auto_polling_allowed: None,
            valid_until: None,
            polls_remaining: None,
            rejected: None,
        };
        let flicker_rep = ActionRequiredReport::from_challenge(&flicker_challenge, "enter TAN");
        assert_eq!(flicker_rep.kind, "manual_tan");
        assert_eq!(flicker_rep.media_kind.as_deref(), Some("flicker"));
        assert!(flicker_rep.media_mime_type.is_none());
        assert_eq!(flicker_rep.media_bytes_len, Some(flicker_code.len()));

        let raw_challenge = TanChallenge {
            task_reference: TaskReference::new("REF-RAW").unwrap(),
            challenge_text: None,
            challenge_markup: true,
            media: None,
            raw_hhduc: Some(vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01]),
            decoupled: true,
            not_before: None,
            auto_polling_allowed: Some(false),
            valid_until: None,
            polls_remaining: Some(3),
            rejected: None,
        };
        let raw_rep = ActionRequiredReport::from_challenge(&raw_challenge, "approve in app");
        assert_eq!(raw_rep.kind, "decoupled_approval");
        assert!(raw_rep.decoupled);
        assert_eq!(raw_rep.media_kind.as_deref(), Some("raw_hhduc"));
        assert!(raw_rep.media_mime_type.is_none());
        assert_eq!(raw_rep.media_bytes_len, Some(5));
        assert_eq!(raw_rep.auto_polling_allowed, Some(false));
        assert_eq!(raw_rep.polls_remaining, Some(3));
    }

    #[test]
    fn profile_report_maps_append_rule_camt_booking_id_and_tan_override_always() {
        const CUSTOM_PROFILE: BankProfile = BankProfile {
            id: "custom-test",
            maturity: ProfileMaturity::Provisional,
            init_mode: InitMode::Standard,
            user_id_rule: UserIdRule::Append001If9Or10Digits,
            tan_overrides: &[
                ("HKSAL", TanOverride::Always),
                ("HKIDN", TanOverride::Never),
            ],
            booking_id_source: BookingIdSource::CamtEntryAcctSvcrRef,
        };

        let report = ProfileReport::from_profile(&CUSTOM_PROFILE);
        assert_eq!(report.id, "custom-test");
        assert_eq!(report.maturity, "provisional");
        assert_eq!(report.init_mode, "standard");
        assert!(report.direct_pin_only_sec_func.is_none());
        assert_eq!(report.user_id_rule, "append_001_if_9_or_10_digits");
        assert_eq!(report.booking_id_source, "camt_entry_acct_svcr_ref");
        assert_eq!(
            report.tan_overrides,
            vec![
                TanOverrideReport {
                    order_code: "HKSAL".to_owned(),
                    policy: "always".to_owned(),
                },
                TanOverrideReport {
                    order_code: "HKIDN".to_owned(),
                    policy: "never".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn capability_matrix_from_bpd_records_and_deduplicates_unparsed_segments() {
        let wire = concat!(
            "HIBPA:4:3+42+280:12030000+Test Bank+10+1:2+220:300+1000+60+600'",
            "HIXXX:5:1+custom+one'",
            "HIXXX:6:1+custom+dup'",
            "HIYYY:7:2+other'"
        );
        let segs = rs_fints::wire::tokenize(wire.as_bytes()).unwrap();
        let bpd = Bpd::from_segments(&segs).unwrap().unwrap();

        let matrix = CapabilityMatrix::from_bpd(&bpd, &[]);
        assert_eq!(
            matrix.unparsed_bpd_segments,
            vec!["HIXXX:1".to_owned(), "HIYYY:2".to_owned()]
        );
    }

    #[test]
    fn mask_account_number_and_format_account_label_cover_short_national_and_unknown_fallbacks() {
        use rs_fints::{AccountKey, Blz};

        assert_eq!(mask_account_number_display(""), "****");
        assert_eq!(mask_account_number_display("1234"), "****");
        assert_eq!(mask_account_number_display("  99 "), "****");
        assert_eq!(mask_account_number_display("0012345678"), "****5678");

        let blz = Blz::new("12030000").unwrap();
        let key = AccountKey::national(blz.clone(), "0012345678", None).unwrap();
        let make_account = |blz: Option<Blz>, num: Option<&str>, sub: Option<&str>| Account {
            key: key.clone(),
            iban: None,
            bic: None,
            blz,
            account_number: num.map(str::to_owned),
            subaccount: sub.map(str::to_owned),
            currency: None,
            owner_name: None,
            product_name: None,
            capabilities: AccountCapabilities::default(),
        };

        // BLZ + account_number (no IBAN), with subaccount
        let blz_and_num = make_account(Some(blz), Some("0012345678"), Some("01"));
        assert_eq!(format_account_label(&blz_and_num), "12030000/0012345678:01");

        // National account_number only (no IBAN, no BLZ), empty subaccount omitted
        let num_only = make_account(None, Some("0012345678"), Some(""));
        assert_eq!(format_account_label(&num_only), "0012345678");

        // Unknown fallback (no IBAN, no BLZ, no account_number)
        let unknown = make_account(None, None, None);
        assert_eq!(format_account_label(&unknown), "unknown-account");
    }

    #[test]
    fn render_text_diagnose_covers_unset_unassigned_none_reasons_and_errors() {
        let mut report = sample_diagnose_report(Vec::new(), Vec::new());
        report.bank_name = None;
        report.session.has_user_id = false;
        report.session.has_system_id = false;
        report.session.allowed_security_functions.clear();
        report.session.selected_tan_method = None;
        report.session.selected_tan_medium = None;
        report.tan_media_discovery = Some(TanMediaDiscoveryReport {
            status: "error".to_owned(),
            reason: Some("probe skipped".to_owned()),
            media: Vec::new(),
            error: Some(ErrorReport::simple("bank_error", "HKTAB failed")),
        });
        report.dialog_open = Some(DialogOpenSummary {
            status: "error".to_owned(),
            reason: Some("open skipped".to_owned()),
            account_count: 0,
            accounts: Vec::new(),
            notices: Vec::new(),
            error: Some(ErrorReport::simple("bank_error", "HKIDN failed")),
        });

        let mut env = CliEnvelope::new("diagnose", OutputStatus::Error);
        env.data = Some(report);
        let rendered = render_text_diagnose(&env);

        assert!(rendered.contains("Bank:          (unknown)"));
        assert!(rendered.contains("user_id=unset system_id=unassigned"));
        assert!(rendered.contains("3920 Allowed:  (none)"));
        assert!(rendered.contains("  Reason: probe skipped\n"));
        assert!(rendered.contains("  Error: HKTAB failed\n"));
        assert!(rendered.contains("  Reason: open skipped\n"));
        assert!(rendered.contains("  Error: HKIDN failed\n"));
    }

    #[test]
    fn render_text_accounts_handles_empty_account_list() {
        let mut env = CliEnvelope::new("accounts", OutputStatus::Ok);
        env.data = Some(AccountsReport {
            blz: "12030000".to_owned(),
            sepa_enriched: false,
            accounts: Vec::new(),
            notices: Vec::new(),
            sepa_error: None,
        });

        let rendered = render_text_accounts(&env);
        assert!(rendered.contains("Accounts for BLZ 12030000 (SEPA enriched: false)"));
        assert!(rendered.contains("(no accounts discovered)\n"));
    }

    #[test]
    fn render_text_balance_covers_missing_optional_fields_error_row_and_empty_row() {
        use jiff::civil::Date;
        use rs_fints::{AccountKey, BalanceEntry, Blz, Currency, Money};

        let money: Money = serde_json::from_str(r#"{"amount":"250.00","currency":"EUR"}"#).unwrap();
        let bal = AccountBalance {
            account_key: AccountKey::national(Blz::new("12030000").unwrap(), "123456", None)
                .unwrap(),
            product_name: Some("Giro".to_owned()),
            currency: Currency::new("EUR").unwrap(),
            booked: BalanceEntry {
                money,
                date: Date::constant(2026, 3, 15),
                time: None,
            },
            pending: None,
            credit_line: None,
            available: None,
        };

        let mut env = CliEnvelope::new("balance", OutputStatus::Partial);
        env.data = Some(BalanceReport {
            blz: "12030000".to_owned(),
            results: vec![
                AccountBalanceItem {
                    account_label: "ACCT-OK".to_owned(),
                    iban: None,
                    account_number: Some("123456".to_owned()),
                    subaccount: None,
                    product_name: Some("Giro".to_owned()),
                    balance: Some(bal),
                    notices: Vec::new(),
                    error: None,
                },
                AccountBalanceItem {
                    account_label: "ACCT-ERR".to_owned(),
                    iban: None,
                    account_number: None,
                    subaccount: None,
                    product_name: None,
                    balance: None,
                    notices: Vec::new(),
                    error: Some(ErrorReport::simple("bank_error", "9210 denied")),
                },
                AccountBalanceItem {
                    account_label: "ACCT-NONE".to_owned(),
                    iban: None,
                    account_number: None,
                    subaccount: None,
                    product_name: None,
                    balance: None,
                    notices: Vec::new(),
                    error: None,
                },
            ],
        });

        let rendered = render_text_balance(&env);
        assert!(rendered.contains("ACCT-OK"));
        assert!(rendered.contains("250.00 EUR"));
        assert!(rendered.contains("ACCT-ERR"));
        assert!(rendered.contains("ERROR: 9210 denied"));
        assert!(rendered.contains("ACCT-NONE"));
        let none_line = rendered
            .lines()
            .find(|l| l.starts_with("ACCT-NONE"))
            .unwrap();
        assert!(!none_line.contains("ERROR:"));
        assert!(!none_line.contains("ok"));
    }

    #[test]
    fn render_text_fetch_covers_partial_failure_error_row_empty_txns_and_statuses() {
        use jiff::civil::Date;
        use rs_fints::{Counterparty, Currency, Money};

        let m: Money = serde_json::from_str(r#"{"amount":"-12.50","currency":"EUR"}"#).unwrap();
        let make_tx =
            |status: TransactionStatus, party: Option<&str>, remit: Option<&str>| Transaction {
                booking_date: None,
                value_date: Some(Date::constant(2026, 3, 14)),
                report_date_fallback: None,
                amount: m.amount,
                currency: Some(Currency::new("EUR").unwrap()),
                status,
                reversal: false,
                counterparty: party.map(|name| Counterparty {
                    name: Some(name.to_owned()),
                    iban: None,
                    bic: None,
                    account_number: None,
                    blz: None,
                }),
                remittance: remit.map(str::to_owned),
                posting_text: None,
                bank_reference: None,
                booking_id: None,
                end_to_end_id: None,
                mandate_id: None,
                creditor_id: None,
                debtor_id: None,
                purpose_code: None,
                gvc: None,
                prima_nota: None,
                original_amount: None,
                fees: None,
                batch_details: Vec::new(),
            };

        let mut env = CliEnvelope::new("fetch", OutputStatus::Partial);
        env.data = Some(FetchReport {
            blz: "12030000".to_owned(),
            date_range: DateRangeSummary {
                from: None,
                to: None,
            },
            results: vec![
                AccountFetchItem {
                    account_label: "ACCT-PARTIAL".to_owned(),
                    iban: None,
                    account_number: None,
                    subaccount: None,
                    completeness: Some(FetchCompleteness::PartialFailure {
                        pages_fetched: 2,
                        error: "9010 timeout".to_owned(),
                    }),
                    transaction_count: 3,
                    raw_document_count: 1,
                    transactions: vec![
                        make_tx(TransactionStatus::Pending, Some("Card Shop"), Some("Auth")),
                        make_tx(TransactionStatus::Info, None, Some("Statement note")),
                        make_tx(
                            TransactionStatus::Unknown("PDNG_EXT".to_owned()),
                            Some("Bank"),
                            None,
                        ),
                    ],
                    raw_documents: None,
                    notices: Vec::new(),
                    error: None,
                },
                AccountFetchItem {
                    account_label: "ACCT-ERR".to_owned(),
                    iban: None,
                    account_number: None,
                    subaccount: None,
                    completeness: None,
                    transaction_count: 0,
                    raw_document_count: 0,
                    transactions: Vec::new(),
                    raw_documents: None,
                    notices: Vec::new(),
                    error: Some(ErrorReport::simple("bank_error", "9210 forbidden")),
                },
                AccountFetchItem {
                    account_label: "ACCT-EMPTY".to_owned(),
                    iban: None,
                    account_number: None,
                    subaccount: None,
                    completeness: Some(FetchCompleteness::Complete),
                    transaction_count: 0,
                    raw_document_count: 0,
                    transactions: Vec::new(),
                    raw_documents: None,
                    notices: Vec::new(),
                    error: None,
                },
            ],
        });

        let rendered = render_text_fetch(&env);
        assert!(rendered.contains("partial_failure (pages=2: 9010 timeout)"));
        assert!(rendered.contains("pending"));
        assert!(rendered.contains("info"));
        assert!(rendered.contains("PDNG_EXT"));
        assert!(rendered.contains("Account: ACCT-ERR | completeness: error | transactions: 0"));
        assert!(rendered.contains("  Error: 9210 forbidden\n"));
        assert!(rendered.contains("  (no transactions)\n"));
    }

    #[test]
    fn append_envelope_footer_and_formatting_helpers_handle_edge_cases() {
        let action = ActionRequiredReport {
            kind: "manual_tan".to_owned(),
            task_reference: "TASK-42".to_owned(),
            decoupled: false,
            challenge_text: Some("Enter 6-digit TAN".to_owned()),
            challenge_markup: false,
            media_kind: None,
            media_mime_type: None,
            media_bytes_len: None,
            not_before: None,
            auto_polling_allowed: None,
            valid_until: None,
            polls_remaining: None,
            rejected: Some(TanRejectionReport {
                code: "9941".to_owned(),
                text: "TAN falsch".to_owned(),
                attempts_left: Some(2),
            }),
            hint: "supply FINTS_TAN".to_owned(),
        };
        let err = ErrorReport {
            kind: "bank_error".to_owned(),
            message: "failed".to_owned(),
            category: Some("other".to_owned()),
            primary_code: Some("9010".to_owned()),
            return_codes: vec![ReturnCodeSummary {
                code: "9010".to_owned(),
                text: "Processing error".to_owned(),
                parameters: Vec::new(),
            }],
        };

        let mut out = String::from("Header\n");
        append_envelope_footer(&mut out, Some(&action), Some(&err), Some("/tmp/trace.json"));
        assert!(out.contains("Action Required (manual_tan): task_ref=TASK-42\n"));
        assert!(out.contains("  Challenge: Enter 6-digit TAN\n"));
        assert!(out.contains("  Rejected:  9941 TAN falsch\n"));
        assert!(out.contains("  Hint:      supply FINTS_TAN\n"));
        assert!(out.contains("Error [bank_error]: failed\n"));
        assert!(out.contains("  - 9010 Processing error\n"));
        assert!(out.contains("Masked trace written to: /tmp/trace.json\n"));

        // format_u16_list
        assert_eq!(format_u16_list(&[]), "-");
        assert_eq!(format_u16_list(&[5, 6, 7]), "5,6,7");

        // format_caps (empty & partial)
        assert_eq!(format_caps(&AccountCapabilities::default()), "-");
        assert_eq!(
            format_caps(&AccountCapabilities {
                balance: true,
                camt: false,
                mt940: true,
                days_stored: None,
            }),
            "balance,mt940"
        );
        assert_eq!(
            format_caps(&AccountCapabilities {
                balance: false,
                camt: true,
                mt940: false,
                days_stored: Some(90),
            }),
            "camt"
        );

        // truncate_cell (newlines/tabs & ellipsis)
        assert_eq!(
            truncate_cell("line1\nline2\r\tline3", 30),
            "line1 line2  line3"
        );
        assert_eq!(truncate_cell("abcdefghij", 7), "abcd...");
        assert_eq!(truncate_cell("exact", 5), "exact");
    }
}
