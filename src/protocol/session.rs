//! Caller-persisted FinTS [`SessionState`] with strict JSON format validation and UPD v0 rules.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, Result};
use crate::formats::{RawDocument, StatementFormat};
use crate::jobs::transactions::FetchOptions;
use crate::protocol::params::{Bpd, Upd};
use crate::protocol::tan::{TanChallenge, TaskReference};
use crate::return_code::Notice;
use crate::types::{Account, AccountKey, Blz, DateRange, SecurityFunction, SystemId, UserId};
use crate::wire::encoding::{decode_iso8859_1, encode_iso8859_1};
use crate::wire::{RawSegment, serialize, tokenize};

/// Versioned JSON format tag embedded in serialized [`SessionState`] payloads.
pub const SESSION_STATE_FORMAT: &str = "rs-fints-session/1";

/// Versioned JSON format tag embedded in serialized [`PausedDialog`] payloads.
pub const PAUSED_DIALOG_FORMAT: &str = "rs-fints-paused/1";

/// Caller-persisted FinTS session state across dialogs and process restarts.
///
/// Stores the bank-assigned `system_id`, cached BPD/UPD wire segments, selected TAN method
/// and medium, bank-advertised `3920` security functions, `3072` previous user ID, and
/// `9075`-learned TAN requirements.
///
/// # Security contract
/// - `SessionState` **never** contains a PIN or TAN.
/// - Callers persisting [`SessionState::to_json`] (especially on mobile devices or multi-tenant
///   backends) **must** encrypt and authenticate the serialized blob (AEAD / HMAC bound to
///   user/tenant identity) and never deserialize untrusted client-supplied blobs.
///
/// # Examples
///
/// ```
/// use rs_fints::{Blz, SESSION_STATE_FORMAT, SessionState, UserId};
///
/// let state = SessionState::new(Blz::new("12030000")?, UserId::new("alice")?);
/// assert_eq!(state.format, SESSION_STATE_FORMAT);
/// assert!(!state.can_skip_sync());
///
/// let json = state.to_json()?;
/// let restored = SessionState::from_json(&json)?;
/// assert_eq!(restored, state);
/// # Ok::<(), rs_fints::FinTSError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionState {
    /// Strict schema tag (must equal [`SESSION_STATE_FORMAT`]).
    pub format: String,
    /// Target bank's 8-digit Bankleitzahl.
    pub blz: Blz,
    /// Active online-banking user identifier (updated if bank sends `3072`).
    pub user_id: UserId,
    /// Bank-assigned `Kundensystem-ID` (`"0"` prior to `HKSYN`).
    pub system_id: SystemId,
    /// Cached BPD version (`0` if none cached).
    pub bpd_version: u32,
    /// Cached UPD version (`0` if none cached or bank issued dialog-only UPD v0).
    pub upd_version: u32,
    /// Verbatim ISO-8859-1 BPD wire segments, if cached.
    pub bpd_wire: Option<String>,
    /// Verbatim ISO-8859-1 UPD wire segments (`None` whenever `upd_version == 0`).
    pub upd_wire: Option<String>,
    /// Caller-selected two-step security function, if chosen.
    pub tan_method: Option<SecurityFunction>,
    /// Caller-selected TAN medium name, if chosen.
    pub tan_medium: Option<String>,
    /// Security functions allowed for this user as reported via return code `3920`.
    pub allowed_security_functions: Vec<SecurityFunction>,
    /// Previous user ID saved when the bank signals a user-ID change via `3072`.
    pub previous_user_id: Option<UserId>,
    /// Order segment codes learned via `9075` to require `HKTAN` despite `HIPINS`.
    pub tan_required_learned: Vec<String>,
    /// Timestamp of the last synchronisation or parameter update.
    pub updated_at: Option<Timestamp>,
}

impl SessionState {
    /// Create a fresh unsynchronised [`SessionState`] for the given `blz` and `user_id`.
    #[must_use]
    pub fn new(blz: Blz, user_id: UserId) -> Self {
        Self {
            format: SESSION_STATE_FORMAT.to_owned(),
            blz,
            user_id,
            system_id: SystemId::unassigned(),
            bpd_version: 0,
            upd_version: 0,
            bpd_wire: None,
            upd_wire: None,
            tan_method: None,
            tan_medium: None,
            allowed_security_functions: Vec::new(),
            previous_user_id: None,
            tan_required_learned: Vec::new(),
            updated_at: None,
        }
    }

    /// Returns `true` when `system_id` and BPD are cached so a normal dialog can skip `HKSYN`.
    #[must_use]
    pub fn can_skip_sync(&self) -> bool {
        !self.system_id.is_unassigned() && self.bpd_version > 0 && self.bpd_wire.is_some()
    }

    /// Serialize this [`SessionState`] to versioned JSON.
    ///
    /// Guarantees UPD v0 exclusion: if `upd_version == 0`, `upd_wire` is serialized as `null`.
    pub fn to_json(&self) -> Result<String> {
        if self.format != SESSION_STATE_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported session state format '{}', expected '{SESSION_STATE_FORMAT}'",
                self.format
            )));
        }

        if self.upd_version == 0 && self.upd_wire.is_some() {
            let mut sanitized = self.clone();
            sanitized.upd_wire = None;
            return serde_json::to_string(&sanitized)
                .map_err(|e| FinTSError::StateFormat(e.to_string()));
        }

        serde_json::to_string(self).map_err(|e| FinTSError::StateFormat(e.to_string()))
    }

    /// Deserialize a [`SessionState`] from JSON, enforcing strict schema and format-tag checks.
    pub fn from_json(json: &str) -> Result<Self> {
        let mut state: Self =
            serde_json::from_str(json).map_err(|e| FinTSError::StateFormat(e.to_string()))?;
        if state.format != SESSION_STATE_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported session state format '{}', expected '{SESSION_STATE_FORMAT}'",
                state.format
            )));
        }
        if state.upd_version == 0 {
            state.upd_wire = None;
        }
        Ok(state)
    }

    /// Store raw BPD segments verbatim in this [`SessionState`].
    pub fn set_bpd_segments(&mut self, version: u32, segments: &[RawSegment]) -> Result<()> {
        let bytes = serialize(segments)?;
        self.bpd_version = version;
        self.bpd_wire = Some(decode_iso8859_1(&bytes));
        Ok(())
    }

    /// Store raw UPD segments verbatim, excluding `upd_wire` when `version == 0`
    /// per FinTS 3.0 Formals C.3.2.3 (UPD v0 is valid for the current dialog only).
    pub fn set_upd_segments(&mut self, version: u32, segments: &[RawSegment]) -> Result<()> {
        if version == 0 {
            self.upd_version = 0;
            self.upd_wire = None;
            return Ok(());
        }
        let bytes = serialize(segments)?;
        self.upd_version = version;
        self.upd_wire = Some(decode_iso8859_1(&bytes));
        Ok(())
    }

    /// Decode the cached BPD wire segments into a typed [`Bpd`], if present.
    pub fn bpd(&self) -> Result<Option<Bpd>> {
        let Some(wire) = &self.bpd_wire else {
            return Ok(None);
        };
        let bytes = encode_iso8859_1(wire)?;
        let segs = tokenize(&bytes)?;
        Bpd::from_segments(&segs)
    }

    /// Decode the cached UPD wire segments into a typed [`Upd`], if present.
    ///
    /// Returns `Ok(None)` immediately when `upd_version == 0` (dialog-only UPD v0).
    pub fn upd(&self) -> Result<Option<Upd>> {
        if self.upd_version == 0 {
            return Ok(None);
        }
        let Some(wire) = &self.upd_wire else {
            return Ok(None);
        };
        let bytes = encode_iso8859_1(wire)?;
        let segs = tokenize(&bytes)?;
        Upd::from_segments(&segs)
    }

    /// Record an order code learned via `9075` to require `HKTAN`.
    pub fn record_tan_required(&mut self, order_code: impl Into<String>) {
        let code = order_code.into();
        if !self.tan_required_learned.contains(&code) {
            self.tan_required_learned.push(code);
        }
    }
}

impl fmt::Debug for SessionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionState")
            .field("format", &self.format)
            .field("blz", &self.blz)
            .field("user_id", &self.user_id)
            .field("system_id", &self.system_id)
            .field("bpd_version", &self.bpd_version)
            .field("upd_version", &self.upd_version)
            .field("has_bpd_wire", &self.bpd_wire.is_some())
            .field("has_upd_wire", &self.upd_wire.is_some())
            .field("tan_method", &self.tan_method)
            .field("tan_medium", &self.tan_medium)
            .field(
                "allowed_security_functions",
                &self.allowed_security_functions,
            )
            .field("previous_user_id", &self.previous_user_id)
            .field("tan_required_learned", &self.tan_required_learned)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// Shared TAN continuation metadata stored inside a [`PendingJobState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingTanMeta {
    /// Bank-assigned task reference (`Auftragsreferenz`).
    pub task_reference: TaskReference,
    /// Latest TAN or decoupled challenge presented to the caller.
    pub challenge: TanChallenge,
    /// Number of decoupled status polls already issued for this task.
    pub polls_used: u32,
    /// Maximum decoupled polls allowed by `HITANS`, if bounded.
    pub max_polls: Option<u32>,
    /// Wait seconds between subsequent decoupled status polls (`HITANS`).
    pub wait_before_next_poll: Option<u32>,
    /// Negotiated `HKTAN` segment version (`6` or `7`) for continuation messages.
    pub hktan_version: u16,
    /// Whether cancelling this pending TAN order is permitted (`HITANS` `cancel_allowed`).
    pub cancel_allowed: bool,
}

/// Serializable in-flight pagination state for a statement fetch (`HKCAZ` / `HKKAZ`)
/// paused awaiting TAN submission or decoupled approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingTransactionsState {
    /// Target account being queried.
    pub account: Account,
    /// Requested inclusive date range.
    pub range: DateRange,
    /// Caller-supplied pagination and format options.
    pub options: FetchOptions,
    /// Selected statement wire format (`Camt052` or `Mt940`).
    pub format: StatementFormat,
    /// Negotiated FinTS segment version (`1` for `HKCAZ`, `5..=7` for `HKKAZ`).
    pub segment_version: u16,
    /// Exact bank CAMT descriptor URN echoed in `HKCAZ:1`, if CAMT was selected.
    pub camt_descriptor: Option<String>,
    /// Maximum history horizon in days advertised by BPD (`HICAZS`/`HIKAZS`), if known.
    pub days_stored: Option<u32>,
    /// Raw statement documents accumulated from pages completed before the TAN pause.
    pub raw_documents: Vec<RawDocument>,
    /// Count of pages already completed prior to the paused page.
    pub pages_fetched: usize,
    /// Touchdown tokens already seen in this pagination loop (cycle guard).
    pub seen_touchdowns: Vec<String>,
    /// Touchdown token used on the currently paused page (`None` for page 1).
    pub current_touchdown: Option<String>,
    /// Unconsumed bank notices accumulated from completed pages.
    pub notices: Vec<Notice>,
}

/// Active paused FinTS job waiting on caller TAN submission or decoupled approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)]
pub enum PendingJobState {
    /// Dialog initialization (`HKIDN` + `HKVVB` + `HKTAN` process `4`) awaiting SCA completion.
    Open {
        /// Active TAN continuation metadata.
        tan: PendingTanMeta,
    },
    /// Reserved for TAN media discovery (`HKTAB`) awaiting SCA completion.
    ///
    /// Currently unreachable: [`crate::fetch_tan_media`] does not pause for interactive TAN
    /// and instead returns [`FinTSError::UnsupportedOperation`] if a bank challenges `HKTAB`.
    TanMedia {
        /// Active TAN continuation metadata.
        tan: PendingTanMeta,
        /// Negotiated `HKTAB` segment version (`4` or `5`).
        hktab_version: u16,
    },
    /// SEPA account discovery (`HKSPA`) awaiting SCA completion.
    SepaAccounts {
        /// Active TAN continuation metadata.
        tan: PendingTanMeta,
        /// Negotiated `HKSPA` segment version (`1..=3`).
        hkspa_version: u16,
    },
    /// Account balance query (`HKSAL`) awaiting SCA completion.
    Balance {
        /// Active TAN continuation metadata.
        tan: PendingTanMeta,
        /// Target account key being queried.
        account_key: AccountKey,
        /// Negotiated `HKSAL` segment version (`5..=7`).
        hksal_version: u16,
    },
    /// Statement / transaction fetch (`HKCAZ` / `HKKAZ`) awaiting SCA completion on page 1 or k > 1.
    Transactions {
        /// Active TAN continuation metadata.
        tan: PendingTanMeta,
        /// Accumulated pagination state preserved across TAN and `freeze`/`thaw`.
        state: PendingTransactionsState,
    },
}

impl PendingJobState {
    /// Borrow the shared TAN continuation metadata for this pending job.
    #[must_use]
    pub fn tan(&self) -> &PendingTanMeta {
        match self {
            Self::Open { tan }
            | Self::TanMedia { tan, .. }
            | Self::SepaAccounts { tan, .. }
            | Self::Balance { tan, .. }
            | Self::Transactions { tan, .. } => tan,
        }
    }

    /// Mutably borrow the shared TAN continuation metadata for this pending job.
    pub fn tan_mut(&mut self) -> &mut PendingTanMeta {
        match self {
            Self::Open { tan }
            | Self::TanMedia { tan, .. }
            | Self::SepaAccounts { tan, .. }
            | Self::Balance { tan, .. }
            | Self::Transactions { tan, .. } => tan,
        }
    }

    /// Bank-assigned task reference for this pending job.
    #[must_use]
    pub fn task_reference(&self) -> &TaskReference {
        &self.tan().task_reference
    }

    /// Latest challenge presented to the caller.
    #[must_use]
    pub fn challenge(&self) -> &TanChallenge {
        &self.tan().challenge
    }

    /// Number of decoupled status polls already issued.
    #[must_use]
    pub fn polls_used(&self) -> u32 {
        self.tan().polls_used
    }

    /// Negotiated `HKTAN` version (`6` or `7`) for continuation requests.
    #[must_use]
    pub fn hktan_version(&self) -> u16 {
        self.tan().hktan_version
    }

    /// Whether cancelling this pending TAN order is allowed by `HITANS`.
    #[must_use]
    pub fn cancel_allowed(&self) -> bool {
        self.tan().cancel_allowed
    }
}

/// Serializable snapshot of an in-flight FinTS dialog produced by `Dialog::freeze`
/// and restored across process or HTTP-request boundaries via `Dialog::thaw`.
///
/// # Security contract
/// - `PausedDialog` **never** contains a PIN or TAN.
/// - Callers persisting [`PausedDialog::to_json`] (especially on mobile devices or multi-tenant
///   backends) **must** encrypt and authenticate the serialized blob (AEAD / HMAC bound to
///   user/tenant identity) and never deserialize untrusted client-supplied blobs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PausedDialog {
    /// Strict schema tag (must equal [`PAUSED_DIALOG_FORMAT`]).
    pub format: String,
    /// Target bank's 8-digit Bankleitzahl (verified on thaw).
    pub blz: Blz,
    /// Target bank's FinTS endpoint URL (verified on thaw).
    pub url: String,
    /// Online-banking user identifier (verified on thaw).
    pub user_id: UserId,
    /// Active bank-assigned FinTS dialog ID.
    pub dialog_id: String,
    /// Next 1-based FinTS message sequence number to transmit.
    pub next_message_number: u32,
    /// Security function active on this dialog (`"999"` or two-step `"9xx"`).
    pub security_function: SecurityFunction,
    /// Latest [`SessionState`] snapshot (with UPD v0 excluded).
    pub session_state: SessionState,
    /// Active dialog accounts (preserving `HKSPA`-enriched and dialog-only UPD v0 accounts).
    #[serde(default)]
    pub accounts: Vec<Account>,
    /// Optional paused job awaiting TAN submission or decoupled approval.
    pub pending_job: Option<PendingJobState>,
    /// Timestamp of the last completed message exchange on this dialog.
    pub last_activity_at: Timestamp,
    /// Advisory expiration timestamp derived strictly from bank `HIBPA` timeout metadata
    /// (`min_timeout.or(max_timeout)`) relative to `last_activity_at`, if known.
    ///
    /// Ignores [`TanChallenge::valid_until`] and is not enforced by [`crate::Dialog::thaw`].
    /// Callers should check both `paused.expires_at` and
    /// `paused.pending_job.as_ref().and_then(|j| j.challenge().valid_until)` before resuming,
    /// and handle bank-side `9951` ([`crate::ErrorCategory::TanExpired`]) rejections.
    pub expires_at: Option<Timestamp>,
}

impl PausedDialog {
    /// Serialize this [`PausedDialog`] to versioned JSON.
    ///
    /// Enforces [`PAUSED_DIALOG_FORMAT`], [`SESSION_STATE_FORMAT`], and UPD v0 wire exclusion.
    pub fn to_json(&self) -> Result<String> {
        if self.format != PAUSED_DIALOG_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported paused dialog format '{}', expected '{PAUSED_DIALOG_FORMAT}'",
                self.format
            )));
        }
        if self.session_state.format != SESSION_STATE_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported session state format '{}', expected '{SESSION_STATE_FORMAT}'",
                self.session_state.format
            )));
        }

        if self.session_state.upd_version == 0 && self.session_state.upd_wire.is_some() {
            let mut sanitized = self.clone();
            sanitized.session_state.upd_wire = None;
            return serde_json::to_string(&sanitized)
                .map_err(|e| FinTSError::StateFormat(e.to_string()));
        }

        serde_json::to_string(self).map_err(|e| FinTSError::StateFormat(e.to_string()))
    }

    /// Deserialize a [`PausedDialog`] from JSON, enforcing strict schema and format-tag checks.
    pub fn from_json(json: &str) -> Result<Self> {
        let mut paused: Self =
            serde_json::from_str(json).map_err(|e| FinTSError::StateFormat(e.to_string()))?;
        if paused.format != PAUSED_DIALOG_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported paused dialog format '{}', expected '{PAUSED_DIALOG_FORMAT}'",
                paused.format
            )));
        }
        if paused.session_state.format != SESSION_STATE_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported session state format '{}', expected '{SESSION_STATE_FORMAT}'",
                paused.session_state.format
            )));
        }
        if paused.session_state.blz != paused.blz {
            return Err(FinTSError::StateFormat(format!(
                "paused dialog session_state BLZ ({}) does not match paused dialog BLZ ({})",
                paused.session_state.blz, paused.blz
            )));
        }
        if paused.session_state.upd_version == 0 {
            paused.session_state.upd_wire = None;
        }
        Ok(paused)
    }
}

impl fmt::Debug for PausedDialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PausedDialog")
            .field("format", &self.format)
            .field("blz", &self.blz)
            .field("url", &self.url)
            .field("user_id", &self.user_id)
            .field("dialog_id", &"****")
            .field("next_message_number", &self.next_message_number)
            .field("security_function", &self.security_function)
            .field("session_state", &self.session_state)
            .field("accounts_count", &self.accounts.len())
            .field("has_pending_job", &self.pending_job.is_some())
            .field("last_activity_at", &self.last_activity_at)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_round_trip_validates_format_tag_unknown_fields_and_upd_v0() {
        let mut state = SessionState::new(
            Blz::new("12030000").unwrap(),
            UserId::new("secretuser").unwrap(),
        );
        assert!(!state.can_skip_sync());

        state.system_id = SystemId::new("SYS-ABC-999").unwrap();
        let bpd_segs = tokenize(b"HIBPA:4:3+15+280:12030000+Test Bank+10+1+300'").unwrap();
        state.set_bpd_segments(15, &bpd_segs).unwrap();
        assert!(state.can_skip_sync());

        // UPD v0 must NOT persist upd_wire
        let upd_segs = tokenize(b"HIUPA:5:4+secretuser+0+0'").unwrap();
        state.set_upd_segments(0, &upd_segs).unwrap();
        assert!(state.upd_wire.is_none());

        // Debug must redact user_id and system_id
        let dbg = format!("{state:?}");
        assert!(!dbg.contains("secretuser"));
        assert!(!dbg.contains("SYS-ABC-999"));

        let json = state.to_json().unwrap();
        let restored = SessionState::from_json(&json).unwrap();
        assert_eq!(restored, state);
        assert_eq!(restored.bpd().unwrap().unwrap().version, 15);

        // Wrong format tag rejected
        let bad_fmt = json.replace("rs-fints-session/1", "rs-fints-session/99");
        assert!(matches!(
            SessionState::from_json(&bad_fmt),
            Err(FinTSError::StateFormat(_))
        ));

        // Unknown field rejected
        let extra_field = format!("{},\"unexpected\":1}}", &json[..json.len() - 1]);
        assert!(matches!(
            SessionState::from_json(&extra_field),
            Err(FinTSError::StateFormat(_))
        ));
    }

    #[test]
    fn paused_dialog_json_round_trip_enforces_format_redacts_debug_and_excludes_secrets() {
        let blz = Blz::new("12030000").unwrap();
        let uid = UserId::new("alice-secret").unwrap();
        let mut session = SessionState::new(blz.clone(), uid.clone());
        session.system_id = SystemId::new("SYS-123").unwrap();
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        let paused = PausedDialog {
            format: PAUSED_DIALOG_FORMAT.to_owned(),
            blz,
            url: "https://dummybank.invalid/fints".to_owned(),
            user_id: uid,
            dialog_id: "SENSITIVE-DLG-99".to_owned(),
            next_message_number: 2,
            security_function: SecurityFunction::new("921").unwrap(),
            session_state: session,
            accounts: Vec::new(),
            pending_job: Some(PendingJobState::Open {
                tan: PendingTanMeta {
                    task_reference: TaskReference::new("TASK-42").unwrap(),
                    challenge: TanChallenge {
                        task_reference: TaskReference::new("TASK-42").unwrap(),
                        challenge_text: Some("Approve in app".into()),
                        challenge_markup: false,
                        media: None,
                        raw_hhduc: None,
                        decoupled: true,
                        not_before: Some(now),
                        auto_polling_allowed: Some(true),
                        valid_until: None,
                        polls_remaining: Some(10),
                        rejected: None,
                    },
                    polls_used: 0,
                    max_polls: Some(10),
                    wait_before_next_poll: Some(2),
                    hktan_version: 7,
                    cancel_allowed: true,
                },
            }),
            last_activity_at: now,
            expires_at: None,
        };

        let dbg = format!("{paused:?}");
        assert!(!dbg.contains("alice-secret"));
        assert!(!dbg.contains("SENSITIVE-DLG-99"));
        assert!(!dbg.contains("SYS-123"));

        let json = paused.to_json().unwrap();
        let restored = PausedDialog::from_json(&json).unwrap();
        assert_eq!(restored, paused);

        let bad_fmt = json.replace(PAUSED_DIALOG_FORMAT, "rs-fints-paused/99");
        assert!(matches!(
            PausedDialog::from_json(&bad_fmt),
            Err(FinTSError::StateFormat(_))
        ));

        let extra_field = format!("{},\"pin\":\"12345\"}}", &json[..json.len() - 1]);
        assert!(matches!(
            PausedDialog::from_json(&extra_field),
            Err(FinTSError::StateFormat(_))
        ));
    }

    #[test]
    fn session_state_to_json_rejects_bad_format_strips_upd_v0_and_deduplicates_learned_tan() {
        let mut state =
            SessionState::new(Blz::new("12030000").unwrap(), UserId::new("alice").unwrap());

        // 1. Unsupported format tag rejected on to_json
        let mut bad_fmt = state.clone();
        bad_fmt.format = "rs-fints-session/99".into();
        assert!(matches!(
            bad_fmt.to_json(),
            Err(FinTSError::StateFormat(ref msg)) if msg.contains("rs-fints-session/99")
        ));

        // 2. UPD v0 with manually populated upd_wire must be stripped to null in JSON
        let secret_upd_wire = "HIUPA:5:4+alice+0+0'HIUPD:6:6+0012345678::280:12030000+DE89370400440532013000+alice+EUR+SecretOwner'";
        state.upd_version = 0;
        state.upd_wire = Some(secret_upd_wire.to_owned());

        let json = state.to_json().unwrap();
        assert!(!json.contains("SecretOwner"));
        assert!(!json.contains("DE89370400440532013000"));
        assert!(!json.contains("HIUPD"));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["upd_wire"].is_null());

        let restored = SessionState::from_json(&json).unwrap();
        assert!(restored.upd_wire.is_none());

        // 3. record_tan_required is idempotent when the code is already present
        state.record_tan_required("HKSAL");
        state.record_tan_required("HKSAL");
        state.record_tan_required("HKCAZ");
        state.record_tan_required("HKSAL");
        assert_eq!(state.tan_required_learned, vec!["HKSAL", "HKCAZ"]);
    }

    #[test]
    fn paused_dialog_to_json_and_from_json_enforce_format_tags_and_strip_upd_v0() {
        let blz = Blz::new("12030000").unwrap();
        let uid = UserId::new("alice").unwrap();
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        let make_paused = || PausedDialog {
            format: PAUSED_DIALOG_FORMAT.to_owned(),
            blz: blz.clone(),
            url: "https://dummybank.invalid/fints".to_owned(),
            user_id: uid.clone(),
            dialog_id: "DLG-1".to_owned(),
            next_message_number: 2,
            security_function: SecurityFunction::new("921").unwrap(),
            session_state: SessionState::new(blz.clone(), uid.clone()),
            accounts: Vec::new(),
            pending_job: None,
            last_activity_at: now,
            expires_at: None,
        };

        // 1. PausedDialog::to_json rejects unsupported paused.format
        let mut bad_paused_fmt = make_paused();
        bad_paused_fmt.format = "rs-fints-paused/99".into();
        assert!(matches!(
            bad_paused_fmt.to_json(),
            Err(FinTSError::StateFormat(ref msg)) if msg.contains("rs-fints-paused/99")
        ));

        // 2. PausedDialog::to_json rejects unsupported session_state.format
        let mut bad_sess_fmt = make_paused();
        bad_sess_fmt.session_state.format = "rs-fints-session/99".into();
        assert!(matches!(
            bad_sess_fmt.to_json(),
            Err(FinTSError::StateFormat(ref msg)) if msg.contains("rs-fints-session/99")
        ));

        // 3. PausedDialog::to_json strips upd_wire to null when upd_version == 0
        let mut with_upd_v0 = make_paused();
        with_upd_v0.session_state.upd_version = 0;
        with_upd_v0.session_state.upd_wire =
            Some("HIUPD:6:6+0012345678+PrivateUpdV0Canary'".into());

        let json = with_upd_v0.to_json().unwrap();
        assert!(!json.contains("PrivateUpdV0Canary"));
        assert!(!json.contains("HIUPD"));
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["session_state"]["upd_wire"].is_null());

        let restored = PausedDialog::from_json(&json).unwrap();
        assert!(restored.session_state.upd_wire.is_none());

        // 4. PausedDialog::from_json rejects unsupported session_state.format
        let bad_nested_fmt_json = json.replace(SESSION_STATE_FORMAT, "rs-fints-session/99");
        assert!(matches!(
            PausedDialog::from_json(&bad_nested_fmt_json),
            Err(FinTSError::StateFormat(ref msg)) if msg.contains("rs-fints-session/99")
        ));
    }
}
