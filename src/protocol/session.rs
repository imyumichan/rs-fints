//! Caller-persisted FinTS [`SessionState`] with strict JSON format validation and UPD v0 rules.

use std::fmt;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, Result};
use crate::protocol::params::{Bpd, Upd};
use crate::types::{Blz, SecurityFunction, SystemId, UserId};
use crate::wire::encoding::{decode_iso8859_1, encode_iso8859_1};
use crate::wire::{RawSegment, serialize, tokenize};

/// Versioned JSON format tag embedded in serialized [`SessionState`] payloads.
pub const SESSION_STATE_FORMAT: &str = "rs-fints-session/1";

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
    pub fn upd(&self) -> Result<Option<Upd>> {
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
}
