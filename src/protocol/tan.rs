//! TAN requirement decision engine, challenge construction, and SCA response classification.

use std::fmt;

use jiff::civil::DateTime;
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};

use crate::banks::{BankProfile, InitMode, TanOverride};
use crate::error::{FinTSError, OrderKind, Result};
use crate::protocol::params::{Bpd, TanMethod};
use crate::protocol::session::SessionState;
use crate::return_code::ResponseCodes;
use crate::segments::tan::{HitanResponse, TanMedia, decode_hhduc};
use crate::types::SecurityFunction;

/// Non-empty bank-assigned FinTS TAN task reference (`Auftragsreferenz`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TaskReference(String);

impl TaskReference {
    /// Construct a validated non-empty [`TaskReference`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(FinTSError::InvalidResponse(
                "HITAN task_reference must not be empty".into(),
            ));
        }
        Ok(Self(s))
    }

    /// Borrow the underlying task reference string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TaskReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for TaskReference {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<TaskReference> for String {
    fn from(value: TaskReference) -> Self {
        value.0
    }
}

/// Details of a retryable invalid-TAN rejection (`9941`) returned on `Step::NeedTan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanRejection {
    /// FinTS return code (typically `"9941"`).
    pub code: String,
    /// Human-readable bank error message.
    pub text: String,
    /// Optional remaining TAN attempts reported by the bank.
    pub attempts_left: Option<u32>,
}

/// Active TAN or decoupled pushTAN challenge returned in `Step::NeedTan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanChallenge {
    /// Bank-assigned task reference required for follow-up `HKTAN` messages.
    pub task_reference: TaskReference,
    /// Human-readable bank challenge prompt, if provided.
    pub challenge_text: Option<String>,
    /// Whether `challenge_text` uses HTML-like FinTS markup (`HITANS:5`–`7` structured challenge).
    pub challenge_markup: bool,
    /// Decoded visual/optical challenge payload (`Image` or `Flicker`), if decodable.
    pub media: Option<TanMedia>,
    /// Verbatim raw `HHD_UC` bytes from `HITAN` DE 5, preserved even if `media` is `None`.
    pub raw_hhduc: Option<Vec<u8>>,
    /// `true` when the bank signaled a decoupled pushTAN flow (`3955`).
    pub decoupled: bool,
    /// Earliest recommended UTC timestamp before calling `Dialog::poll` (derived from `HITANS`).
    pub not_before: Option<Timestamp>,
    /// Whether the bank permits automatic client polling (`HITANS:7`).
    pub auto_polling_allowed: Option<bool>,
    /// Challenge expiration deadline (`HITAN` DE 6), if reported by the bank.
    pub valid_until: Option<DateTime>,
    /// Remaining decoupled polls permitted before `FinTSError::DecoupledMaxPolls`, if bounded.
    pub polls_remaining: Option<u32>,
    /// Populated when a previous TAN submission failed with retryable `9941`.
    pub rejected: Option<TanRejection>,
}

/// Decide whether `HKTAN` process `4` should be attached to `order_code`.
///
/// Decision rules (per FinTS 3.0 PIN/TAN B.4 & TSD §4.3):
/// 1. If `sec_func` is `"999"` (PIN-only) → always `false`.
/// 2. For dialog initialization (`"HKIDN"`):
///    - If `profile.init_mode` is [`InitMode::DirectPinOnly`] → `false`.
///    - If `profile.tan_overrides` sets `"HKIDN"` to [`TanOverride::Never`] → `false`.
///    - Otherwise (`Some(TanOverride::Always)` or `None`) → `true` only when BPD
///      advertises `HKTAN >= 6` (`open()` negotiates the `HKTAN` version per selected
///      [`SecurityFunction`]).
/// 3. For business orders (`HKSAL`, `HKCAZ`, `HKKAZ`, `HKSPA`, ...):
///    - Check `profile.tan_overrides` → else `session.tan_required_learned`
///      → else `bpd.tan_required_by_hipins(order_code)` (default `false`).
///
/// Note: `fetch_tan_media` (`HKTAB`) does not call this helper; it unconditionally
/// attaches `HKTAN` process `4` (without `tan_medium_name` in DE 11) whenever
/// `security_function` is not PIN-only (`"999"`), without consulting `HIPINS`,
/// `tan_overrides`, or `tan_required_learned` and without `9075` retry/learning.
#[must_use]
pub fn should_attach_hktan(
    sec_func: &SecurityFunction,
    profile: &BankProfile,
    session: &SessionState,
    bpd: Option<&Bpd>,
    order_code: &str,
) -> bool {
    if sec_func.is_pin_only() {
        return false;
    }

    if order_code == "HKIDN" {
        if matches!(profile.init_mode, InitMode::DirectPinOnly { .. }) {
            return false;
        }
        let supports_hktan_v6_plus =
            bpd.is_some_and(|b| b.negotiate_version(OrderKind::Tan).is_ok_and(|v| v >= 6));
        return match profile.tan_override_for("HKIDN") {
            Some(TanOverride::Never) => false,
            Some(TanOverride::Always) | None => supports_hktan_v6_plus,
        };
    }

    if let Some(override_val) = profile.tan_override_for(order_code) {
        return match override_val {
            TanOverride::Always => true,
            TanOverride::Never => false,
        };
    }

    if session.tan_required_learned.iter().any(|c| c == order_code) {
        return true;
    }

    bpd.is_some_and(|b| b.tan_required_by_hipins(order_code))
}

/// Construct a [`TanChallenge`] from a decoded `HITAN` segment, bank return codes,
/// optional `HITANS` [`TanMethod`] metadata, and current timestamp.
///
/// Decoupled mode is determined strictly from bank return code `3955` — never assumed
/// from `HITANS` method metadata alone, because decoupled methods may fall back to a
/// typed TAN challenge.
pub fn build_challenge(
    hitan: &HitanResponse,
    codes: &ResponseCodes,
    tan_method: Option<&TanMethod>,
    now: Timestamp,
) -> Result<TanChallenge> {
    let raw_ref = hitan.task_reference.as_deref().ok_or_else(|| {
        FinTSError::InvalidResponse("HITAN segment missing task_reference for TAN challenge".into())
    })?;
    let task_reference = TaskReference::new(raw_ref)?;

    let decoupled = codes.has_code("3955");
    let raw_hhduc = hitan.challenge_hhduc.clone();
    let media = raw_hhduc.as_deref().and_then(decode_hhduc);
    let challenge_markup = tan_method
        .and_then(|m| m.challenge_structured)
        .unwrap_or(false);

    let not_before = if decoupled {
        tan_method
            .and_then(|m| m.wait_before_first_poll)
            .and_then(|secs| add_wait_secs(now, secs))
    } else {
        None
    };

    let auto_polling_allowed = if decoupled {
        tan_method.and_then(|m| m.auto_polling_allowed)
    } else {
        None
    };

    let polls_remaining = if decoupled {
        tan_method.and_then(|m| m.max_polls)
    } else {
        None
    };

    Ok(TanChallenge {
        task_reference,
        challenge_text: hitan.challenge_text.clone(),
        challenge_markup,
        media,
        raw_hhduc,
        decoupled,
        not_before,
        auto_polling_allowed,
        valid_until: hitan.valid_until,
        polls_remaining,
        rejected: None,
    })
}

/// Compute `now + secs` for decoupled `not_before` polling hints.
#[must_use]
pub fn add_wait_secs(now: Timestamp, secs: u32) -> Option<Timestamp> {
    now.checked_add(SignedDuration::from_secs(i64::from(secs)))
        .ok()
}

/// Returns `true` when the bank granted an SCA exemption (`3076`).
#[must_use]
pub fn is_sca_exempt(codes: &ResponseCodes) -> bool {
    codes.has_code("3076")
}

/// Returns `true` when the bank issued a TAN (`0030`) or decoupled pushTAN (`3955`) challenge.
#[must_use]
pub fn is_tan_challenge(codes: &ResponseCodes) -> bool {
    codes.has_code("0030") || codes.has_code("3955")
}

/// Returns `true` when a decoupled approval is still pending (`3956` or `3957` without `0020`).
#[must_use]
pub fn is_decoupled_pending(codes: &ResponseCodes) -> bool {
    (codes.has_code("3956") || codes.has_code("3957")) && !codes.has_code("0020")
}

/// Returns `true` when `9075` (SCA required) can be retried in the same dialog (no `9800`).
#[must_use]
pub fn is_9075_retryable(codes: &ResponseCodes) -> bool {
    codes.has_code("9075") && !codes.has_code("9800")
}

/// Returns `true` when `9941` (invalid TAN) leaves the order alive for re-submission
/// (none of `9800`, `9210`, `9931`, `9943`, `9951` present).
#[must_use]
pub fn is_9941_retryable(codes: &ResponseCodes) -> bool {
    const FATAL_CODES: &[&str] = &["9800", "9210", "9931", "9943", "9951"];
    codes.has_code("9941") && !FATAL_CODES.iter().any(|c| codes.has_code(c))
}

/// Extract structured [`TanRejection`] metadata from a `9941` return code.
#[must_use]
pub fn extract_9941_rejection(codes: &ResponseCodes) -> Option<TanRejection> {
    let rc = codes.find_code("9941")?;
    let attempts_left = rc
        .parameters
        .iter()
        .find_map(|p| p.trim().parse::<u32>().ok());
    Some(TanRejection {
        code: rc.code.clone(),
        text: rc.text.clone(),
        attempts_left,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::banks::{consorsbank, default_profile, ing};
    use crate::return_code::{ReturnCode, ReturnCodeScope};
    use crate::segments::tan::TanProcess;
    use crate::types::{Blz, UserId};
    use crate::wire::tokenize;

    fn rc(code: &str) -> ReturnCode {
        ReturnCode {
            code: code.into(),
            text: format!("msg {code}"),
            scope: ReturnCodeScope::Message,
            reference_element: None,
            parameters: Vec::new(),
        }
    }

    fn make_bpd() -> Bpd {
        let raw = concat!(
            "HIBPA:3:3+10+280:12030000+DummyBank+10+1+300'",
            "HIPINS:4:1+1+1+0+5:20:6:UID:CID:HKSAL:N:HKCAZ:J'",
            "HITANS:5:7+1+1+0+N:N:0:921:2:pushTAN:Decoupled:1.0:App:6:1:TAN:6:N:0:J:N:N:N:N:00:2:N:5:30:5:2:J:J'"
        );
        let segs = tokenize(raw.as_bytes()).unwrap();
        Bpd::from_segments(&segs).unwrap().unwrap()
    }

    #[test]
    fn should_attach_hktan_respects_pin_only_overrides_learned_hipins_and_hkidn() {
        let bpd = make_bpd();
        let mut session =
            SessionState::new(Blz::new("12030000").unwrap(), UserId::new("alice").unwrap());
        let pin_only = SecurityFunction::pin_only();
        let two_step = SecurityFunction::new("921").unwrap();

        // 999 never attaches HKTAN
        assert!(!should_attach_hktan(
            &pin_only,
            &default_profile(),
            &session,
            Some(&bpd),
            "HKIDN"
        ));
        assert!(!should_attach_hktan(
            &pin_only,
            &consorsbank(),
            &session,
            Some(&bpd),
            "HKSAL"
        ));

        // HKIDN attaches when HKTAN >= 6, except ING DirectPinOnly
        assert!(should_attach_hktan(
            &two_step,
            &default_profile(),
            &session,
            Some(&bpd),
            "HKIDN"
        ));
        assert!(!should_attach_hktan(
            &two_step,
            &ing(),
            &session,
            Some(&bpd),
            "HKIDN"
        ));

        // HIPINS controls default for orders
        assert!(!should_attach_hktan(
            &two_step,
            &default_profile(),
            &session,
            Some(&bpd),
            "HKSAL"
        ));
        assert!(should_attach_hktan(
            &two_step,
            &default_profile(),
            &session,
            Some(&bpd),
            "HKCAZ"
        ));

        // Profile override beats HIPINS (Consorsbank forces HKSAL)
        assert!(should_attach_hktan(
            &two_step,
            &consorsbank(),
            &session,
            Some(&bpd),
            "HKSAL"
        ));

        // Learned 9075 requirement beats HIPINS
        session.record_tan_required("HKSAL");
        assert!(should_attach_hktan(
            &two_step,
            &default_profile(),
            &session,
            Some(&bpd),
            "HKSAL"
        ));
    }

    #[test]
    fn response_classification_helpers_cover_sca_codes() {
        let exempt = ResponseCodes {
            codes: vec![rc("0010"), rc("3076")],
        };
        assert!(is_sca_exempt(&exempt));
        assert!(!is_tan_challenge(&exempt));

        let decoupled = ResponseCodes {
            codes: vec![rc("0010"), rc("3955")],
        };
        assert!(is_tan_challenge(&decoupled));

        let pending = ResponseCodes {
            codes: vec![rc("0010"), rc("3956")],
        };
        assert!(is_decoupled_pending(&pending));

        let approved_with_3956 = ResponseCodes {
            codes: vec![rc("0020"), rc("3956")],
        };
        assert!(!is_decoupled_pending(&approved_with_3956));

        assert!(is_9075_retryable(&ResponseCodes {
            codes: vec![rc("9075")]
        }));
        assert!(!is_9075_retryable(&ResponseCodes {
            codes: vec![rc("9075"), rc("9800")]
        }));

        assert!(is_9941_retryable(&ResponseCodes {
            codes: vec![rc("9050"), rc("9941")]
        }));
        assert!(!is_9941_retryable(&ResponseCodes {
            codes: vec![rc("9941"), rc("9931")]
        }));
        assert!(!is_9941_retryable(&ResponseCodes {
            codes: vec![rc("9941"), rc("9800")]
        }));
    }

    #[test]
    fn build_challenge_uses_3955_not_method_metadata_to_detect_decoupled() {
        let bpd = make_bpd();
        let method = bpd
            .tan_method(&SecurityFunction::new("921").unwrap())
            .unwrap();
        let hitan = HitanResponse {
            version: 7,
            tan_process: TanProcess::Process4,
            order_hash: None,
            task_reference: Some("TASK-1".into()),
            challenge_text: Some("Approve in app".into()),
            challenge_hhduc: None,
            valid_until: None,
            tan_medium_name: None,
        };
        let now = Timestamp::from_second(1_700_000_000).unwrap();

        // 0030 with decoupled method -> NOT decoupled!
        let c_manual = build_challenge(
            &hitan,
            &ResponseCodes {
                codes: vec![rc("0030")],
            },
            Some(method),
            now,
        )
        .unwrap();
        assert!(!c_manual.decoupled);
        assert_eq!(c_manual.not_before, None);
        assert_eq!(c_manual.polls_remaining, None);

        // 3955 -> decoupled with not_before = now + wait_before_first_poll (5s) and polls_remaining = 30
        let c_decoupled = build_challenge(
            &hitan,
            &ResponseCodes {
                codes: vec![rc("3955")],
            },
            Some(method),
            now,
        )
        .unwrap();
        assert!(c_decoupled.decoupled);
        assert_eq!(
            c_decoupled.not_before,
            Some(Timestamp::from_second(1_700_000_005).unwrap())
        );
        assert_eq!(c_decoupled.polls_remaining, Some(30));
        assert_eq!(c_decoupled.auto_polling_allowed, Some(true));
    }

    #[test]
    fn task_reference_override_never_and_missing_task_reference_edge_cases() {
        // TaskReference validation and Display
        assert!(matches!(
            TaskReference::new(""),
            Err(FinTSError::InvalidResponse(_))
        ));
        assert!(matches!(
            TaskReference::new("   "),
            Err(FinTSError::InvalidResponse(_))
        ));
        let tref = TaskReference::try_from("TASK-XYZ".to_owned()).unwrap();
        assert_eq!(format!("{tref}"), "TASK-XYZ");
        assert_eq!(String::from(tref), "TASK-XYZ");

        // should_attach_hktan with TanOverride::Never (both HKIDN and business order)
        let bpd = make_bpd();
        let session =
            SessionState::new(Blz::new("10000000").unwrap(), UserId::new("alice").unwrap());
        let two_step = SecurityFunction::new("921").unwrap();

        let mut profile_never = default_profile();
        profile_never.tan_overrides =
            &[("HKIDN", TanOverride::Never), ("HKCAZ", TanOverride::Never)];
        assert!(!should_attach_hktan(
            &two_step,
            &profile_never,
            &session,
            Some(&bpd),
            "HKIDN"
        ));
        assert!(!should_attach_hktan(
            &two_step,
            &profile_never,
            &session,
            Some(&bpd),
            "HKCAZ"
        ));

        // build_challenge missing task_reference -> InvalidResponse
        let hitan_no_ref = HitanResponse {
            version: 7,
            tan_process: TanProcess::Process4,
            order_hash: None,
            task_reference: None,
            challenge_text: Some("Prompt".into()),
            challenge_hhduc: None,
            valid_until: None,
            tan_medium_name: None,
        };
        let codes_0030 = ResponseCodes {
            codes: vec![ReturnCode {
                code: "0030".into(),
                text: "Auftrag empfangen".into(),
                scope: ReturnCodeScope::Segment {
                    number: 3,
                    order_code: None,
                },
                reference_element: None,
                parameters: vec![],
            }],
        };
        let err = build_challenge(
            &hitan_no_ref,
            &codes_0030,
            None,
            Timestamp::from_second(1_773_576_000).unwrap(),
        )
        .unwrap_err();
        assert!(matches!(err, FinTSError::InvalidResponse(_)));
    }
}
