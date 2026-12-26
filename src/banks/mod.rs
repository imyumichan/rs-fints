//! Data-driven bank configuration, declarative bank profiles, directory lookup, and quirks.
//!
//! Instead of scattering `if blz == ...` branches across protocol logic, `rs-fints` captures
//! bank-specific differences declaratively in [`BankProfile`] and wire-level framing fixes in
//! [`quirks::QuirkPipeline`].
//!
//! Every [`BankConfig`] uses [`default_profile`] unless a profile is set explicitly via
//! [`BankConfig::with_profile`] or [`crate::BankClientBuilder::with_profile`]. The BLZ never
//! selects a profile.
//!
//! # Built-In Bank Profiles
//!
//! [`default_profile`] carries [`ProfileMaturity::Verified`] based on live read-only runs
//! against German FinTS 3.0 banks (`1822direkt`, `norisbank`, `comdirect`). Opt-in presets
//! remain [`ProfileMaturity::Provisional`] until verified against live bank runs or masked
//! replay traces in CI.
//!
//! | Profile | Maturity | Status | Behavior |
//! |---|---|---|---|
//! | [`default_profile`] (`"default"`) | `Verified` | Generic, default | Standard FinTS 3.0 two-step init; no overrides. |
//! | [`ing`] (`"ing"`) | `Provisional` | Opt-in, unverified | Uses [`InitMode::DirectPinOnly`] (`"999"`) for the whole dialog: never attaches `HKTAN`, never retries or learns `9075`. |
//! | [`consorsbank`] (`"consorsbank"`) | `Provisional` | Opt-in, unverified | Appends `"001"` to 9–10 digit user IDs; always attaches `HKTAN` for `HKSAL`/`HKKAZ`. |
//! | [`dkb`] (`"dkb"`) | `Provisional` | Opt-in, unverified, no source | Populates `Transaction::booking_id` from booked CAMT `<Ntry><AcctSvcrRef>` (IDs colliding within one fetch are cleared). |
//!
//! # Examples
//!
//! ```
//! use rs_fints::banks::{default_profile, ing};
//! use rs_fints::{BankConfig, Blz, InitMode, ProfileMaturity};
//!
//! let cfg = BankConfig::new(Blz::new("50010517")?, "https://fints.example/fints")?;
//! assert_eq!(cfg.effective_profile(), default_profile());
//! assert_eq!(cfg.effective_profile().maturity, ProfileMaturity::Verified);
//!
//! let cfg = cfg.with_profile(ing());
//! assert!(matches!(
//!     cfg.effective_profile().init_mode,
//!     InitMode::DirectPinOnly { .. }
//! ));
//! assert_eq!(cfg.effective_profile().maturity, ProfileMaturity::Provisional);
//! # Ok::<(), rs_fints::FinTSError>(())
//! ```

pub mod directory;
pub mod quirks;

use crate::error::{FinTSError, Result};
use crate::types::{Blz, UserId};

/// Dialog initialization strategy for a bank family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitMode {
    /// Standard FinTS 3.0 synchronisation (`HKSYN`) followed by two-step dialog init.
    Standard,
    /// Direct PIN-only initialization without two-step `HKTAN` on login (used by the opt-in
    /// [`ing`] preset).
    DirectPinOnly {
        /// Security function code to use directly (typically `"999"`).
        security_function: &'static str,
    },
}

/// Explicit per-order override for attaching `HKTAN` process `4` regardless of `HIPINS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TanOverride {
    /// Always attach `HKTAN` for this order code.
    Always,
    /// Never attach `HKTAN` for this order code.
    Never,
}

/// Bank-specific normalization rule applied to the wire user ID (`Benutzerkennung`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserIdRule {
    /// Send the caller-supplied user ID unchanged.
    AsIs,
    /// Append `"001"` when the user ID consists of 9 or 10 ASCII digits (used by the opt-in
    /// [`consorsbank`] preset; unverified).
    Append001If9Or10Digits,
}

impl UserIdRule {
    /// Apply this normalization rule to `user_id` for wire encoding.
    #[must_use]
    pub fn apply(&self, user_id: &UserId) -> UserId {
        match self {
            Self::AsIs => user_id.clone(),
            Self::Append001If9Or10Digits => {
                let raw = user_id.as_str();
                if (raw.len() == 9 || raw.len() == 10) && raw.bytes().all(|b| b.is_ascii_digit()) {
                    let suffixed = format!("{raw}001");
                    UserId::new(suffixed).unwrap_or_else(|_| user_id.clone())
                } else {
                    user_id.clone()
                }
            }
        }
    }
}

/// Verification maturity of a [`BankProfile`].
///
/// Built-in profiles start as [`ProfileMaturity::Provisional`] until their settings
/// have been validated against live German bank runs or consented, structurally masked
/// live-bank replay traces.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileMaturity {
    /// Not yet verified against live bank runs or masked replay traces; may rest on
    /// FinTS 3.0 specifications, third-party reports, or no source at all.
    Provisional,
    /// Verified against live bank runs (and, where committed, masked replay traces in CI).
    Verified,
}

/// Source of `Transaction::booking_id`, chosen by the caller or an opt-in preset.
///
/// `rs-fints` does not assume the selected reference is unique or stable across fetches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookingIdSource {
    /// Do not populate `Transaction::booking_id` (no bank stability guarantee).
    None,
    /// Populate `booking_id` from booked CAMT `<Ntry><AcctSvcrRef>` (IDs that collide within
    /// one fetch are cleared).
    CamtEntryAcctSvcrRef,
}

/// Declarative per-bank behavior profile avoiding `if blz == ...` logic in protocol code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankProfile {
    /// Stable profile identifier (e.g., `"default"`, `"ing"`).
    pub id: &'static str,
    /// Verification maturity of this profile (see [`ProfileMaturity`]).
    pub maturity: ProfileMaturity,
    /// Dialog initialization strategy.
    pub init_mode: InitMode,
    /// Explicit per-order `HKTAN` attachment overrides (`(order_code, override)`).
    pub tan_overrides: &'static [(&'static str, TanOverride)],
    /// Wire user-ID formatting rule.
    pub user_id_rule: UserIdRule,
    /// Source of `Transaction::booking_id` (see [`BookingIdSource`]).
    pub booking_id_source: BookingIdSource,
}

impl BankProfile {
    /// Look up any explicit [`TanOverride`] configured for `order_code`.
    #[must_use]
    pub fn tan_override_for(&self, order_code: &str) -> Option<TanOverride> {
        self.tan_overrides
            .iter()
            .find_map(|&(code, ov)| (code == order_code).then_some(ov))
    }
}

/// Opt-in preset for DKB. **Unverified** ([`ProfileMaturity::Provisional`]): no bank
/// documentation or report establishes this rule; never applied automatically. Populates
/// `Transaction::booking_id` from booked CAMT `<Ntry><AcctSvcrRef>`; collisions are cleared
/// within one fetch, and stability across fetches is unverified.
#[must_use]
pub const fn dkb() -> BankProfile {
    BankProfile {
        id: "dkb",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::CamtEntryAcctSvcrRef,
    }
}

/// Opt-in preset for Consorsbank. **Unverified** ([`ProfileMaturity::Provisional`]): based
/// on a third-party report, not bank documentation; never applied automatically. Appends
/// `001` to 9–10-digit numeric user IDs on the wire and always attaches `HKTAN` to
/// `HKSAL`/`HKKAZ`.
#[must_use]
pub const fn consorsbank() -> BankProfile {
    BankProfile {
        id: "consorsbank",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[
            ("HKSAL", TanOverride::Always),
            ("HKKAZ", TanOverride::Always),
        ],
        user_id_rule: UserIdRule::Append001If9Or10Digits,
        booking_id_source: BookingIdSource::None,
    }
}

/// Opt-in preset for ING-DiBa. **Unverified** ([`ProfileMaturity::Provisional`]): based on
/// a third-party report, not bank documentation; never applied automatically. Forces PIN-only
/// (`999`) for the whole dialog regardless of `SessionState::tan_method`, so it never attaches
/// `HKTAN` and never retries or learns `9075`.
#[must_use]
pub const fn ing() -> BankProfile {
    BankProfile {
        id: "ing",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::DirectPinOnly {
            security_function: "999",
        },
        tan_overrides: &[("HKIDN", TanOverride::Never)],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Generic FinTS 3.0 behavior, used for every bank unless a profile is set explicitly.
///
/// Carries [`ProfileMaturity::Verified`] based on live read-only runs (`1822direkt`,
/// `norisbank`, `comdirect`). This confirms standard FinTS 3.0 negotiation on those
/// backends, not universal compatibility with every German bank.
#[must_use]
pub const fn default_profile() -> BankProfile {
    BankProfile {
        id: "default",
        maturity: ProfileMaturity::Verified,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// All built-in [`BankProfile`] definitions, starting with [`default_profile`] followed by
/// opt-in presets.
///
/// New presets may be added in minor releases; callers must not rely on the slice length.
pub const BUILTIN_PROFILES: &[BankProfile] = &[default_profile(), ing(), consorsbank(), dkb()];

/// Target bank endpoint configuration supplied when constructing a [`crate::BankClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankConfig {
    /// 8-digit German Bankleitzahl.
    pub blz: Blz,
    /// FinTS 3.0 PIN/TAN endpoint URL.
    pub url: String,
    /// Optional explicit [`BankProfile`]; `None` means [`default_profile`].
    pub profile: Option<BankProfile>,
}

impl BankConfig {
    /// Construct a validated [`BankConfig`] for the given `blz` and `url`.
    pub fn new(blz: Blz, url: impl Into<String>) -> Result<Self> {
        let url = url.into();
        if url.trim().is_empty() {
            return Err(FinTSError::InvalidConfig(
                "bank FinTS URL must not be empty".into(),
            ));
        }
        Ok(Self {
            blz,
            url,
            profile: None,
        })
    }

    /// Set an explicit profile (for example an opt-in preset).
    #[must_use]
    pub fn with_profile(mut self, profile: BankProfile) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Return the explicit profile if configured, otherwise [`default_profile`].
    #[must_use]
    pub fn effective_profile(&self) -> BankProfile {
        self.profile.unwrap_or(default_profile())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_profile_maturities_match_verification_evidence() {
        assert_eq!(default_profile().maturity, ProfileMaturity::Verified);
        for profile in [ing(), consorsbank(), dkb()] {
            assert_eq!(
                profile.maturity,
                ProfileMaturity::Provisional,
                "opt-in profile '{}' must remain Provisional",
                profile.id
            );
        }
    }

    #[test]
    fn user_id_rule_appends_001_only_to_9_or_10_digit_ids() {
        let uid9 = UserId::new("123456789").unwrap();
        assert_eq!(
            UserIdRule::Append001If9Or10Digits.apply(&uid9).as_str(),
            "123456789001"
        );
        let uid12 = UserId::new("123456789001").unwrap();
        assert_eq!(
            UserIdRule::Append001If9Or10Digits.apply(&uid12).as_str(),
            "123456789001"
        );
    }

    #[test]
    fn default_profile_applies_to_every_previously_matched_blz() -> Result<()> {
        let blzs = [
            "12030000", "20041111", "20041133", "20041144", "20041155", "20041166", "20041177",
            "70120400", "76030080", "50010517", "70020270", "71120078", "10050000", "10060000",
            "10090000", "10010010",
        ];
        for blz in blzs {
            let cfg = BankConfig::new(Blz::new(blz)?, "https://bank.example/fints")?;
            assert_eq!(cfg.effective_profile(), default_profile(), "BLZ {blz}");
        }
        Ok(())
    }

    #[test]
    fn with_profile_applies_opt_in_presets_unchanged() -> Result<()> {
        let cfg = BankConfig::new(Blz::new("10010010")?, "https://bank.example/fints")?;
        for preset in [ing(), consorsbank(), dkb()] {
            assert_eq!(cfg.clone().with_profile(preset).effective_profile(), preset);
        }
        Ok(())
    }

    #[test]
    fn opt_in_presets_keep_their_bank_rules_and_default_has_none() {
        assert_eq!(
            ing().init_mode,
            InitMode::DirectPinOnly {
                security_function: "999"
            }
        );
        assert_eq!(ing().tan_override_for("HKIDN"), Some(TanOverride::Never));

        let consors = consorsbank();
        assert_eq!(consors.tan_override_for("HKSAL"), Some(TanOverride::Always));
        assert_eq!(consors.tan_override_for("HKKAZ"), Some(TanOverride::Always));
        assert_eq!(consors.user_id_rule, UserIdRule::Append001If9Or10Digits);

        assert_eq!(
            dkb().booking_id_source,
            BookingIdSource::CamtEntryAcctSvcrRef
        );

        let generic = default_profile();
        assert!(generic.tan_overrides.is_empty());
        assert_eq!(generic.user_id_rule, UserIdRule::AsIs);
        assert_eq!(generic.booking_id_source, BookingIdSource::None);
        assert_eq!(generic.init_mode, InitMode::Standard);
    }
}
