//! Data-driven bank configuration, declarative bank profiles, directory lookup, and quirks.
//!
//! Instead of scattering `if blz == ...` branches across protocol logic, `rs-fints` captures
//! bank-specific differences declaratively in [`BankProfile`] (resolved automatically via
//! [`profile_for_blz`] or overridden via [`BankConfig::with_profile`] /
//! [`crate::BankClientBuilder::with_profile`]) and wire-level framing fixes in
//! [`quirks::QuirkPipeline`].
//!
//! # Built-In Bank Profiles
//!
//! All built-in profiles currently carry [`ProfileMaturity::Provisional`] until validated
//! against consented, structurally masked live-bank replay traces in CI.
//!
//! | Profile | Maturity | BLZ / Heuristic | Notable Behavior |
//! |---|---|---|---|
//! | [`dkb`] (`"dkb"`) | `Provisional` | `12030000` | Standard FinTS 3.0 defaults (`BookingIdSource::None`; `<AcctSvcrRef>` remains in `bank_reference`). |
//! | [`comdirect`] (`"comdirect"`) | `Provisional` | `20041111`, `20041133`, `20041144`, `20041155`, `20041166`, `20041177` | Standard FinTS 3.0 defaults. |
//! | [`consorsbank`] (`"consorsbank"`) | `Provisional` | `70120400`, `76030080` | Unverified third-party-reported defaults: appends `"001"` to 9–10 digit user IDs; always attaches `HKTAN` for `HKSAL`/`HKKAZ`. |
//! | [`ing`] (`"ing"`) | `Provisional` | `50010517` | Unverified third-party-reported defaults: [`InitMode::DirectPinOnly`] (`"999"`) and never attaches `HKTAN` to `HKIDN`. |
//! | [`hvb`] (`"hvb"`) | `Provisional` | `70020270`, `71120078` | Standard FinTS 3.0 defaults. |
//! | [`sparkasse_fi`] (`"sparkasse-fi"`) | `Provisional` | Heuristic: 4th BLZ digit `5` | Standard FinTS 3.0 defaults. |
//! | [`volksbank_atruvia`] (`"volksbank-atruvia"`) | `Provisional` | Heuristic: 4th BLZ digit `6` or `9` | Standard FinTS 3.0 defaults. |
//! | [`default_profile`] (`"default"`) | `Provisional` | Fallback | Conservative FinTS 3.0 defaults. |
//!
//! Note that [`dkb`], [`comdirect`], [`hvb`], [`sparkasse_fi`], and [`volksbank_atruvia`]
//! currently use standard default FinTS 3.0 settings (identical protocol behavior to
//! [`default_profile`]). Fourth-digit BLZ matching (`5`, `6`, `9`) is heuristic rather than
//! an authoritative Bundesbank routing table; override with [`BankConfig::with_profile`] or
//! [`crate::BankClientBuilder::with_profile`] whenever needed.
//!
//! # Examples
//!
//! ```
//! use rs_fints::{BankConfig, Blz, InitMode, ProfileMaturity, profile_for_blz};
//!
//! let ing_blz = Blz::new("50010517")?;
//! let ing_profile = profile_for_blz(&ing_blz);
//! assert_eq!(ing_profile.id, "ing");
//! assert_eq!(ing_profile.maturity, ProfileMaturity::Provisional);
//! assert!(matches!(ing_profile.init_mode, InitMode::DirectPinOnly { .. }));
//!
//! let cfg = BankConfig::new(Blz::new("12030000")?, "https://fints.dkb.example/fints")?;
//! assert_eq!(cfg.effective_profile().id, "dkb");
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
    /// Direct PIN-only initialization without two-step `HKTAN` on login (e.g., ING-DiBa).
    DirectPinOnly {
        /// Security function code to use directly (typically `"999"`).
        security_function: &'static str,
    },
}

/// Explicit per-order override for attaching `HKTAN:4` regardless of `HIPINS`.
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
    /// Append `"001"` when the user ID consists of 9 or 10 ASCII digits (Consorsbank rule).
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
/// have been validated against consented, structurally masked live-bank replay
/// evidence in CI.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileMaturity {
    /// Derived from FinTS 3.0 specifications or third-party reports; not yet verified
    /// against consented masked live-bank replay traces in CI.
    Provisional,
    /// Verified against consented, structurally masked live-bank replay evidence in CI.
    Verified,
}

/// Source of stable per-booking IDs guaranteed unique by a bank backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BookingIdSource {
    /// Do not populate `Transaction::booking_id` (no bank stability guarantee).
    None,
    /// Populate `booking_id` from booked CAMT `<Ntry><AcctSvcrRef>` (still deduplication-guarded).
    CamtEntryAcctSvcrRef,
}

/// Declarative per-bank behavior profile avoiding `if blz == ...` logic in protocol code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BankProfile {
    /// Stable profile identifier (e.g., `"dkb"`, `"sparkasse-fi"`, `"default"`).
    pub id: &'static str,
    /// Verification maturity of this profile (see [`ProfileMaturity`]).
    pub maturity: ProfileMaturity,
    /// Dialog initialization strategy.
    pub init_mode: InitMode,
    /// Explicit per-order `HKTAN` attachment overrides (`(order_code, override)`).
    pub tan_overrides: &'static [(&'static str, TanOverride)],
    /// Wire user-ID formatting rule.
    pub user_id_rule: UserIdRule,
    /// Strategy for extracting stable booking IDs.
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

/// Provisional built-in profile for Sparkassen / Finanz Informatik backends (matched
/// heuristically by 4th BLZ digit `5`).
///
/// Currently uses standard FinTS 3.0 default settings (identical protocol behavior to
/// [`default_profile`]).
#[must_use]
pub const fn sparkasse_fi() -> BankProfile {
    BankProfile {
        id: "sparkasse-fi",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Provisional built-in profile for DKB (`12030000`).
///
/// Currently uses standard FinTS 3.0 default settings, including [`BookingIdSource::None`]
/// (CAMT `<AcctSvcrRef>` is still preserved in [`crate::Transaction::bank_reference`]).
/// Callers who have verified stable reference uniqueness may opt into
/// [`BookingIdSource::CamtEntryAcctSvcrRef`] via [`BankConfig::with_profile`] or
/// [`crate::BankClientBuilder::with_profile`].
#[must_use]
pub const fn dkb() -> BankProfile {
    BankProfile {
        id: "dkb",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Provisional built-in profile for comdirect (`20041111`, `20041133`, `20041144`,
/// `20041155`, `20041166`, `20041177`).
///
/// Currently uses standard FinTS 3.0 default settings (identical protocol behavior to
/// [`default_profile`]).
#[must_use]
pub const fn comdirect() -> BankProfile {
    BankProfile {
        id: "comdirect",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Provisional built-in profile for Consorsbank (`70120400`, `76030080`).
///
/// Carries unverified third-party-reported defaults: appends `"001"` to 9–10 digit
/// user IDs ([`UserIdRule::Append001If9Or10Digits`]) and forces `HKTAN` attachment on
/// `HKSAL` and `HKKAZ`. Override with `with_profile(default_profile())` if an account
/// requires standard FinTS 3.0 defaults instead.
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

/// Provisional built-in profile for ING-DiBa (`50010517`).
///
/// Carries unverified third-party-reported defaults: uses [`InitMode::DirectPinOnly`]
/// (`"999"`) and suppresses `HKTAN` on `HKIDN`. Override with
/// `with_profile(default_profile())` if standard two-step initialization is required.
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

/// Provisional built-in profile for HypoVereinsbank / UniCredit (`70020270`, `71120078`).
///
/// Currently uses standard FinTS 3.0 default settings (identical protocol behavior to
/// [`default_profile`]).
#[must_use]
pub const fn hvb() -> BankProfile {
    BankProfile {
        id: "hvb",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Provisional built-in profile for Volks- und Raiffeisenbanken / Atruvia backends
/// (matched heuristically by 4th BLZ digit `6` or `9`).
///
/// Currently uses standard FinTS 3.0 default settings (identical protocol behavior to
/// [`default_profile`]).
#[must_use]
pub const fn volksbank_atruvia() -> BankProfile {
    BankProfile {
        id: "volksbank-atruvia",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Conservative provisional default profile for unrecognized German FinTS 3.0 banks.
#[must_use]
pub const fn default_profile() -> BankProfile {
    BankProfile {
        id: "default",
        maturity: ProfileMaturity::Provisional,
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Resolve the built-in [`BankProfile`] matching a German [`Blz`].
///
/// Matches exact known BLZs first ([`dkb`], [`comdirect`], [`consorsbank`], [`ing`],
/// [`hvb`]), then applies heuristic 4th-digit matching (`'5'` → [`sparkasse_fi`],
/// `'6'` or `'9'` → [`volksbank_atruvia`]), falling back to [`default_profile`].
/// All built-in profiles are currently [`ProfileMaturity::Provisional`].
#[must_use]
pub fn profile_for_blz(blz: &Blz) -> BankProfile {
    match blz.as_str() {
        "12030000" => dkb(),
        "20041111" | "20041133" | "20041144" | "20041155" | "20041166" | "20041177" => comdirect(),
        "70120400" | "76030080" => consorsbank(),
        "50010517" => ing(),
        "70020270" | "71120078" => hvb(),
        other => match other.as_bytes().get(3) {
            Some(b'5') => sparkasse_fi(),
            Some(b'6' | b'9') => volksbank_atruvia(),
            _ => default_profile(),
        },
    }
}

/// Target bank endpoint configuration supplied when constructing a [`crate::BankClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BankConfig {
    /// 8-digit German Bankleitzahl.
    pub blz: Blz,
    /// FinTS 3.0 PIN/TAN endpoint URL.
    pub url: String,
    /// Optional explicit [`BankProfile`] override; defaults to [`profile_for_blz`].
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

    /// Override the automatically resolved [`BankProfile`].
    #[must_use]
    pub fn with_profile(mut self, profile: BankProfile) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Return the explicit profile if configured, otherwise [`profile_for_blz`].
    #[must_use]
    pub fn effective_profile(&self) -> BankProfile {
        self.profile.unwrap_or_else(|| profile_for_blz(&self.blz))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_profiles_are_provisional_without_booking_id_source() {
        let builtins = [
            sparkasse_fi(),
            dkb(),
            comdirect(),
            consorsbank(),
            ing(),
            hvb(),
            volksbank_atruvia(),
            default_profile(),
        ];

        for profile in builtins {
            assert_eq!(
                profile.maturity,
                ProfileMaturity::Provisional,
                "built-in profile '{}' must be Provisional",
                profile.id
            );
            assert_eq!(
                profile.booking_id_source,
                BookingIdSource::None,
                "built-in profile '{}' must default to BookingIdSource::None",
                profile.id
            );
        }
    }

    #[test]
    fn standard_builtin_profiles_match_default_profile_behavior() {
        let default = default_profile();
        let standard_profiles = [
            dkb(),
            comdirect(),
            hvb(),
            sparkasse_fi(),
            volksbank_atruvia(),
        ];

        for profile in standard_profiles {
            assert_eq!(profile.init_mode, default.init_mode, "{}", profile.id);
            assert_eq!(
                profile.tan_overrides, default.tan_overrides,
                "{}",
                profile.id
            );
            assert_eq!(profile.user_id_rule, default.user_id_rule, "{}", profile.id);
            assert_eq!(
                profile.booking_id_source, default.booking_id_source,
                "{}",
                profile.id
            );
        }
    }

    #[test]
    fn comdirect_blz_matching_is_explicit_and_excludes_20041122() {
        for blz in [
            "20041111", "20041133", "20041144", "20041155", "20041166", "20041177",
        ] {
            assert_eq!(
                profile_for_blz(&Blz::new(blz).unwrap()).id,
                "comdirect",
                "expected comdirect for BLZ {blz}"
            );
        }

        assert_eq!(
            profile_for_blz(&Blz::new("20041122").unwrap()).id,
            "default"
        );
    }

    #[test]
    fn resolves_known_bank_profiles_and_user_id_rules() {
        assert_eq!(profile_for_blz(&Blz::new("12030000").unwrap()).id, "dkb");
        assert_eq!(profile_for_blz(&Blz::new("50010517").unwrap()).id, "ing");
        for blz in ["70120400", "76030080"] {
            assert_eq!(
                profile_for_blz(&Blz::new(blz).unwrap()).id,
                "consorsbank",
                "expected consorsbank for BLZ {blz}"
            );
        }
        for blz in ["70020270", "71120078"] {
            assert_eq!(
                profile_for_blz(&Blz::new(blz).unwrap()).id,
                "hvb",
                "expected hvb for BLZ {blz}"
            );
        }
        assert_eq!(
            profile_for_blz(&Blz::new("10050000").unwrap()).id,
            "sparkasse-fi"
        );
        for blz in ["10060000", "10090000"] {
            assert_eq!(
                profile_for_blz(&Blz::new(blz).unwrap()).id,
                "volksbank-atruvia",
                "expected volksbank-atruvia for BLZ {blz}"
            );
        }
        assert_eq!(
            profile_for_blz(&Blz::new("10010010").unwrap()).id,
            "default"
        );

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
}
