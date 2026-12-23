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
//! | Profile | BLZ / Heuristic | Notable Behavior |
//! |---|---|---|
//! | [`dkb`] (`"dkb"`) | `12030000` | Populates `Transaction::booking_id` from CAMT `<Ntry><AcctSvcrRef>` (collision-guarded). |
//! | [`comdirect`] (`"comdirect"`) | `20041111`–`20041177` | Standard FinTS 3.0 two-step init. |
//! | [`consorsbank`] (`"consorsbank"`) | `70120400`, `76030080` | Appends `"001"` to 9–10 digit user IDs; always attaches `HKTAN` for `HKSAL`/`HKKAZ`. |
//! | [`ing`] (`"ing"`) | `50010517` | Uses [`InitMode::DirectPinOnly`] (`"999"`) and never attaches `HKTAN` to `HKIDN`. |
//! | [`hvb`] (`"hvb"`) | `70020270`, `71120078` | Standard FinTS 3.0 two-step init. |
//! | [`sparkasse_fi`] (`"sparkasse-fi"`) | 4th BLZ digit `5` | Standard Finanz Informatik profile. |
//! | [`volksbank_atruvia`] (`"volksbank-atruvia"`) | 4th BLZ digit `6` or `9` | Standard Atruvia profile. |
//! | [`default_profile`] (`"default"`) | Fallback | Conservative FinTS 3.0 defaults. |
//!
//! # Examples
//!
//! ```
//! use rs_fints::{BankConfig, Blz, InitMode, profile_for_blz};
//!
//! let ing_blz = Blz::new("50010517")?;
//! let ing_profile = profile_for_blz(&ing_blz);
//! assert_eq!(ing_profile.id, "ing");
//! assert!(matches!(ing_profile.init_mode, InitMode::DirectPinOnly { .. }));
//!
//! let cfg = BankConfig::new(Blz::new("12030000")?, "https://fints.dkb.example/fints")?;
//! assert_eq!(cfg.effective_profile().id, "dkb");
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

/// Built-in profile for Sparkassen / Finanz Informatik backends.
#[must_use]
pub const fn sparkasse_fi() -> BankProfile {
    BankProfile {
        id: "sparkasse-fi",
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Built-in profile for DKB (`12030000`).
#[must_use]
pub const fn dkb() -> BankProfile {
    BankProfile {
        id: "dkb",
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::CamtEntryAcctSvcrRef,
    }
}

/// Built-in profile for comdirect (`200411xx`).
#[must_use]
pub const fn comdirect() -> BankProfile {
    BankProfile {
        id: "comdirect",
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Built-in profile for Consorsbank (`70120400`, `76030080`).
#[must_use]
pub const fn consorsbank() -> BankProfile {
    BankProfile {
        id: "consorsbank",
        init_mode: InitMode::Standard,
        tan_overrides: &[
            ("HKSAL", TanOverride::Always),
            ("HKKAZ", TanOverride::Always),
        ],
        user_id_rule: UserIdRule::Append001If9Or10Digits,
        booking_id_source: BookingIdSource::None,
    }
}

/// Built-in profile for ING-DiBa (`50010517`).
#[must_use]
pub const fn ing() -> BankProfile {
    BankProfile {
        id: "ing",
        init_mode: InitMode::DirectPinOnly {
            security_function: "999",
        },
        tan_overrides: &[("HKIDN", TanOverride::Never)],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Built-in profile for HypoVereinsbank / UniCredit (`70020270`, `71120078`).
#[must_use]
pub const fn hvb() -> BankProfile {
    BankProfile {
        id: "hvb",
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Built-in profile for Volks- und Raiffeisenbanken / Atruvia backends.
#[must_use]
pub const fn volksbank_atruvia() -> BankProfile {
    BankProfile {
        id: "volksbank-atruvia",
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Conservative default profile for unrecognized German FinTS 3.0 banks.
#[must_use]
pub const fn default_profile() -> BankProfile {
    BankProfile {
        id: "default",
        init_mode: InitMode::Standard,
        tan_overrides: &[],
        user_id_rule: UserIdRule::AsIs,
        booking_id_source: BookingIdSource::None,
    }
}

/// Resolve the built-in [`BankProfile`] matching a German [`Blz`].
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
    fn resolves_known_bank_profiles_and_user_id_rules() {
        assert_eq!(profile_for_blz(&Blz::new("12030000").unwrap()).id, "dkb");
        assert_eq!(profile_for_blz(&Blz::new("50010517").unwrap()).id, "ing");
        assert_eq!(
            profile_for_blz(&Blz::new("70120400").unwrap()).id,
            "consorsbank"
        );
        assert_eq!(
            profile_for_blz(&Blz::new("10050000").unwrap()).id,
            "sparkasse-fi"
        );
        assert_eq!(
            profile_for_blz(&Blz::new("10090000").unwrap()).id,
            "volksbank-atruvia"
        );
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
