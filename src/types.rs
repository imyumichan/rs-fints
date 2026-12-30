//! Validated domain newtypes, account identity, credentials, and clock abstraction.
//!
//! All domain identifiers ([`Blz`], [`Iban`], [`Bic`], [`Currency`], [`ProductId`],
//! [`ProductVersion`], [`SecurityFunction`], [`UserId`], [`SystemId`]) validate their
//! invariants on construction and during `serde` deserialization, returning
//! [`FinTSError::InvalidConfig`] on malformed input.
//!
//! Sensitive identifiers ([`Iban`], [`UserId`], [`SystemId`], and [`Credentials`]) redact
//! their values in [`fmt::Debug`] output so they do not leak into logs or panic traces.
//!
//! # Examples
//!
//! ```
//! use jiff::civil::Date;
//! use rs_fints::{AccountKey, Bic, Blz, Currency, DateRange, Iban, Money};
//! use rust_decimal::Decimal;
//! use std::str::FromStr;
//!
//! let blz = Blz::new("12030000")?;
//! let iban = Iban::new("de89 3704 0044 0532 0130 00")?;
//! let bic = Bic::new("byladem1001")?;
//! assert_eq!(iban.as_str(), "DE89370400440532013000");
//! assert_eq!(bic.as_str(), "BYLADEM1001");
//! assert_eq!(format!("{iban:?}"), "Iban(****)");
//!
//! // National account keys strip leading zeros while preserving "0".
//! let k1 = AccountKey::national(blz.clone(), "00012345", None)?;
//! let k2 = AccountKey::national(blz, "12345", None)?;
//! assert_eq!(k1, k2);
//!
//! let money = Money::new(Decimal::from_str("42.50").unwrap(), Currency::new("eur")?);
//! assert_eq!(money.currency.as_str(), "EUR");
//!
//! let range = DateRange::new(
//!     Some(Date::constant(2026, 1, 1)),
//!     Some(Date::constant(2026, 1, 31)),
//! )?;
//! assert_eq!(range.from(), Some(Date::constant(2026, 1, 1)));
//! # Ok::<(), rs_fints::FinTSError>(())
//! ```

use std::fmt;

use jiff::Timestamp;
use jiff::civil::Date;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, Result};
use crate::secret::Pin;

/// Validated German Bankleitzahl (8 ASCII digits).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Blz(String);

impl Blz {
    /// Construct a [`Blz`] from an 8-digit ASCII string.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let s = value.into();
        if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FinTSError::InvalidConfig(format!(
                "BLZ must be exactly 8 ASCII digits, got length {}",
                s.len()
            )));
        }
        Ok(Self(s))
    }

    /// Borrow the underlying 8-digit BLZ string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Blz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Blz {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<Blz> for String {
    fn from(value: Blz) -> Self {
        value.0
    }
}

/// Normalized International Bank Account Number (IBAN).
///
/// Whitespace is stripped and letters are normalized to ASCII uppercase.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Iban(String);

impl Iban {
    /// Construct and validate an [`Iban`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let normalized: String = value
            .as_ref()
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();

        if !(15..=34).contains(&normalized.len()) {
            return Err(FinTSError::InvalidConfig(format!(
                "IBAN length must be between 15 and 34 characters, got {}",
                normalized.len()
            )));
        }

        let bytes = normalized.as_bytes();
        let valid_prefix = bytes[0].is_ascii_uppercase()
            && bytes[1].is_ascii_uppercase()
            && bytes[2].is_ascii_digit()
            && bytes[3].is_ascii_digit();
        let valid_body = bytes[4..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());

        if !valid_prefix || !valid_body {
            return Err(FinTSError::InvalidConfig(
                "IBAN must start with 2 letters, 2 digits, followed by ASCII alphanumerics".into(),
            ));
        }

        Ok(Self(normalized))
    }

    /// Borrow the normalized IBAN string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Iban {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Iban(****)")
    }
}

impl fmt::Display for Iban {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Iban {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<Iban> for String {
    fn from(value: Iban) -> Self {
        value.0
    }
}

/// Validated SWIFT Business Identifier Code (8 or 11 ASCII alphanumeric characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Bic(String);

impl Bic {
    /// Construct and validate a [`Bic`].
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let normalized = value.as_ref().trim().to_ascii_uppercase();
        if normalized.len() != 8 && normalized.len() != 11 {
            return Err(FinTSError::InvalidConfig(format!(
                "BIC must be 8 or 11 characters, got {}",
                normalized.len()
            )));
        }
        if !normalized
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return Err(FinTSError::InvalidConfig(
                "BIC must contain only ASCII alphanumeric characters".into(),
            ));
        }
        Ok(Self(normalized))
    }

    /// Borrow the normalized BIC string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Bic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Bic {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<Bic> for String {
    fn from(value: Bic) -> Self {
        value.0
    }
}

/// Online-banking user identifier (`Benutzerkennung`) or customer ID (`Kunden-ID`).
///
/// Redacts its value in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UserId(String);

impl UserId {
    /// Construct a non-empty [`UserId`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(FinTSError::InvalidConfig(
                "user ID must not be empty".into(),
            ));
        }
        Ok(Self(s))
    }

    /// Borrow the underlying user identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UserId(****)")
    }
}

impl TryFrom<String> for UserId {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<UserId> for String {
    fn from(value: UserId) -> Self {
        value.0
    }
}

/// Bank-assigned FinTS client system identifier (`Kundensystem-ID`).
///
/// Before synchronisation this has the sentinel value `"0"` ([`SystemId::unassigned`]).
/// Redacts its value in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SystemId(String);

impl SystemId {
    /// Construct a non-empty [`SystemId`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let s = value.into();
        if s.trim().is_empty() {
            return Err(FinTSError::InvalidConfig(
                "system ID must not be empty".into(),
            ));
        }
        Ok(Self(s))
    }

    /// Sentinel unassigned system ID (`"0"`) used prior to `HKSYN`.
    #[must_use]
    pub fn unassigned() -> Self {
        Self("0".to_owned())
    }

    /// Returns `true` when this system ID is still the unassigned sentinel `"0"`.
    #[must_use]
    pub fn is_unassigned(&self) -> bool {
        self.0 == "0"
    }

    /// Borrow the underlying system ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SystemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_unassigned() {
            f.write_str("SystemId(0)")
        } else {
            f.write_str("SystemId(****)")
        }
    }
}

impl TryFrom<String> for SystemId {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<SystemId> for String {
    fn from(value: SystemId) -> Self {
        value.0
    }
}

/// DK-registered FinTS Product ID (`Produktbezeichnung`, 1..=25 characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProductId(String);

impl ProductId {
    /// Maximum length allowed by the FinTS `HKVVB` specification.
    pub const MAX_LEN: usize = 25;

    /// Construct and validate a [`ProductId`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let s = value.into();
        let len = s.chars().count();
        if s.trim().is_empty() || len > Self::MAX_LEN {
            return Err(FinTSError::InvalidConfig(format!(
                "product ID must be 1..={} characters, got {len}",
                Self::MAX_LEN
            )));
        }
        Ok(Self(s))
    }

    /// Borrow the underlying product ID string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProductId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ProductId {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<ProductId> for String {
    fn from(value: ProductId) -> Self {
        value.0
    }
}

/// Application product version sent in `HKVVB` (`Produktversion`, 1..=5 characters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProductVersion(String);

impl ProductVersion {
    /// Maximum length allowed by the FinTS `HKVVB` specification.
    pub const MAX_LEN: usize = 5;

    /// Construct and validate a [`ProductVersion`].
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let s = value.into();
        let len = s.chars().count();
        if s.trim().is_empty() || len > Self::MAX_LEN {
            return Err(FinTSError::InvalidConfig(format!(
                "product version must be 1..={} characters, got {len}",
                Self::MAX_LEN
            )));
        }
        Ok(Self(s))
    }

    /// Borrow the underlying product version string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProductVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ProductVersion {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<ProductVersion> for String {
    fn from(value: ProductVersion) -> Self {
        value.0
    }
}

/// FinTS PIN/TAN security function code (e.g., `"999"` for one-step PIN-only, `"921"` for pushTAN).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SecurityFunction(String);

impl SecurityFunction {
    /// Construct and validate a [`SecurityFunction`] (1..=3 ASCII digits).
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let s = value.into();
        if s.is_empty() || s.len() > 3 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(FinTSError::InvalidConfig(format!(
                "security function must be 1..=3 ASCII digits, got '{s}'"
            )));
        }
        Ok(Self(s))
    }

    /// One-step PIN-only security function (`"999"`).
    #[must_use]
    pub fn pin_only() -> Self {
        Self("999".to_owned())
    }

    /// Returns `true` if this is the one-step PIN-only security function (`"999"`).
    #[must_use]
    pub fn is_pin_only(&self) -> bool {
        self.0 == "999"
    }

    /// Borrow the underlying security function code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecurityFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for SecurityFunction {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<SecurityFunction> for String {
    fn from(value: SecurityFunction) -> Self {
        value.0
    }
}

/// Validated ISO 4217 3-letter uppercase currency code (e.g., `"EUR"`, `"USD"`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Currency(String);

impl Currency {
    /// Construct and validate an ISO 4217 currency code.
    pub fn new(value: impl AsRef<str>) -> Result<Self> {
        let normalized = value.as_ref().trim().to_ascii_uppercase();
        if normalized.len() != 3 || !normalized.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(FinTSError::InvalidConfig(format!(
                "currency must be 3 ASCII letters, got '{normalized}'"
            )));
        }
        Ok(Self(normalized))
    }

    /// Borrow the uppercase 3-letter currency code.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for Currency {
    type Error = FinTSError;

    fn try_from(value: String) -> Result<Self> {
        Self::new(value)
    }
}

impl From<Currency> for String {
    fn from(value: Currency) -> Self {
        value.0
    }
}

/// Exact monetary amount paired with its ISO 4217 currency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Money {
    /// Exact decimal amount preserving full scale from the bank.
    pub amount: Decimal,
    /// ISO 4217 currency code.
    pub currency: Currency,
}

impl Money {
    /// Construct a new [`Money`] value.
    #[must_use]
    pub fn new(amount: Decimal, currency: Currency) -> Self {
        Self { amount, currency }
    }
}

/// Inclusive civil date range filter for statement queries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DateRange {
    from: Option<Date>,
    to: Option<Date>,
}

impl DateRange {
    /// Construct a validated [`DateRange`], returning an error if `from > to`.
    pub fn new(from: Option<Date>, to: Option<Date>) -> Result<Self> {
        if let (Some(start), Some(end)) = (from, to)
            && start > end
        {
            return Err(FinTSError::InvalidConfig(format!(
                "date range start ({start}) must not be after end ({end})"
            )));
        }
        Ok(Self { from, to })
    }

    /// An unbounded date range (neither start nor end date specified).
    #[must_use]
    pub fn unbounded() -> Self {
        Self::default()
    }

    /// Optional inclusive start date.
    #[must_use]
    pub fn from(&self) -> Option<Date> {
        self.from
    }

    /// Optional inclusive end date.
    #[must_use]
    pub fn to(&self) -> Option<Date> {
        self.to
    }
}

/// Normalize a national account number by stripping leading ASCII `'0'`s while keeping `"0"`.
fn normalize_account_number(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_start_matches('0');
    if stripped.is_empty() && !trimmed.is_empty() {
        "0".to_owned()
    } else {
        stripped.to_owned()
    }
}

fn normalize_subaccount(subaccount: Option<String>) -> Option<String> {
    subaccount.and_then(|s| {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

/// Canonical account identity preserving subaccount (`Unterkontomerkmal`) distinction.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccountKey {
    /// German national account identity (`BLZ` + normalized account number + optional subaccount).
    National {
        /// 8-digit German Bankleitzahl.
        blz: Blz,
        /// National account number with leading zeros stripped (keeping `"0"` if all zeros).
        number: String,
        /// Optional FinTS subaccount discriminator (`Unterkontomerkmal`).
        subaccount: Option<String>,
    },
    /// IBAN-based identity used when national account number is unavailable.
    Iban {
        /// Normalized IBAN.
        iban: Iban,
        /// Optional FinTS subaccount discriminator (`Unterkontomerkmal`).
        subaccount: Option<String>,
    },
}

impl AccountKey {
    /// Construct a normalized [`AccountKey::National`], stripping leading zeros from `number`
    /// while preserving `"0"`.
    pub fn national(blz: Blz, number: impl AsRef<str>, subaccount: Option<String>) -> Result<Self> {
        let normalized = normalize_account_number(number.as_ref());
        if normalized.is_empty() {
            return Err(FinTSError::InvalidConfig(
                "national account number must not be empty".into(),
            ));
        }
        Ok(Self::National {
            blz,
            number: normalized,
            subaccount: normalize_subaccount(subaccount),
        })
    }

    /// Construct an [`AccountKey::Iban`].
    #[must_use]
    pub fn iban(iban: Iban, subaccount: Option<String>) -> Self {
        Self::Iban {
            iban,
            subaccount: normalize_subaccount(subaccount),
        }
    }
}

/// Read-only capabilities available on an account as derived from BPD and UPD.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountCapabilities {
    /// Account supports balance queries (`HKSAL`).
    pub balance: bool,
    /// Account supports CAMT.052 statement queries (`HKCAZ`).
    pub camt: bool,
    /// Account supports legacy MT940 statement queries (`HKKAZ`).
    pub mt940: bool,
    /// Maximum history horizon in days advertised by the bank (`HICAZS`/`HIKAZS`), if known.
    pub days_stored: Option<u32>,
}

/// Bank account discovered from UPD (`HIUPD`) / SEPA account queries (`HISPA`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// Canonical identity distinguishing accounts and subaccounts.
    pub key: AccountKey,
    /// Account IBAN, if provided by the bank.
    pub iban: Option<Iban>,
    /// Account BIC, if provided by the bank or directory.
    pub bic: Option<Bic>,
    /// National Bankleitzahl, if provided.
    pub blz: Option<Blz>,
    /// National account number as reported by the bank, if provided.
    pub account_number: Option<String>,
    /// Subaccount discriminator (`Unterkontomerkmal`), if present.
    pub subaccount: Option<String>,
    /// Account base currency, if reported in `HIUPD`.
    pub currency: Option<Currency>,
    /// Account owner display name(s), if reported.
    pub owner_name: Option<String>,
    /// Bank product name (e.g., `"Girokonto"`), if reported.
    pub product_name: Option<String>,
    /// Supported read-only operations and history horizon.
    pub capabilities: AccountCapabilities,
}

/// User authentication credentials supplied to FinTS operations.
///
/// Intentionally does **not** implement `serde::Serialize`, `serde::Deserialize`, or
/// [`fmt::Display`], and redacts `user_id`, `customer_id`, and `pin` in [`fmt::Debug`].
///
/// ```compile_fail,E0277
/// fn assert_impl<T: serde::Serialize>() {}
/// assert_impl::<rs_fints::Credentials>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_impl<T: serde::Deserialize<'static>>() {}
/// assert_impl::<rs_fints::Credentials>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_impl<T: std::fmt::Display>() {}
/// assert_impl::<rs_fints::Credentials>();
/// ```
#[derive(Clone)]
pub struct Credentials {
    /// Online-banking login identifier (`Benutzerkennung`).
    pub user_id: UserId,
    /// Optional separate customer identifier (`Kunden-ID`), defaulting to `user_id` if `None`.
    pub customer_id: Option<UserId>,
    /// Banking PIN wrapped in [`Pin`].
    pub pin: Pin,
}

impl Credentials {
    /// Create credentials with `user_id` and `pin` (`customer_id` defaults to `None`).
    #[must_use]
    pub fn new(user_id: UserId, pin: Pin) -> Self {
        Self {
            user_id,
            customer_id: None,
            pin,
        }
    }

    /// Attach an explicit `customer_id` (`Kunden-ID`) distinct from `user_id`.
    #[must_use]
    pub fn with_customer_id(mut self, customer_id: UserId) -> Self {
        self.customer_id = Some(customer_id);
        self
    }

    /// Returns `customer_id` if set, otherwise falls back to `user_id`.
    #[must_use]
    pub fn effective_customer_id(&self) -> &UserId {
        self.customer_id.as_ref().unwrap_or(&self.user_id)
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user_id", &self.user_id)
            .field("customer_id", &self.customer_id)
            .field("pin", &self.pin)
            .finish()
    }
}

/// Injectable wall-clock source for deterministic wire timestamps and polling deadlines.
pub trait Clock: Send + Sync {
    /// Return the current UTC timestamp.
    fn now(&self) -> Timestamp;
}

/// Default [`Clock`] backed by the operating system clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Timestamp {
        Timestamp::now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blz_validation() {
        assert_eq!(Blz::new("12030000").unwrap().as_str(), "12030000");
        assert!(Blz::new("1203000").is_err());
        assert!(Blz::new("1203000A").is_err());
    }

    #[test]
    fn iban_normalization_and_validation() {
        let iban = Iban::new("de89 3704 0044 0532 0130 00").unwrap();
        assert_eq!(iban.as_str(), "DE89370400440532013000");
        assert_eq!(format!("{iban:?}"), "Iban(****)");
        assert!(Iban::new("DE12").is_err());
        assert!(Iban::new("1289370400440532013000").is_err());
    }

    #[test]
    fn bic_validation() {
        assert_eq!(Bic::new("byLadem1001").unwrap().as_str(), "BYLADEM1001");
        assert_eq!(Bic::new("COBADEFF").unwrap().as_str(), "COBADEFF");
        assert!(Bic::new("SHORT").is_err());
    }

    #[test]
    fn account_key_strips_leading_zeros_preserving_zero() {
        let blz = Blz::new("20041111").unwrap();
        let k1 = AccountKey::national(blz.clone(), "0001234500", Some("01".into())).unwrap();
        let k2 = AccountKey::national(blz.clone(), "1234500", Some("01".into())).unwrap();
        assert_eq!(k1, k2);

        let k_zero = AccountKey::national(blz, "0000", Some("  ".into())).unwrap();
        assert_eq!(
            k_zero,
            AccountKey::National {
                blz: Blz::new("20041111").unwrap(),
                number: "0".into(),
                subaccount: None,
            }
        );
    }

    #[test]
    fn date_range_rejects_inverted_bounds() {
        let d1 = Date::constant(2026, 1, 10);
        let d2 = Date::constant(2026, 1, 20);
        assert!(DateRange::new(Some(d1), Some(d2)).is_ok());
        assert!(DateRange::new(Some(d1), Some(d1)).is_ok());
        assert!(DateRange::new(Some(d2), Some(d1)).is_err());
    }

    #[test]
    fn user_id_system_id_and_credentials_redact_debug() {
        let uid = UserId::new("alice99").unwrap();
        let sid = SystemId::new("SYS-SECRET-123").unwrap();
        let pin = Pin::new("98765").unwrap();
        let creds = Credentials::new(uid.clone(), pin);

        assert!(!format!("{uid:?}").contains("alice99"));
        assert!(!format!("{sid:?}").contains("SYS-SECRET-123"));
        assert!(!format!("{creds:?}").contains("alice99"));
        assert!(!format!("{creds:?}").contains("98765"));
        assert!(SystemId::unassigned().is_unassigned());
    }
}
