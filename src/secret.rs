//! Zeroized, redacted secret wrappers for banking PINs and TANs.
//!
//! [`Pin`] and [`Tan`] enforce three security properties at the type level:
//! 1. **Memory wiping:** inner bytes are stored in `zeroize::Zeroizing<String>` and
//!    overwritten when dropped.
//! 2. **Redacted formatting:** both [`fmt::Debug`] and [`fmt::Display`] emit masked
//!    placeholders (`Pin(****)` / `****`) so secrets never leak into logs or error reports.
//! 3. **Non-serializable:** neither type implements `serde::Serialize`, preventing
//!    accidental inclusion in [`crate::SessionState`] or [`crate::PausedDialog`] JSON.
//!
//! # Examples
//!
//! ```
//! use rs_fints::{Pin, Tan};
//!
//! let pin = Pin::new("12345")?;
//! let tan = Tan::new("654321")?;
//!
//! assert_eq!(format!("{pin:?}"), "Pin(****)");
//! assert_eq!(format!("{pin}"), "****");
//! assert_eq!(format!("{tan:?}"), "Tan(****)");
//! assert!(Pin::new("").is_err());
//! # Ok::<(), rs_fints::FinTSError>(())
//! ```

use std::fmt;

use zeroize::Zeroizing;

use crate::error::{FinTSError, Result};

/// Secret banking PIN wiped from memory on drop.
///
/// `Pin` intentionally does **not** implement `serde::Serialize` or `serde::Deserialize`
/// and redacts its contents in both [`fmt::Debug`] and [`fmt::Display`].
///
/// ```compile_fail,E0277
/// fn assert_impl<T: serde::Serialize>() {}
/// assert_impl::<rs_fints::Pin>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_impl<T: serde::Deserialize<'static>>() {}
/// assert_impl::<rs_fints::Pin>();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Pin(Zeroizing<String>);

impl Pin {
    /// Construct a new [`Pin`], rejecting empty values.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let raw = Zeroizing::new(value.into());
        if raw.is_empty() {
            return Err(FinTSError::InvalidConfig("PIN must not be empty".into()));
        }
        Ok(Self(raw))
    }

    /// Expose the raw PIN string slice for wire signing.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pin(****)")
    }
}

impl fmt::Display for Pin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("****")
    }
}

/// Secret Transaction Authentication Number (TAN) wiped from memory on drop.
///
/// `Tan` intentionally does **not** implement `serde::Serialize` or `serde::Deserialize`
/// and redacts its contents in both [`fmt::Debug`] and [`fmt::Display`].
///
/// ```compile_fail,E0277
/// fn assert_impl<T: serde::Serialize>() {}
/// assert_impl::<rs_fints::Tan>();
/// ```
///
/// ```compile_fail,E0277
/// fn assert_impl<T: serde::Deserialize<'static>>() {}
/// assert_impl::<rs_fints::Tan>();
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct Tan(Zeroizing<String>);

impl Tan {
    /// Construct a new [`Tan`], rejecting empty values.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let raw = Zeroizing::new(value.into());
        if raw.is_empty() {
            return Err(FinTSError::InvalidConfig("TAN must not be empty".into()));
        }
        Ok(Self(raw))
    }

    /// Expose the raw TAN string slice for wire signing.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for Tan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tan(****)")
    }
}

impl fmt::Display for Tan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("****")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_and_tan_redact_debug_and_display() {
        let pin = Pin::new("123456").unwrap();
        let tan = Tan::new("654321").unwrap();

        assert_eq!(format!("{pin:?}"), "Pin(****)");
        assert_eq!(format!("{pin}"), "****");
        assert_eq!(pin.expose(), "123456");

        assert_eq!(format!("{tan:?}"), "Tan(****)");
        assert_eq!(format!("{tan}"), "****");
        assert_eq!(tan.expose(), "654321");
    }

    #[test]
    fn empty_pin_and_tan_are_rejected() {
        assert!(Pin::new("").is_err());
        assert!(Tan::new("").is_err());
    }
}
