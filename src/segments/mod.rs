//! Typed FinTS 3.0 segment encoders, decoders, and "parse what you can" helpers.

pub mod balance;
pub mod dialog;
pub mod params;
pub mod tan;
pub mod transactions;

use thiserror::Error;

use crate::error::FinTSError;
use crate::types::{Bic, Blz, Iban};
use crate::wire::{Element, RawSegment};

/// Errors encountered while decoding a FinTS 3.0 segment into a typed structure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    /// Segment code did not match the expected type.
    #[error("expected segment {expected}, found {found}")]
    UnexpectedSegment {
        /// Expected segment code.
        expected: &'static str,
        /// Actual segment code found.
        found: String,
    },

    /// Segment version is not supported by this codec.
    #[error("unsupported version {version} for segment {segment}")]
    UnsupportedVersion {
        /// Segment code.
        segment: String,
        /// Unsupported segment version number.
        version: u16,
    },

    /// Required data element or group component was absent or empty.
    #[error("segment {segment} missing required field '{field}'")]
    MissingField {
        /// Segment code.
        segment: String,
        /// Logical field name.
        field: &'static str,
    },

    /// Data element or group component contained an unparseable value.
    #[error("segment {segment} has invalid value for field '{field}'")]
    InvalidField {
        /// Segment code.
        segment: String,
        /// Logical field name.
        field: &'static str,
        /// Diagnostic description or redacted placeholder (`<redacted len=N>`) for wire-derived values.
        value: String,
    },
}

impl CodecError {
    pub(crate) fn invalid_field_redacted(
        segment: impl Into<String>,
        field: &'static str,
        raw: &str,
    ) -> Self {
        Self::InvalidField {
            segment: segment.into(),
            field,
            value: format!("<redacted len={}>", raw.len()),
        }
    }
}

impl From<CodecError> for FinTSError {
    fn from(err: CodecError) -> Self {
        Self::Codec(err.to_string())
    }
}

/// Result of decoding an optional or unknown FinTS segment ("parse what you can, keep the rest").
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSegment<T> {
    /// Successfully decoded into a typed segment representation.
    Typed(T),
    /// Preserved raw segment (either an unknown bank extension or a non-critical decode error).
    Raw {
        /// Original raw wire segment.
        segment: RawSegment,
        /// Decode error if the segment was recognized but failed typed decoding.
        error: Option<CodecError>,
    },
}

/// Return the component slice of a DEG element, treating a single non-group element
/// (after Formals H.1.5 trailing-empty trimming) as a 1-element slice.
#[must_use]
pub fn deg_components(elem: &Element) -> &[Element] {
    match elem {
        Element::Group(items) => items.as_slice(),
        Element::Empty => &[],
        single => std::slice::from_ref(single),
    }
}

/// Extract a required non-empty text field at `idx`.
pub fn req_str<'a>(
    elems: &'a [Element],
    idx: usize,
    seg: &str,
    field: &'static str,
) -> Result<&'a str, CodecError> {
    opt_str(elems, idx).ok_or_else(|| CodecError::MissingField {
        segment: seg.to_owned(),
        field,
    })
}

/// Extract an optional non-empty text field at `idx`.
#[must_use]
pub fn opt_str(elems: &[Element], idx: usize) -> Option<&str> {
    elems
        .get(idx)
        .and_then(Element::as_text)
        .filter(|s| !s.is_empty())
}

/// Extract a required `u16` field at `idx`.
pub fn req_u16(
    elems: &[Element],
    idx: usize,
    seg: &str,
    field: &'static str,
) -> Result<u16, CodecError> {
    let raw = req_str(elems, idx, seg, field)?;
    raw.parse::<u16>()
        .map_err(|_| CodecError::invalid_field_redacted(seg, field, raw))
}

/// Extract an optional `u16` field at `idx`.
pub fn opt_u16(
    elems: &[Element],
    idx: usize,
    seg: &str,
    field: &'static str,
) -> Result<Option<u16>, CodecError> {
    let Some(raw) = opt_str(elems, idx) else {
        return Ok(None);
    };
    raw.parse::<u16>()
        .map(Some)
        .map_err(|_| CodecError::invalid_field_redacted(seg, field, raw))
}

/// Extract a required `u32` field at `idx`.
pub fn req_u32(
    elems: &[Element],
    idx: usize,
    seg: &str,
    field: &'static str,
) -> Result<u32, CodecError> {
    let raw = req_str(elems, idx, seg, field)?;
    raw.parse::<u32>()
        .map_err(|_| CodecError::invalid_field_redacted(seg, field, raw))
}

/// Extract an optional `u32` field at `idx`.
pub fn opt_u32(
    elems: &[Element],
    idx: usize,
    seg: &str,
    field: &'static str,
) -> Result<Option<u32>, CodecError> {
    let Some(raw) = opt_str(elems, idx) else {
        return Ok(None);
    };
    raw.parse::<u32>()
        .map(Some)
        .map_err(|_| CodecError::invalid_field_redacted(seg, field, raw))
}

/// Parse a FinTS boolean flag (`"J"` = `true`, `"N"` = `false`).
pub fn parse_jn(value: &str, seg: &str, field: &'static str) -> Result<bool, CodecError> {
    match value {
        "J" => Ok(true),
        "N" => Ok(false),
        other => Err(CodecError::invalid_field_redacted(seg, field, other)),
    }
}

/// Extract an optional FinTS boolean flag (`"J"`/`"N"`) at `idx`.
pub fn opt_jn(
    elems: &[Element],
    idx: usize,
    seg: &str,
    field: &'static str,
) -> Result<Option<bool>, CodecError> {
    let Some(raw) = opt_str(elems, idx) else {
        return Ok(None);
    };
    parse_jn(raw, seg, field).map(Some)
}

/// Format a national FinTS `KTV` account connection DEG (`<number>:<subaccount>:280:<blz>`).
#[must_use]
pub fn format_ktv(blz: &Blz, account_number: &str, subaccount: Option<&str>) -> Element {
    Element::group(vec![
        Element::text(account_number),
        subaccount.map_or(Element::Empty, Element::text),
        Element::text("280"),
        Element::text(blz.as_str()),
    ])
}

/// Format an international FinTS `KTI` account connection DEG
/// (`<iban>:<bic>[:<number>:<subaccount>:280:<blz>]`).
///
/// National fields are included only when `include_national` is `true` (as governed by `HISPAS`).
#[must_use]
pub fn format_kti(
    iban: Option<&Iban>,
    bic: Option<&Bic>,
    blz: Option<&Blz>,
    account_number: Option<&str>,
    subaccount: Option<&str>,
    include_national: bool,
) -> Element {
    let mut parts = vec![
        iban.map_or(Element::Empty, |i| Element::text(i.as_str())),
        bic.map_or(Element::Empty, |b| Element::text(b.as_str())),
    ];

    if include_national && let (Some(num), Some(bank_blz)) = (account_number, blz) {
        parts.push(Element::text(num));
        parts.push(subaccount.map_or(Element::Empty, Element::text));
        parts.push(Element::text("280"));
        parts.push(Element::text(bank_blz.as_str()));
    }

    Element::group(parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::serialize;

    #[test]
    fn format_ktv_and_kti_serialize_correctly() {
        let blz = Blz::new("12030000").unwrap();
        let iban = Iban::new("DE89370400440532013000").unwrap();
        let bic = Bic::new("BYLADEM1001").unwrap();

        let ktv_seg = RawSegment::new("TEST", 3, 1, vec![format_ktv(&blz, "123456", None)]);
        assert_eq!(
            serialize(&[ktv_seg]).unwrap(),
            b"TEST:3:1+123456::280:12030000'"
        );

        let kti_no_nat = RawSegment::new(
            "TEST",
            3,
            1,
            vec![format_kti(
                Some(&iban),
                Some(&bic),
                Some(&blz),
                Some("123456"),
                Some("01"),
                false,
            )],
        );
        assert_eq!(
            serialize(&[kti_no_nat]).unwrap(),
            b"TEST:3:1+DE89370400440532013000:BYLADEM1001'"
        );

        let kti_with_nat = RawSegment::new(
            "TEST",
            3,
            1,
            vec![format_kti(
                Some(&iban),
                Some(&bic),
                Some(&blz),
                Some("123456"),
                Some("01"),
                true,
            )],
        );
        assert_eq!(
            serialize(&[kti_with_nat]).unwrap(),
            b"TEST:3:1+DE89370400440532013000:BYLADEM1001:123456:01:280:12030000'"
        );
    }

    #[test]
    fn segment_helpers_validate_missing_and_malformed_fields() {
        assert!(deg_components(&Element::Empty).is_empty());
        assert_eq!(deg_components(&Element::text("x")), &[Element::text("x")]);

        let elems = vec![Element::Empty, Element::text("notnum"), Element::text("Z")];
        assert!(matches!(
            req_str(&elems, 0, "TST", "f"),
            Err(CodecError::MissingField { field: "f", .. })
        ));
        assert!(matches!(
            req_u16(&elems, 1, "TST", "u16f"),
            Err(CodecError::InvalidField { field: "u16f", .. })
        ));
        assert_eq!(opt_u16(&elems, 0, "TST", "u16f").unwrap(), None);
        assert_eq!(opt_u16(&elems, 99, "TST", "u16f").unwrap(), None);
        assert!(matches!(
            opt_u16(&elems, 1, "TST", "u16f"),
            Err(CodecError::InvalidField { field: "u16f", .. })
        ));
        assert!(matches!(
            opt_u32(&elems, 1, "TST", "u32f"),
            Err(CodecError::InvalidField { field: "u32f", .. })
        ));
        assert!(matches!(
            parse_jn("Z", "TST", "flag"),
            Err(CodecError::InvalidField { field: "flag", .. })
        ));
    }
}
