//! Parsing, classification, and priority selection for FinTS `HIRMG` and `HIRMS` return codes.
//!
//! Every FinTS 3.0 response carries message-level status codes in `HIRMG` and optional
//! segment-level status codes in `HIRMS`. Codes are grouped by their leading digit:
//!
//! - **`0xxx`–`2xxx`** ([`ReturnCodeKind::Success`]) — success or informational update
//!   (e.g., `0010` received, `0020` executed, `0030` TAN challenge issued, `1040` BPD/UPD info).
//! - **`3xxx`** ([`ReturnCodeKind::Warning`]) — non-fatal workflow notice (e.g., `3040`
//!   pagination touchdown, `3072` user ID changed, `3076` SCA exemption, `3920` allowed TAN
//!   methods, `3955`–`3957` decoupled pushTAN lifecycle). Unconsumed `3xxx` codes are returned
//!   to callers as [`Notice`] entries on [`crate::Completed::notices`].
//! - **`9xxx`** ([`ReturnCodeKind::Error`]) — rejection or failure. [`ResponseCodes::primary_error`]
//!   picks the highest-priority error so specific credential or order errors are never shadowed
//!   by generic envelope wrappers like `9050` or `9800`.
//!
//! # Examples
//!
//! ```
//! use rs_fints::{ErrorCategory, ReturnCode, ReturnCodeKind, ReturnCodeScope};
//!
//! let rc = ReturnCode {
//!     code: "9942".into(),
//!     text: "PIN ungültig".into(),
//!     scope: ReturnCodeScope::Message,
//!     reference_element: None,
//!     parameters: Vec::new(),
//! };
//!
//! assert_eq!(rc.kind(), ReturnCodeKind::Error);
//! assert!(rc.is_error());
//! assert_eq!(rc.category(), ErrorCategory::WrongPin);
//! ```

use std::collections::HashMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{BankError, ErrorCategory, FinTSError, Result};
use crate::types::{SecurityFunction, UserId};
use crate::wire::encoding::decode_iso8859_1_as_bank_text;
use crate::wire::{Element, RawSegment};

/// Severity class derived from the leading digit of a 4-digit FinTS return code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReturnCodeKind {
    /// `0xxx`, `1xxx`, or `2xxx` — success or informational update (e.g., `0010`, `0020`, `1040`).
    Success,
    /// `3xxx` — warning or workflow notice (e.g., `3040`, `3076`, `3920`, `3955`).
    Warning,
    /// `9xxx` — rejection or failure.
    Error,
}

/// Scope of a return code (`HIRMG` = whole message; `HIRMS` = specific request segment).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReturnCodeScope {
    /// Message-level return code from `HIRMG`.
    Message,
    /// Segment-level return code from `HIRMS`.
    Segment {
        /// Request segment number referenced by `HIRMS`.
        number: u16,
        /// Optional request segment code (e.g., `"HKSAL"`) if correlated by the dialog.
        order_code: Option<String>,
    },
}

/// Single parsed return code entry from `HIRMG` or `HIRMS`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReturnCode {
    /// 4-digit FinTS return code (e.g., `"0010"`, `"3920"`, `"9942"`).
    pub code: String,
    /// Human-readable bank status text (UTF-8 / Windows-1252 decoded).
    pub text: String,
    /// Whether this code came from `HIRMG` or `HIRMS`.
    pub scope: ReturnCodeScope,
    /// Optional reference data element index reported by the bank.
    pub reference_element: Option<String>,
    /// Additional positional parameters returned after the status text.
    pub parameters: Vec<String>,
}

struct RedactedParams<'a> {
    code: &'a str,
    params: &'a [String],
}

impl fmt::Debug for RedactedParams<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut list = f.debug_list();
        if self.code == "3072" {
            for param in self.params {
                if param.is_empty() {
                    list.entry(&"");
                } else {
                    list.entry(&"****");
                }
            }
        } else {
            for param in self.params {
                list.entry(param);
            }
        }
        list.finish()
    }
}

impl fmt::Debug for ReturnCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReturnCode")
            .field("code", &self.code)
            .field("text", &self.text)
            .field("scope", &self.scope)
            .field("reference_element", &self.reference_element)
            .field(
                "parameters",
                &RedactedParams {
                    code: &self.code,
                    params: &self.parameters,
                },
            )
            .finish()
    }
}

impl ReturnCode {
    /// Determine whether this return code is `Success` (`0xxx`–`2xxx`), `Warning` (`3xxx`), or `Error` (`9xxx`).
    #[must_use]
    pub fn kind(&self) -> ReturnCodeKind {
        match self.code.as_bytes().first() {
            Some(b'0'..=b'2') => ReturnCodeKind::Success,
            Some(b'3') => ReturnCodeKind::Warning,
            _ => ReturnCodeKind::Error,
        }
    }

    /// Returns `true` if this is a `9xxx` error code.
    #[must_use]
    pub fn is_error(&self) -> bool {
        self.kind() == ReturnCodeKind::Error
    }

    /// Returns `true` if this is a `3xxx` warning/notice code.
    #[must_use]
    pub fn is_warning(&self) -> bool {
        self.kind() == ReturnCodeKind::Warning
    }

    /// Returns `true` if this is a `0xxx`–`2xxx` success or informational code.
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.kind() == ReturnCodeKind::Success
    }

    /// Classify this return code into a high-level [`ErrorCategory`].
    #[must_use]
    pub fn category(&self) -> ErrorCategory {
        classify(self)
    }
}

impl fmt::Display for ReturnCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.code, self.text)
    }
}

/// Non-fatal bank notice (`3xxx`) surfaced to callers when not consumed internally.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// 4-digit FinTS warning code.
    pub code: String,
    /// Bank-supplied notice text.
    pub text: String,
    /// Optional parameters attached to the notice.
    pub parameters: Vec<String>,
    /// Whether the notice originated at message or segment level.
    pub scope: ReturnCodeScope,
}

impl fmt::Debug for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Notice")
            .field("code", &self.code)
            .field("text", &self.text)
            .field(
                "parameters",
                &RedactedParams {
                    code: &self.code,
                    params: &self.parameters,
                },
            )
            .field("scope", &self.scope)
            .finish()
    }
}

impl From<&ReturnCode> for Notice {
    fn from(rc: &ReturnCode) -> Self {
        Self {
            code: rc.code.clone(),
            text: rc.text.clone(),
            parameters: rc.parameters.clone(),
            scope: rc.scope.clone(),
        }
    }
}

/// Collection of all parsed `HIRMG` and `HIRMS` return codes from one bank response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResponseCodes {
    /// All return codes in wire order.
    pub codes: Vec<ReturnCode>,
}

impl ResponseCodes {
    /// Parse `HIRMG` and `HIRMS` segments from an unwrapped response.
    ///
    /// Fails closed with [`FinTSError::InvalidResponse`] if `HIRMG` is missing or any
    /// `HIRMG`/`HIRMS` code entry is malformed.
    pub fn parse(segments: &[RawSegment]) -> Result<Self> {
        Self::parse_with_request_orders(segments, &HashMap::new())
    }

    /// Parse `HIRMG` and `HIRMS` segments, enriching `HIRMS` scopes with request order codes.
    pub fn parse_with_request_orders(
        segments: &[RawSegment],
        request_orders: &HashMap<u16, String>,
    ) -> Result<Self> {
        let mut codes = Vec::new();
        let mut saw_hirmg = false;

        for seg in segments {
            match seg.code.as_str() {
                "HIRMG" => {
                    saw_hirmg = true;
                    parse_return_segment(seg, ReturnCodeScope::Message, &mut codes)?;
                }
                "HIRMS" => {
                    let ref_num = seg.reference.ok_or_else(|| {
                        FinTSError::InvalidResponse(
                            "HIRMS segment missing reference segment number".into(),
                        )
                    })?;
                    let scope = ReturnCodeScope::Segment {
                        number: ref_num,
                        order_code: request_orders.get(&ref_num).cloned(),
                    };
                    parse_return_segment(seg, scope, &mut codes)?;
                }
                _ => {}
            }
        }

        if !saw_hirmg {
            return Err(FinTSError::InvalidResponse("missing HIRMG segment".into()));
        }

        Ok(Self { codes })
    }

    /// Return `true` if any return code equals `code`.
    #[must_use]
    pub fn has_code(&self, code: &str) -> bool {
        self.codes.iter().any(|c| c.code == code)
    }

    /// Find the first return code matching `code`.
    #[must_use]
    pub fn find_code(&self, code: &str) -> Option<&ReturnCode> {
        self.codes.iter().find(|c| c.code == code)
    }

    /// Select the single most informative `9xxx` error according to FinTS priority rules.
    ///
    /// Priority:
    /// 1. Credential errors (`9942`, `9930`, `9931`, `9910`, `9941`, `9951`, `9943`)
    /// 2. Invalid system ID (`9391`)
    /// 3. First specific segment `9xxx` (excluding `9010`, `9050`, `9800`, `9340`)
    /// 4. First specific message `9xxx` (excluding `9010`, `9050`, `9800`, `9340`)
    /// 5. Signature invalid (`9340`)
    /// 6. Generic `9010`, `9050`, `9800` (or any remaining `9xxx`)
    #[must_use]
    pub fn primary_error(&self) -> Option<&ReturnCode> {
        let errors: Vec<&ReturnCode> = self.codes.iter().filter(|c| c.is_error()).collect();
        if errors.is_empty() {
            return None;
        }

        // 1. Credential errors
        const CREDENTIAL_CODES: &[&str] = &["9942", "9930", "9931", "9910", "9941", "9951", "9943"];
        if let Some(rc) = errors
            .iter()
            .copied()
            .find(|c| CREDENTIAL_CODES.contains(&c.code.as_str()))
        {
            return Some(rc);
        }

        // 2. Invalid system_id
        if let Some(rc) = errors.iter().copied().find(|c| c.code == "9391") {
            return Some(rc);
        }

        const GENERIC_AND_SIG: &[&str] = &["9010", "9050", "9800", "9340"];

        // 3. First specific segment 9xxx
        if let Some(rc) = errors.iter().copied().find(|c| {
            matches!(c.scope, ReturnCodeScope::Segment { .. })
                && !GENERIC_AND_SIG.contains(&c.code.as_str())
        }) {
            return Some(rc);
        }

        // 4. First specific message 9xxx
        if let Some(rc) = errors.iter().copied().find(|c| {
            matches!(c.scope, ReturnCodeScope::Message)
                && !GENERIC_AND_SIG.contains(&c.code.as_str())
        }) {
            return Some(rc);
        }

        // 5. 9340
        if let Some(rc) = errors.iter().copied().find(|c| c.code == "9340") {
            return Some(rc);
        }

        // 6. Generic fallback (9010 / 9050 / 9800 / any remaining)
        errors.into_iter().next()
    }

    /// Convert any `9xxx` errors into a structured [`BankError`].
    #[must_use]
    pub fn to_bank_error(&self) -> Option<BankError> {
        let primary = self.primary_error()?;
        Some(BankError {
            primary: primary.clone(),
            category: classify(primary),
            all_codes: self.codes.clone(),
        })
    }

    /// Return `Err(FinTSError::Bank(...))` if any `9xxx` error code is present.
    pub fn check_errors(&self) -> Result<()> {
        if let Some(bank_err) = self.to_bank_error() {
            return Err(FinTSError::Bank(Box::new(bank_err)));
        }
        Ok(())
    }

    /// Extract allowed two-step security functions advertised via return code `3920`.
    #[must_use]
    pub fn allowed_security_functions(&self) -> Vec<SecurityFunction> {
        let mut funcs = Vec::new();
        for rc in self.codes.iter().filter(|c| c.code == "3920") {
            for param in &rc.parameters {
                if let Ok(sf) = SecurityFunction::new(param.trim())
                    && !funcs.contains(&sf)
                {
                    funcs.push(sf);
                }
            }
        }
        funcs
    }

    /// Extract a bank-notified changed user ID from return code `3072` (parameter 0).
    #[must_use]
    pub fn changed_user_id(&self) -> Option<UserId> {
        let rc = self.find_code("3072")?;
        let first = rc.parameters.first()?;
        UserId::new(first.trim()).ok()
    }

    /// Extract the non-empty touchdown point (`Aufsetzpunkt`) from return code `3040`.
    #[must_use]
    pub fn touchdown_point(&self) -> Option<&str> {
        let rc = self.find_code("3040")?;
        rc.parameters
            .first()
            .map(String::as_str)
            .filter(|s| !s.is_empty())
    }

    /// Return all `3xxx` notices whose code is not listed in `consumed`.
    #[must_use]
    pub fn unconsumed_notices(&self, consumed: &[&str]) -> Vec<Notice> {
        self.codes
            .iter()
            .filter(|c| c.is_warning() && !consumed.contains(&c.code.as_str()))
            .map(Notice::from)
            .collect()
    }
}

/// Classify a [`ReturnCode`] into a high-level [`ErrorCategory`].
#[must_use]
pub fn classify(rc: &ReturnCode) -> ErrorCategory {
    match rc.code.as_str() {
        "9942" | "9910" => ErrorCategory::WrongPin,
        "9930" | "9931" => ErrorCategory::AccountLocked,
        "9941" => ErrorCategory::WrongTan,
        "9951" => ErrorCategory::TanExpired,
        "9943" => ErrorCategory::TanAlreadyUsed,
        "9391" => ErrorCategory::InvalidSystemId,
        "9075" => ErrorCategory::ScaRequired,
        "9000" => ErrorCategory::OutcomeUnknown,
        "9040" | "9955" | "9999" => ErrorCategory::Temporary,
        "9030" | "9160" | "9370" | "9380" => ErrorCategory::Unsupported,
        _ => ErrorCategory::Other,
    }
}

fn parse_return_segment(
    seg: &RawSegment,
    scope: ReturnCodeScope,
    out: &mut Vec<ReturnCode>,
) -> Result<()> {
    if seg.elements.is_empty() {
        return Err(FinTSError::InvalidResponse(format!(
            "{} segment contains no return code elements",
            seg.code
        )));
    }

    for elem in &seg.elements {
        let components = elem.as_group().ok_or_else(|| {
            FinTSError::InvalidResponse(format!(
                "{} return code element must be a composite DEG",
                seg.code
            ))
        })?;

        let raw_code = components
            .first()
            .and_then(Element::as_text)
            .ok_or_else(|| {
                FinTSError::InvalidResponse(format!("{} entry missing return code", seg.code))
            })?;

        if !is_valid_return_code(raw_code) {
            return Err(FinTSError::InvalidResponse(format!(
                "{} entry has invalid return code (len {})",
                seg.code,
                raw_code.len()
            )));
        }

        let reference_element = components
            .get(1)
            .and_then(Element::as_text)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let text = components
            .get(2)
            .and_then(Element::as_text)
            .map(decode_iso8859_1_as_bank_text)
            .unwrap_or_default();

        let mut parameters = Vec::new();
        for comp in components.iter().skip(3) {
            match comp {
                Element::Text(t) => parameters.push(decode_iso8859_1_as_bank_text(t)),
                Element::Empty => parameters.push(String::new()),
                Element::Binary(_) | Element::Group(_) => {
                    return Err(FinTSError::InvalidResponse(format!(
                        "{} entry contains unexpected non-text parameter",
                        seg.code
                    )));
                }
            }
        }

        out.push(ReturnCode {
            code: raw_code.to_owned(),
            text,
            scope: scope.clone(),
            reference_element,
            parameters,
        });
    }

    Ok(())
}

fn is_valid_return_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    bytes.len() == 4
        && matches!(bytes[0], b'0'..=b'3' | b'9')
        && bytes[1..].iter().all(u8::is_ascii_digit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tokenize;

    #[test]
    fn parses_hirmg_hirms_and_extracts_3920_3072_3040() {
        let wire = b"HIRMG:2:2+0010::OK+3072::Geaendert:newuser:newcust'HIRMS:3:2:3+3920::Zugelassen:921:922+3040::Weitere Daten:TP123+3010::Hinweis'";
        let segs = tokenize(wire).unwrap();
        let rc = ResponseCodes::parse(&segs).unwrap();

        assert!(rc.primary_error().is_none());
        assert_eq!(
            rc.allowed_security_functions(),
            vec![
                SecurityFunction::new("921").unwrap(),
                SecurityFunction::new("922").unwrap(),
            ]
        );
        assert_eq!(rc.changed_user_id().unwrap().as_str(), "newuser");
        assert_eq!(rc.touchdown_point(), Some("TP123"));

        let notices = rc.unconsumed_notices(&["3040", "3920", "3072"]);
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].code, "3010");
    }

    #[test]
    fn primary_error_follows_strict_priority() {
        // Credential error beats 9050 and 9391 and specific segment errors
        let wire = b"HIRMG:2:2+9050::Fehler+9800::Abgebrochen'HIRMS:3:2:3+9391::SysID+9942::Falsche PIN+9110::Syntax'";
        let segs = tokenize(wire).unwrap();
        let rc = ResponseCodes::parse(&segs).unwrap();
        let primary = rc.primary_error().unwrap();
        assert_eq!(primary.code, "9942");
        assert_eq!(classify(primary), ErrorCategory::WrongPin);

        // 9391 beats specific segment errors
        let wire2 = b"HIRMG:2:2+9050::Fehler'HIRMS:3:2:3+9110::Syntax+9391::SysID'";
        let rc2 = ResponseCodes::parse(&tokenize(wire2).unwrap()).unwrap();
        assert_eq!(rc2.primary_error().unwrap().code, "9391");

        // Specific segment error beats message error and 9340/9050
        let wire3 = b"HIRMG:2:2+9050::Fehler+9075::SCA'HIRMS:3:2:3+9340::Sig+9210::Rejected'";
        let rc3 = ResponseCodes::parse(&tokenize(wire3).unwrap()).unwrap();
        assert_eq!(rc3.primary_error().unwrap().code, "9210");

        // Message error beats 9340
        let wire4 = b"HIRMG:2:2+9050::Fehler+9075::SCA'HIRMS:3:2:3+9340::Sig'";
        let rc4 = ResponseCodes::parse(&tokenize(wire4).unwrap()).unwrap();
        assert_eq!(rc4.primary_error().unwrap().code, "9075");

        // 9340 beats generic 9010/9050/9800
        let wire5 = b"HIRMG:2:2+9050::Fehler+9800::Abort'HIRMS:3:2:3+9340::Sig'";
        let rc5 = ResponseCodes::parse(&tokenize(wire5).unwrap()).unwrap();
        assert_eq!(rc5.primary_error().unwrap().code, "9340");
    }

    #[test]
    fn fails_closed_when_hirmg_missing_or_malformed() {
        let segs = tokenize(b"HIRMS:2:2:3+0020::OK'").unwrap();
        assert!(ResponseCodes::parse(&segs).is_err());

        let bad = tokenize(b"HIRMG:2:2+ABCD::Invalid'").unwrap();
        assert!(ResponseCodes::parse(&bad).is_err());
    }

    #[test]
    fn accepts_1xxx_and_2xxx_informational_codes_as_success() {
        let wire = b"HIRMG:2:2+0010::OK'HIRMS:3:2:3+1040::BPD nicht mehr aktuell, aktuelle Version enthalten+2010::Informational'";
        let segs = tokenize(wire).unwrap();
        let rc = ResponseCodes::parse(&segs).unwrap();

        assert!(rc.primary_error().is_none());
        assert!(rc.unconsumed_notices(&[]).is_empty());

        for code in ["1040", "2010"] {
            let entry = rc.find_code(code).expect("expected informational code");
            assert_eq!(entry.kind(), ReturnCodeKind::Success);
            assert!(entry.is_success());
            assert!(!entry.is_warning());
            assert!(!entry.is_error());
        }

        for invalid in [
            b"HIRMG:2:2+5010::InvalidLeadingDigit'".as_slice(),
            b"HIRMG:2:2+ABCD::NonDigits'".as_slice(),
        ] {
            let bad = tokenize(invalid).unwrap();
            assert!(ResponseCodes::parse(&bad).is_err());
        }
    }

    #[test]
    fn classify_temporary_unsupported_and_parser_parameter_edge_cases() {
        for code in ["9040", "9955", "9999"] {
            let rc = ReturnCode {
                code: code.into(),
                text: "temp".into(),
                scope: ReturnCodeScope::Message,
                reference_element: None,
                parameters: vec![],
            };
            assert_eq!(classify(&rc), ErrorCategory::Temporary, "code {code}");
        }
        for code in ["9030", "9160", "9370", "9380"] {
            let rc = ReturnCode {
                code: code.into(),
                text: "unsupported".into(),
                scope: ReturnCodeScope::Message,
                reference_element: None,
                parameters: vec![],
            };
            assert_eq!(classify(&rc), ErrorCategory::Unsupported, "code {code}");
        }

        let missing_code_seg = RawSegment::new(
            "HIRMG",
            2,
            2,
            vec![Element::group(vec![
                Element::Empty,
                Element::Empty,
                Element::text("no code"),
            ])],
        );
        assert!(matches!(
            ResponseCodes::parse(&[missing_code_seg]),
            Err(FinTSError::InvalidResponse(ref m)) if m.contains("missing return code")
        ));

        for bad_param in [
            Element::binary(vec![0x01, 0x02]),
            Element::group(vec![Element::text("nested")]),
        ] {
            let seg = RawSegment::new(
                "HIRMG",
                2,
                2,
                vec![Element::group(vec![
                    Element::text("0010"),
                    Element::Empty,
                    Element::text("OK"),
                    bad_param,
                ])],
            );
            assert!(matches!(
                ResponseCodes::parse(&[seg]),
                Err(FinTSError::InvalidResponse(ref m)) if m.contains("non-text parameter")
            ));
        }

        let hirmg_edge = RawSegment::new(
            "HIRMG",
            2,
            2,
            vec![
                Element::group(vec![Element::text("0010"), Element::Empty]), // omitted text -> ""
                Element::group(vec![
                    Element::text("3920"),
                    Element::Empty,
                    Element::text("Zugelassen"),
                    Element::Empty,        // pushed as ""
                    Element::text("921"),  // valid
                    Element::text("abc"),  // non-numeric -> ignored
                    Element::text("9999"), // >3 digits -> ignored
                    Element::text("921"),  // duplicate -> deduplicated
                    Element::text("922"),  // valid
                ]),
            ],
        );
        let parsed = ResponseCodes::parse(&[hirmg_edge]).unwrap();
        assert_eq!(parsed.codes[0].text, "");
        assert_eq!(parsed.codes[1].parameters[0], "");
        assert_eq!(
            parsed.allowed_security_functions(),
            vec![
                SecurityFunction::new("921").unwrap(),
                SecurityFunction::new("922").unwrap(),
            ]
        );
    }
}
