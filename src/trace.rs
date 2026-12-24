//! Structural FinTS 3.0 trace masker, [`RecordingTransport`], and [`ReplayTransport`].
//!
//! Enabled via the `trace` Cargo feature. Every recorded exchange is structurally masked
//! **before** storage so no PIN, TAN, user ID, system ID, IBAN, account number, balance,
//! counterparty name, or remittance text ever survives in serialized JSON or Base64 wire
//! payloads — while keeping all FinTS envelopes, `HNHBK` lengths, CAMT.052 XML, and MT940
//! payloads syntactically valid for deterministic offline replay.
//!
//! # Recording and Replaying Traces
//!
//! 1. Wrap a live or test [`Transport`] with [`RecordingTransport::new`].
//! 2. Pass the wrapper to [`crate::BankClientBuilder::with_transport`] and run your dialog.
//! 3. Export the masked JSON via [`RecordingTransport::to_json`].
//! 4. Replay offline in tests or bug reports with [`ReplayTransport::from_json`].
//!
//! # Examples
//!
//! ```
//! use rs_fints::trace::{MaskedTrace, ReplayTransport, TRACE_FORMAT, TraceMasker};
//!
//! let mut masker = TraceMasker::new();
//! // Pseudonyms are deterministic within one TraceMasker instance:
//! assert_eq!(masker.mask_user_id("alice"), "USER_001");
//! assert_eq!(masker.mask_user_id("alice"), "USER_001");
//! assert_eq!(masker.mask_system_id("0"), "0");
//! assert_eq!(masker.mask_iban("DE89 3704 0044 0532 0130 00"), "DE00000000000000000001");
//!
//! let trace = MaskedTrace::new();
//! assert_eq!(trace.format, TRACE_FORMAT);
//! let json = trace.to_json()?;
//! let replay = ReplayTransport::from_json(&json)?;
//! assert_eq!(replay.remaining(), 0);
//! # Ok::<(), rs_fints::FinTSError>(())
//! ```

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use quick_xml::events::{BytesDecl, BytesText, Event};
use quick_xml::{Reader, Writer};
use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, Result, TransportError, TransportErrorKind};
use crate::transport::{BoxFuture, Transport};
use crate::wire::encoding::decode_windows_1252;
use crate::wire::{Element, RawSegment, serialize, tokenize};

/// Versioned JSON format tag embedded in [`MaskedTrace`].
pub const TRACE_FORMAT: &str = "rs-fints-trace/1";

/// Envelope segments ignored when comparing business segment sequences during replay.
const ENVELOPE_SEGMENTS: &[&str] = &["HNHBK", "HNVSK", "HNVSD", "HNSHK", "HNSHA", "HNHBS"];

/// Versioned collection of structurally masked FinTS 3.0 request/response exchanges.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskedTrace {
    /// Wire schema identifier (must equal [`TRACE_FORMAT`]).
    pub format: String,
    /// Ordered sequence of recorded, masked request/response exchanges.
    pub exchanges: Vec<MaskedExchange>,
}

impl MaskedTrace {
    /// Create an empty [`MaskedTrace`] tagged with [`TRACE_FORMAT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            format: TRACE_FORMAT.to_owned(),
            exchanges: Vec::new(),
        }
    }

    /// Serialize this trace to formatted JSON.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|err| {
            FinTSError::StateFormat(format!("failed to serialize MaskedTrace JSON: {err}"))
        })
    }

    /// Deserialize and validate a [`MaskedTrace`] from JSON, enforcing [`TRACE_FORMAT`].
    pub fn from_json(json: &str) -> Result<Self> {
        let trace: Self = serde_json::from_str(json).map_err(|err| {
            FinTSError::StateFormat(format!("failed to parse MaskedTrace JSON: {err}"))
        })?;
        trace.validate_format()?;
        Ok(trace)
    }

    fn validate_format(&self) -> Result<()> {
        if self.format != TRACE_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported MaskedTrace format '{}', expected '{TRACE_FORMAT}'",
                self.format
            )));
        }
        Ok(())
    }
}

impl Default for MaskedTrace {
    fn default() -> Self {
        Self::new()
    }
}

/// Single structurally masked FinTS request/response exchange for offline replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaskedExchange {
    /// Ordered business segment codes sent in the request (excluding envelope segments).
    pub request_segments: Vec<String>,
    /// Ordered business segment codes returned in the response (excluding envelope segments).
    pub response_segments: Vec<String>,
    /// Standard Base64-encoded masked FinTS request wire bytes.
    pub request_b64: String,
    /// Standard Base64-encoded masked FinTS response wire bytes.
    pub response_b64: String,
}

impl MaskedExchange {
    /// Decode the masked request wire bytes from [`Self::request_b64`].
    pub fn request_bytes(&self) -> Result<Vec<u8>> {
        STANDARD
            .decode(&self.request_b64)
            .map_err(|err| FinTSError::StateFormat(format!("invalid request_b64 in trace: {err}")))
    }

    /// Decode the masked response wire bytes from [`Self::response_b64`].
    pub fn response_bytes(&self) -> Result<Vec<u8>> {
        STANDARD
            .decode(&self.response_b64)
            .map_err(|err| FinTSError::StateFormat(format!("invalid response_b64 in trace: {err}")))
    }
}

/// Stateful per-trace pseudonymizer maintaining deterministic mappings across exchanges.
///
/// Ensures request/response correlation (`dialog_id`, `system_id`, `user_id`, account keys,
/// IBANs, TAN media) remains internally consistent for offline replay while stripping all
/// real customer identifiers and financial figures.
#[derive(Debug, Default, Clone)]
pub struct TraceMasker {
    users: HashMap<String, String>,
    systems: HashMap<String, String>,
    dialogs: HashMap<String, String>,
    ibans: HashMap<String, String>,
    accounts: HashMap<String, String>,
    names: HashMap<String, String>,
    refs: HashMap<String, String>,
    tan_media: HashMap<String, String>,
}

impl TraceMasker {
    /// Create a fresh [`TraceMasker`] with empty pseudonym tables.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Map a user or customer ID to a deterministic pseudonym (`USER_001`, ...).
    pub fn mask_user_id(&mut self, raw: &str) -> String {
        let key = raw.trim().to_owned();
        let next = self.users.len() + 1;
        self.users
            .entry(key)
            .or_insert_with(|| format!("USER_{next:03}"))
            .clone()
    }

    /// Map a system ID to a deterministic pseudonym (`SYS_001`, ...), preserving sentinel `"0"`.
    pub fn mask_system_id(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed == "0" {
            return "0".to_owned();
        }
        let next = self.systems.len() + 1;
        self.systems
            .entry(trimmed.to_owned())
            .or_insert_with(|| format!("SYS_{next:03}"))
            .clone()
    }

    /// Map a FinTS dialog ID to a deterministic pseudonym (`DLG_001`, ...), preserving `"0"`.
    pub fn mask_dialog_id(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed == "0" {
            return "0".to_owned();
        }
        let next = self.dialogs.len() + 1;
        self.dialogs
            .entry(trimmed.to_owned())
            .or_insert_with(|| format!("DLG_{next:03}"))
            .clone()
    }

    /// Map an IBAN to a deterministic syntactically valid placeholder (`DE00000000000000000001`).
    pub fn mask_iban(&mut self, raw: &str) -> String {
        let normalized: String = raw
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        let next = self.ibans.len() + 1;
        self.ibans
            .entry(normalized)
            .or_insert_with(|| format!("DE0000000000000000{next:04}"))
            .clone()
    }

    /// Map a national account number to a deterministic pseudonym (`ACCT_001`, ...).
    ///
    /// Leading ASCII zeros are normalized on lookup so `"0012345678"` and `"12345678"` map to
    /// the same pseudonym, preserving `HIUPD`/`HISPA` account-key correlation.
    pub fn mask_account_number(&mut self, raw: &str) -> String {
        let trimmed = raw.trim();
        let stripped = trimmed.trim_start_matches('0');
        let normalized = if stripped.is_empty() && !trimmed.is_empty() {
            "0".to_owned()
        } else {
            stripped.to_owned()
        };
        let next = self.accounts.len() + 1;
        self.accounts
            .entry(normalized)
            .or_insert_with(|| format!("ACCT_{next:03}"))
            .clone()
    }

    /// Map a person or counterparty name to a deterministic pseudonym (`NAME_001`, ...).
    pub fn mask_name(&mut self, raw: &str) -> String {
        let key = raw.trim().to_owned();
        let next = self.names.len() + 1;
        self.names
            .entry(key)
            .or_insert_with(|| format!("NAME_{next:03}"))
            .clone()
    }

    /// Map a payment/statement reference or ID to a deterministic pseudonym (`REF_001`, ...).
    pub fn mask_ref(&mut self, raw: &str) -> String {
        let key = raw.trim().to_owned();
        let next = self.refs.len() + 1;
        self.refs
            .entry(key)
            .or_insert_with(|| format!("REF_{next:03}"))
            .clone()
    }

    /// Map a TAN medium designation to a deterministic pseudonym (`TAN_MEDIUM_001`, ...).
    pub fn mask_tan_medium(&mut self, raw: &str) -> String {
        let key = raw.trim().to_owned();
        let next = self.tan_media.len() + 1;
        self.tan_media
            .entry(key)
            .or_insert_with(|| format!("TAN_MEDIUM_{next:03}"))
            .clone()
    }
}

/// Structurally mask a complete FinTS 3.0 wire message (request or response).
///
/// Rewrites sensitive elements across outer envelope segments (`HNHBK`, `HNVSK`, `HNVSD`),
/// inner PIN/TAN & business segments (`HNSHK`, `HNSHA`, `HKIDN`, `HISYN`, `HKEND`, `HIUPA`,
/// `HIUPD`, `HISPA`, `HKSAL`, `HISAL`, `HKCAZ`, `HICAZ`, `HKKAZ`, `HIKAZ`, `HKTAN`, `HITAN`,
/// `HITAB`, `HIRMG`/`HIRMS` `3072`), CAMT.052 XML binary blobs, and MT940/MT942 binary blobs,
/// then re-serializes `HNVSD` and backpatches the 12-digit `HNHBK` byte length so the output
/// remains a valid FinTS 3.0 wire message.
pub fn mask_fints_message(raw: &[u8], masker: &mut TraceMasker) -> Result<Vec<u8>> {
    let mut outer = tokenize(raw)?;

    for seg in &mut outer {
        match seg.code.as_str() {
            "HNHBK" => {
                if let Some(len_elem) = seg.elements.get_mut(0) {
                    *len_elem = Element::text("000000000000");
                }
                mask_text_element(seg.elements.get_mut(2), |v| masker.mask_dialog_id(v));
                mask_deg_component(seg.elements.get_mut(4), 0, |v| masker.mask_dialog_id(v));
            }
            "HNVSK" => {
                mask_deg_component(seg.elements.get_mut(3), 2, |v| masker.mask_system_id(v));
                mask_deg_component(seg.elements.get_mut(6), 2, |v| masker.mask_user_id(v));
            }
            "HNVSD" => {
                if let Some(Element::Binary(inner_bytes)) = seg.elements.get_mut(0) {
                    let mut inner_segs = tokenize(inner_bytes)?;
                    for inner_seg in &mut inner_segs {
                        mask_inner_segment(inner_seg, masker)?;
                    }
                    *inner_bytes = serialize(&inner_segs)?;
                }
            }
            _ => {
                mask_inner_segment(seg, masker)?;
            }
        }
    }

    let mut out = serialize(&outer)?;
    backpatch_hnhbk_length(&mut out)?;
    Ok(out)
}

fn mask_inner_segment(seg: &mut RawSegment, masker: &mut TraceMasker) -> Result<()> {
    match seg.code.as_str() {
        "HNSHK" => {
            mask_deg_component(seg.elements.get_mut(5), 2, |v| masker.mask_system_id(v));
            mask_deg_component(seg.elements.get_mut(10), 2, |v| masker.mask_user_id(v));
        }
        "HNSHA" => {
            if let Some(sig_elem) = seg.elements.get_mut(2) {
                match sig_elem {
                    Element::Text(_) => *sig_elem = Element::text("****"),
                    Element::Group(comps) => {
                        for comp in comps {
                            if !comp.is_empty() {
                                *comp = Element::text("****");
                            }
                        }
                    }
                    Element::Binary(_) => *sig_elem = Element::text("****"),
                    Element::Empty => {}
                }
            }
        }
        "HKIDN" => {
            mask_text_element(seg.elements.get_mut(1), |v| masker.mask_user_id(v));
            mask_text_element(seg.elements.get_mut(2), |v| masker.mask_system_id(v));
        }
        "HKVVB" => {
            mask_text_element(seg.elements.get_mut(3), |_| "PRODUCT_ID".to_owned());
        }
        "HISYN" => {
            mask_text_element(seg.elements.get_mut(0), |v| masker.mask_system_id(v));
        }
        "HKEND" => {
            mask_text_element(seg.elements.get_mut(0), |v| masker.mask_dialog_id(v));
        }
        "HIUPA" => {
            mask_text_element(seg.elements.get_mut(0), |v| masker.mask_user_id(v));
        }
        "HIUPD" => {
            mask_ktv_element(seg.elements.get_mut(0), masker);
            mask_text_element(seg.elements.get_mut(1), |v| masker.mask_iban(v));
            mask_text_element(seg.elements.get_mut(2), |v| masker.mask_user_id(v));
            mask_text_element(seg.elements.get_mut(5), |v| masker.mask_name(v));
            mask_text_element(seg.elements.get_mut(6), |v| masker.mask_name(v));
            mask_text_element(seg.elements.get_mut(7), |_| "Account".to_owned());
            // DE 9 (index 8): optional account limit (KLV) — strip sensitive monetary limits.
            if let Some(limit_elem) = seg.elements.get_mut(8) {
                *limit_elem = Element::Empty;
            }
            // DE 10.. (index 9..): preserve only standard allowed-order DEGs [order_code, num_sigs]
            // and strip any per-order limits or trailing bank-specific extension elements.
            for elem in seg.elements.iter_mut().skip(9) {
                match elem {
                    Element::Group(comps) if is_allowed_order_deg(comps) => {
                        comps.truncate(2);
                    }
                    _ => {
                        *elem = Element::Empty;
                    }
                }
            }
        }
        "HISPA" => {
            for elem in &mut seg.elements {
                mask_deg_component(Some(elem), 1, |v| masker.mask_iban(v));
                mask_deg_component(Some(elem), 3, |v| masker.mask_account_number(v));
            }
        }
        "HKSAL" | "HKKAZ" => {
            if seg.version <= 6 {
                mask_ktv_element(seg.elements.get_mut(0), masker);
            } else {
                mask_kti_element(seg.elements.get_mut(0), masker);
            }
        }
        "HKCAZ" => {
            mask_kti_element(seg.elements.get_mut(0), masker);
        }
        "HISAL" => {
            if seg.version <= 6 {
                mask_ktv_element(seg.elements.get_mut(0), masker);
            } else {
                mask_kti_element(seg.elements.get_mut(0), masker);
            }
            mask_text_element(seg.elements.get_mut(1), |_| "Account".to_owned());
            // DE 4 booked balance: [C|D, amount, ccy, date, (time)]
            mask_deg_component(seg.elements.get_mut(3), 1, |_| "100,00".to_owned());
            // DE 5 pending balance: [C|D, amount, ccy, date, (time)]
            mask_deg_component(seg.elements.get_mut(4), 1, |_| "0,00".to_owned());
            // DE 6 credit line: [amount, ccy]
            mask_deg_component(seg.elements.get_mut(5), 0, |_| "0,00".to_owned());
            // DE 7 available amount: [amount, ccy]
            mask_deg_component(seg.elements.get_mut(6), 0, |_| "100,00".to_owned());
        }
        "HICAZ" => {
            mask_kti_element(seg.elements.get_mut(0), masker);
            if let Some(booked) = seg.elements.get_mut(2) {
                match booked {
                    Element::Binary(xml) if !xml.is_empty() => {
                        *xml = mask_camt052_xml(xml, masker)?;
                    }
                    Element::Group(items) => {
                        for item in items {
                            if let Element::Binary(xml) = item
                                && !xml.is_empty()
                            {
                                *xml = mask_camt052_xml(xml, masker)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Some(Element::Binary(xml)) = seg.elements.get_mut(3)
                && !xml.is_empty()
            {
                *xml = mask_camt052_xml(xml, masker)?;
            }
        }
        "HIKAZ" => {
            if let Some(Element::Binary(mt)) = seg.elements.get_mut(0)
                && !mt.is_empty()
            {
                *mt = mask_mt940_bytes(mt, masker);
            }
            if let Some(Element::Binary(mt)) = seg.elements.get_mut(1)
                && !mt.is_empty()
            {
                *mt = mask_mt940_bytes(mt, masker);
            }
        }
        "HKTAN" => {
            mask_kti_element(seg.elements.get_mut(2), masker);
            mask_text_element(seg.elements.get_mut(10), |v| masker.mask_tan_medium(v));
        }
        "HITAN" => {
            if let Some(Element::Text(s)) = seg.elements.get_mut(3)
                && !s.is_empty()
                && !s.trim().eq_ignore_ascii_case("nochallenge")
            {
                *s = "REDACTED CHALLENGE".to_owned();
            }
            mask_text_element(seg.elements.get_mut(6), |v| masker.mask_tan_medium(v));
        }
        "HITAB" => {
            for elem in seg.elements.iter_mut().skip(1) {
                mask_deg_component(Some(elem), 3, |v| masker.mask_ref(v));
                mask_deg_component(Some(elem), 8, |v| masker.mask_ref(v));
                mask_deg_component(Some(elem), 9, |v| masker.mask_tan_medium(v));
                mask_deg_component(Some(elem), 10, |_| "+49***0000".to_owned());
                mask_deg_component(Some(elem), 11, |_| "+4900000000".to_owned());
                if let Element::Group(comps) = elem {
                    let sms_is_kti = seg.version >= 5
                        || comps
                            .get(12)
                            .and_then(Element::as_text)
                            .is_some_and(looks_like_iban);
                    if let Some(sms_acct) = comps.get_mut(12) {
                        match sms_acct {
                            Element::Text(s) if !s.is_empty() => {
                                *s = if looks_like_iban(s) {
                                    masker.mask_iban(s)
                                } else {
                                    masker.mask_account_number(s)
                                };
                            }
                            Element::Group(_) => {
                                if sms_is_kti {
                                    mask_kti_element(Some(sms_acct), masker);
                                } else {
                                    mask_ktv_element(Some(sms_acct), masker);
                                }
                            }
                            _ => {}
                        }
                    }
                    if sms_is_kti {
                        mask_text_element(comps.get_mut(14), |v| masker.mask_account_number(v));
                    }
                }
            }
        }
        "HIRMG" | "HIRMS" => {
            // Return code 3072 carries a changed user ID in parameter 0 (DEG index 3).
            for elem in &mut seg.elements {
                if let Element::Group(comps) = elem
                    && comps.first().and_then(Element::as_text) == Some("3072")
                {
                    mask_text_element(comps.get_mut(3), |v| masker.mask_user_id(v));
                    mask_text_element(comps.get_mut(4), |v| masker.mask_user_id(v));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn mask_ktv_element(elem: Option<&mut Element>, masker: &mut TraceMasker) {
    // KTV: account_number:subaccount:280:blz
    mask_deg_component(elem, 0, |v| masker.mask_account_number(v));
}

fn mask_kti_element(mut elem: Option<&mut Element>, masker: &mut TraceMasker) {
    // KTI: iban:bic[:account_number:subaccount:280:blz]
    mask_deg_component(elem.as_deref_mut(), 0, |v| masker.mask_iban(v));
    mask_deg_component(elem, 2, |v| masker.mask_account_number(v));
}

fn mask_text_element(elem: Option<&mut Element>, f: impl FnOnce(&str) -> String) {
    if let Some(Element::Text(s)) = elem
        && !s.is_empty()
    {
        *s = f(s);
    }
}

fn mask_deg_component(elem: Option<&mut Element>, index: usize, f: impl FnOnce(&str) -> String) {
    match elem {
        Some(Element::Group(comps)) => {
            mask_text_element(comps.get_mut(index), f);
        }
        Some(Element::Text(s)) if index == 0 && !s.is_empty() => {
            *s = f(s);
        }
        _ => {}
    }
}

fn is_allowed_order_deg(comps: &[Element]) -> bool {
    let Some(code) = comps.first().and_then(Element::as_text) else {
        return false;
    };
    if !(2..=6).contains(&code.len())
        || !code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    match comps.get(1) {
        None | Some(Element::Empty) => true,
        Some(Element::Text(n)) => !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()),
        _ => false,
    }
}

fn looks_like_iban(raw: &str) -> bool {
    let trimmed = raw.trim();
    let b = trimmed.as_bytes();
    b.len() >= 15
        && b[0].is_ascii_alphabetic()
        && b[1].is_ascii_alphabetic()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
}

fn backpatch_hnhbk_length(outer: &mut [u8]) -> Result<()> {
    if !outer.starts_with(b"HNHBK:") {
        return Ok(());
    }
    let Some(plus_idx) = outer.iter().position(|&b| b == b'+') else {
        return Err(FinTSError::InvalidState(
            "masked HNHBK missing element separator".into(),
        ));
    };
    let len_start = plus_idx + 1;
    let len_end = len_start + 12;
    if outer.len() < len_end || &outer[len_start..len_end] != b"000000000000" {
        return Err(FinTSError::InvalidState(
            "masked HNHBK missing 12-digit length placeholder".into(),
        ));
    }
    let len_str = format!("{:012}", outer.len());
    if len_str.len() != 12 {
        return Err(FinTSError::InvalidConfig(
            "masked FinTS message exceeds 12-digit HNHBK length".into(),
        ));
    }
    outer[len_start..len_end].copy_from_slice(len_str.as_bytes());
    Ok(())
}

/// Mask sensitive XML text nodes inside a CAMT.052 document while preserving XML structure,
/// attributes (including currency `Ccy`), namespaces, and entry counts.
fn mask_camt052_xml(xml: &[u8], masker: &mut TraceMasker) -> Result<Vec<u8>> {
    let decoded = crate::formats::camt052::decode_xml_to_utf8(xml)?;
    let mut reader = Reader::from_str(decoded.as_ref());
    reader.config_mut().trim_text(false);

    let mut writer = Writer::new(Vec::with_capacity(decoded.len()));
    let mut stack: Vec<String> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Decl(decl)) => {
                let is_non_utf8 = match decl.encoding() {
                    Some(Ok(enc)) => !enc.eq_ignore_ascii_case(b"utf-8"),
                    Some(Err(err)) => {
                        return Err(FinTSError::Parse(format!(
                            "failed to parse CAMT XML declaration encoding during trace masking: {err}"
                        )));
                    }
                    None => false,
                };
                if is_non_utf8 {
                    let version_bytes = decl.version().map_err(|err| {
                        FinTSError::Parse(format!(
                            "failed to parse CAMT XML declaration version during trace masking: {err}"
                        ))
                    })?;
                    let version = std::str::from_utf8(&version_bytes).map_err(|err| {
                        FinTSError::Parse(format!(
                            "CAMT XML declaration version is not valid UTF-8: {err}"
                        ))
                    })?;
                    let standalone_bytes = match decl.standalone() {
                        Some(Ok(val)) => Some(val),
                        Some(Err(err)) => {
                            return Err(FinTSError::Parse(format!(
                                "failed to parse CAMT XML declaration standalone during trace masking: {err}"
                            )));
                        }
                        None => None,
                    };
                    let standalone = match standalone_bytes.as_deref() {
                        Some(bytes) => Some(std::str::from_utf8(bytes).map_err(|err| {
                            FinTSError::Parse(format!(
                                "CAMT XML declaration standalone is not valid UTF-8: {err}"
                            ))
                        })?),
                        None => None,
                    };
                    let rewritten = BytesDecl::new(version, Some("UTF-8"), standalone);
                    writer
                        .write_event(Event::Decl(rewritten))
                        .map_err(xml_write_err)?;
                } else {
                    writer
                        .write_event(Event::Decl(decl))
                        .map_err(xml_write_err)?;
                }
            }
            Ok(Event::Start(e)) => {
                stack.push(local_xml_name(e.name().as_ref()));
                writer.write_event(Event::Start(e)).map_err(xml_write_err)?;
            }
            Ok(Event::End(e)) => {
                stack.pop();
                writer.write_event(Event::End(e)).map_err(xml_write_err)?;
            }
            Ok(Event::Text(e)) => {
                let raw = e
                    .unescape()
                    .map_err(|err| FinTSError::Parse(format!("CAMT XML unescape error: {err}")))?;
                if let Some(masked) =
                    mask_xml_text_for_tag(stack.last().map(String::as_str), &raw, masker)
                {
                    writer
                        .write_event(Event::Text(BytesText::new(&masked)))
                        .map_err(xml_write_err)?;
                } else {
                    writer.write_event(Event::Text(e)).map_err(xml_write_err)?;
                }
            }
            Ok(Event::CData(e)) => {
                let raw = String::from_utf8_lossy(e.as_ref());
                if let Some(masked) =
                    mask_xml_text_for_tag(stack.last().map(String::as_str), &raw, masker)
                {
                    writer
                        .write_event(Event::Text(BytesText::new(&masked)))
                        .map_err(xml_write_err)?;
                } else {
                    writer.write_event(Event::CData(e)).map_err(xml_write_err)?;
                }
            }
            Ok(Event::Eof) => break,
            Ok(other) => {
                writer.write_event(other).map_err(xml_write_err)?;
            }
            Err(err) => {
                return Err(FinTSError::Parse(format!(
                    "failed to parse CAMT XML during trace masking: {err}"
                )));
            }
        }
    }

    Ok(writer.into_inner())
}

fn mask_xml_text_for_tag(
    tag: Option<&str>,
    raw_text: &str,
    masker: &mut TraceMasker,
) -> Option<String> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return None;
    }
    match tag? {
        "IBAN" => Some(masker.mask_iban(trimmed)),
        "Nm" => Some(masker.mask_name(trimmed)),
        "Ustrd" => Some("REDACTED REMITTANCE".to_owned()),
        "Amt" | "TtlChrgsAndTaxAmt" => Some("10.00".to_owned()),
        "EndToEndId" | "AcctSvcrRef" | "MndtId" | "Id" | "MsgId" | "TxId" | "InstrId"
        | "NtryRef" | "Ref" => Some(masker.mask_ref(trimmed)),
        "AddtlNtryInf" | "AddtlTxInf" | "AddtlRmtInf" | "BldgNb" | "Dept" | "SubDept"
        | "StrtNm" | "PstCd" | "TwnNm" | "AdrLine" => Some("REDACTED".to_owned()),
        _ => None,
    }
}

fn local_xml_name(raw: &[u8]) -> String {
    let slice = match raw.iter().rposition(|&b| b == b':') {
        Some(idx) => &raw[idx + 1..],
        None => raw,
    };
    String::from_utf8_lossy(slice).into_owned()
}

fn xml_write_err(err: std::io::Error) -> FinTSError {
    FinTSError::Parse(format!("failed to serialize masked CAMT XML: {err}"))
}

/// Mask sensitive fields inside a SWIFT MT940/MT942 byte stream while preserving statement
/// block framing, entry counts, dates, debit/credit marks, and currencies.
fn mask_mt940_bytes(raw: &[u8], masker: &mut TraceMasker) -> Vec<u8> {
    let decoded = decode_windows_1252(raw);
    let normalized = decoded.replace("\r\n", "\n").replace('\r', "\n");

    let mut out_lines: Vec<String> = Vec::new();
    let mut current_tag: Option<String> = None;

    for line in normalized.split('\n') {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "-" || trimmed == "-}" {
            current_tag = None;
            out_lines.push(trimmed.to_owned());
            continue;
        }

        if let Some((code, body)) = parse_mt940_tag_header(line) {
            current_tag = Some(code.to_owned());
            let masked_body = match code {
                "20" => "MASKED".to_owned(),
                "25" => mask_mt940_account(body, masker),
                "28C" => body.trim().to_owned(),
                "60F" | "60M" | "62F" | "62M" | "64" | "65" => mask_mt940_balance(body),
                "61" => mask_mt940_tag61(body, masker),
                "86" => mask_mt940_tag86(body),
                _ => "MASKED".to_owned(),
            };
            out_lines.push(format!(":{code}:{masked_body}"));
        } else {
            // Continuation line (either after :86:, :61:, or leading mid-tag split from prior page)
            match current_tag.as_deref() {
                Some("86") => {
                    // Structured/unstructured :86: already replaced on its header line.
                }
                Some("61") => {
                    out_lines.push("MASKED".to_owned());
                }
                None => {
                    // Leading fragment of a tag split across 3040 pages: replace safely so raw text never leaks.
                    out_lines.push("MASKED".to_owned());
                }
                _ => {
                    out_lines.push("MASKED".to_owned());
                }
            }
        }
    }

    let mut joined = out_lines.join("\r\n");
    if !joined.is_empty() {
        joined.push_str("\r\n");
    }
    joined.into_bytes()
}

fn parse_mt940_tag_header(line: &str) -> Option<(&str, &str)> {
    let b = line.as_bytes();
    if b.len() < 4 || b[0] != b':' || !b[1].is_ascii_digit() || !b[2].is_ascii_digit() {
        return None;
    }
    if b[3] == b':' {
        Some((&line[1..3], &line[4..]))
    } else if b.len() >= 5 && b[3].is_ascii_uppercase() && b[4] == b':' {
        Some((&line[1..4], &line[5..]))
    } else {
        None
    }
}

fn mask_mt940_account(body: &str, masker: &mut TraceMasker) -> String {
    let trimmed = body.trim();
    if let Some((blz, rest)) = trimmed.split_once('/') {
        let mut parts = rest.split_whitespace();
        let acct = parts.next().unwrap_or("");
        let masked_acct = masker.mask_account_number(acct);
        if let Some(ccy) = parts.next() {
            format!("{blz}/{masked_acct} {ccy}")
        } else {
            format!("{blz}/{masked_acct}")
        }
    } else if looks_like_iban(trimmed) {
        masker.mask_iban(trimmed)
    } else {
        masker.mask_account_number(trimmed)
    }
}

fn mask_mt940_balance(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.len() >= 10
        && trimmed.is_char_boundary(10)
        && matches!(trimmed.as_bytes()[0], b'C' | b'D')
        && trimmed.as_bytes()[1..7].iter().all(u8::is_ascii_digit)
        && trimmed.as_bytes()[7..10].iter().all(u8::is_ascii_uppercase)
    {
        format!("{}100,00", &trimmed[..10])
    } else {
        "C260101EUR0,00".to_owned()
    }
}

fn mask_mt940_tag61(body: &str, masker: &mut TraceMasker) -> String {
    let line = body.trim();
    let b = line.as_bytes();
    if b.len() < 10 {
        return "260101C10,00NMSCNONREF".to_owned();
    }

    let mut pos = 6;
    if pos + 4 < b.len()
        && b[pos..pos + 4].iter().all(u8::is_ascii_digit)
        && matches!(b[pos + 4], b'C' | b'D' | b'R')
    {
        pos += 4;
    }

    if b.get(pos..pos + 2) == Some(b"RC") || b.get(pos..pos + 2) == Some(b"RD") {
        pos += 2;
    } else if matches!(b.get(pos), Some(b'C' | b'D')) {
        pos += 1;
    } else {
        return "260101C10,00NMSCNONREF".to_owned();
    }

    if let Some(&ch) = b.get(pos)
        && ch.is_ascii_alphabetic()
    {
        pos += 1;
    }

    let prefix = if line.is_char_boundary(pos) {
        &line[..pos]
    } else {
        "260101C"
    };

    while pos < b.len() && (b[pos].is_ascii_digit() || b[pos] == b',') {
        pos += 1;
    }

    let tx_type =
        if pos + 4 <= line.len() && line.is_char_boundary(pos) && line.is_char_boundary(pos + 4) {
            let code = &line[pos..pos + 4];
            pos += 4;
            if code.bytes().all(|c| c.is_ascii_alphanumeric()) {
                code
            } else {
                "NMSC"
            }
        } else {
            "NMSC"
        };

    let rest = if pos <= line.len() && line.is_char_boundary(pos) {
        &line[pos..]
    } else {
        ""
    };

    if let Some((_, bank_ref)) = rest.split_once("//") {
        let masked_ref = masker.mask_ref(bank_ref);
        format!("{prefix}10,00{tx_type}NONREF//{masked_ref}")
    } else {
        format!("{prefix}10,00{tx_type}NONREF")
    }
}

fn mask_mt940_tag86(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.len() >= 4
        && trimmed.is_char_boundary(4)
        && trimmed.as_bytes()[..3].iter().all(u8::is_ascii_digit)
        && trimmed.as_bytes()[3] == b'?'
    {
        let gvc = &trimmed[..3];
        format!("{gvc}?00MASKED?20REDACTED?32COUNTERPARTY")
    } else {
        "REDACTED".to_owned()
    }
}

/// Extract ordered business segment codes from a FinTS 3.0 message, skipping outer/inner
/// PIN/TAN envelope segments (`HNHBK`, `HNVSK`, `HNVSD`, `HNSHK`, `HNSHA`, `HNHBS`).
fn extract_business_segments(raw: &[u8]) -> Result<Vec<String>> {
    let outer = tokenize(raw)?;
    let mut codes = Vec::new();

    for seg in &outer {
        if seg.code == "HNVSD" {
            if let Some(Element::Binary(inner_bytes)) = seg.element(0) {
                let inner = tokenize(inner_bytes)?;
                for inner_seg in inner {
                    if !is_envelope_segment(&inner_seg.code) {
                        codes.push(inner_seg.code);
                    }
                }
            }
        } else if !is_envelope_segment(&seg.code) {
            codes.push(seg.code.clone());
        }
    }

    Ok(codes)
}

fn is_envelope_segment(code: &str) -> bool {
    ENVELOPE_SEGMENTS.contains(&code)
}

struct RecordingState {
    masker: TraceMasker,
    trace: MaskedTrace,
}

/// Transparent [`Transport`] wrapper that records every exchange into a structurally
/// masked [`MaskedTrace`].
pub struct RecordingTransport {
    inner: Arc<dyn Transport>,
    state: Mutex<RecordingState>,
}

impl fmt::Debug for RecordingTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trace
            .exchanges
            .len();
        f.debug_struct("RecordingTransport")
            .field("recorded_exchanges", &count)
            .finish_non_exhaustive()
    }
}

impl RecordingTransport {
    /// Wrap an inner [`Transport`] to capture masked request/response traces.
    #[must_use]
    pub fn new(inner: Arc<dyn Transport>) -> Self {
        Self {
            inner,
            state: Mutex::new(RecordingState {
                masker: TraceMasker::new(),
                trace: MaskedTrace::new(),
            }),
        }
    }

    /// Return a cloned snapshot of the recorded [`MaskedTrace`].
    #[must_use]
    pub fn trace(&self) -> MaskedTrace {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .trace
            .clone()
    }

    /// Serialize the recorded [`MaskedTrace`] to JSON.
    pub fn to_json(&self) -> Result<String> {
        self.trace().to_json()
    }
}

impl Transport for RecordingTransport {
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let response = self.inner.exchange(url, fints_message).await?;

            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let request_segments = extract_business_segments(fints_message).map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!("failed to parse outgoing FinTS message for trace recording: {err}"),
                )
            })?;
            let response_segments = extract_business_segments(&response).map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!("failed to parse incoming FinTS message for trace recording: {err}"),
                )
            })?;

            let masked_req =
                mask_fints_message(fints_message, &mut guard.masker).map_err(|err| {
                    TransportError::new(
                        TransportErrorKind::Other,
                        format!("failed to mask outgoing FinTS message: {err}"),
                    )
                })?;
            let masked_resp = mask_fints_message(&response, &mut guard.masker).map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!("failed to mask incoming FinTS message: {err}"),
                )
            })?;

            guard.trace.exchanges.push(MaskedExchange {
                request_segments,
                response_segments,
                request_b64: STANDARD.encode(&masked_req),
                response_b64: STANDARD.encode(&masked_resp),
            });

            Ok(response)
        })
    }
}

/// Offline [`Transport`] that replays responses from a recorded [`MaskedTrace`] while
/// asserting structural request equivalence on each exchange.
pub struct ReplayTransport {
    queue: Mutex<VecDeque<MaskedExchange>>,
}

impl fmt::Debug for ReplayTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReplayTransport")
            .field("remaining", &self.remaining())
            .finish()
    }
}

impl ReplayTransport {
    /// Construct a [`ReplayTransport`] from an in-memory [`MaskedTrace`].
    pub fn new(trace: MaskedTrace) -> Result<Self> {
        trace.validate_format()?;
        Ok(Self {
            queue: Mutex::new(VecDeque::from(trace.exchanges)),
        })
    }

    /// Construct a [`ReplayTransport`] from a serialized `"rs-fints-trace/1"` JSON string.
    pub fn from_json(json: &str) -> Result<Self> {
        Self::new(MaskedTrace::from_json(json)?)
    }

    /// Number of recorded exchanges still waiting to be replayed.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.queue.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl Transport for ReplayTransport {
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let actual_segments = extract_business_segments(fints_message).map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!("failed to parse outgoing FinTS message during replay: {err}"),
                )
            })?;

            let exchange = {
                let mut guard = self.queue.lock().unwrap_or_else(|e| e.into_inner());
                guard.pop_front()
            }
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "replay trace exhausted: unexpected outgoing segments {actual_segments:?}"
                    ),
                )
            })?;

            if actual_segments != exchange.request_segments {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "replay segment mismatch: expected {:?}, got {:?}",
                        exchange.request_segments, actual_segments
                    ),
                ));
            }

            STANDARD.decode(&exchange.response_b64).map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Base64Decode,
                    format!("failed to decode recorded response_b64: {err}"),
                )
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::banks::BookingIdSource;
    use crate::formats::camt052::parse_camt052;
    use crate::formats::mt940::parse_mt940;
    use crate::secret::{Pin, Tan};
    use crate::types::{Blz, SecurityFunction, SystemId, UserId};
    use crate::wire::envelope::{EnvelopeConfig, unwrap_pin_tan, wrap_pin_tan};
    use jiff::Timestamp;

    #[test]
    fn masks_hnsha_pin_and_tan_preserving_presence_and_backpatches_hnhbk() {
        let cfg = EnvelopeConfig {
            blz: Blz::new("12030000").unwrap(),
            user_id: UserId::new("secret_alice").unwrap(),
            system_id: SystemId::new("REAL-SYS-999").unwrap(),
            dialog_id: "REAL-DLG-777".into(),
            message_number: 2,
            security_function: SecurityFunction::new("921").unwrap(),
            control_ref: "12345678901234".into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
        };
        let pin = Pin::new("S3cr3tP1n").unwrap();
        let tan = Tan::new("654321").unwrap();
        let biz = vec![RawSegment::new(
            "HKIDN",
            3,
            2,
            vec![
                Element::group(vec![Element::text("280"), Element::text("12030000")]),
                Element::text("secret_alice"),
                Element::text("REAL-SYS-999"),
                Element::text("1"),
            ],
        )];

        let mut masker = TraceMasker::new();

        // PIN-only (no TAN)
        let msg_pin_only = wrap_pin_tan(&cfg, &biz, &pin, None).unwrap();
        let masked_pin_only = mask_fints_message(&msg_pin_only, &mut masker).unwrap();
        let text_pin_only = String::from_utf8_lossy(&masked_pin_only);
        assert!(!text_pin_only.contains("S3cr3tP1n"));
        assert!(!text_pin_only.contains("secret_alice"));
        assert!(!text_pin_only.contains("REAL-SYS-999"));
        assert!(!text_pin_only.contains("REAL-DLG-777"));
        assert!(text_pin_only.contains("HNSHA:4:2+12345678901234++****'"));
        assert!(text_pin_only.contains("USER_001"));
        assert!(text_pin_only.contains("SYS_001"));
        assert!(text_pin_only.contains("DLG_001"));

        let unwrapped = unwrap_pin_tan(&masked_pin_only).unwrap();
        assert_eq!(unwrapped.declared_length, unwrapped.actual_length);
        assert_eq!(unwrapped.dialog_id, "DLG_001");

        // PIN + TAN
        let msg_with_tan = wrap_pin_tan(&cfg, &biz, &pin, Some(&tan)).unwrap();
        let masked_with_tan = mask_fints_message(&msg_with_tan, &mut masker).unwrap();
        let text_with_tan = String::from_utf8_lossy(&masked_with_tan);
        assert!(!text_with_tan.contains("S3cr3tP1n"));
        assert!(!text_with_tan.contains("654321"));
        assert!(text_with_tan.contains("HNSHA:4:2+12345678901234++****:****'"));
    }

    #[test]
    fn masks_camt052_xml_preserving_structure_and_entry_count() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <GrpHdr><MsgId>MSG-SECRET-1</MsgId></GrpHdr>
    <Rpt>
      <Id>RPT-SECRET-1</Id>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">4219.95</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <ValDt><Dt>2026-03-14</Dt></ValDt>
        <AcctSvcrRef>BANKREF-9991</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <Refs><EndToEndId>E2E-SECRET-42</EndToEndId><MndtId>MNDT-SECRET-9</MndtId></Refs>
            <RltdPties>
              <Cdtr><Pty><Nm>Acme Landlord GmbH</Nm></Pty><Id><PrvtId><Othr><Id>CRED-ID-77</Id></Othr></PrvtId></Id></Cdtr>
              <CdtrAcct><Id><IBAN>DE12500105170648489890</IBAN></Id></CdtrAcct>
            </RltdPties>
            <RmtInf><Ustrd>Rent March 2026 Apt 4B</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

        let mut masker = TraceMasker::new();
        let masked = mask_camt052_xml(xml, &mut masker).unwrap();
        let masked_str = String::from_utf8(masked.clone()).unwrap();

        for secret in [
            "DE89370400440532013000",
            "DE12500105170648489890",
            "Acme Landlord GmbH",
            "Rent March 2026 Apt 4B",
            "4219.95",
            "E2E-SECRET-42",
            "BANKREF-9991",
            "MNDT-SECRET-9",
            "CRED-ID-77",
            "MSG-SECRET-1",
            "RPT-SECRET-1",
        ] {
            assert!(!masked_str.contains(secret), "leaked secret: {secret}");
        }

        let txns = parse_camt052(&masked, false, BookingIdSource::CamtEntryAcctSvcrRef).unwrap();
        assert_eq!(txns.len(), 1);
        assert_eq!(txns[0].amount.to_string(), "-10.00");
        assert_eq!(txns[0].currency.as_ref().map(|c| c.as_str()), Some("EUR"));
        assert_eq!(txns[0].remittance.as_deref(), Some("REDACTED REMITTANCE"));
    }

    #[test]
    fn masks_mt940_preserving_structure_and_entry_count() {
        let mt940 = b":20:STARTUMS\r\n:25:12030000/0012345678\r\n:28C:00001/001\r\n:60F:C260301EUR9876,54\r\n:61:2603140314D550,00NMSCE2E-SECRET//BANKREF-88\r\n:86:166?00SEPA-UEBERWEISUNG?20SVWZ+Secret Rent Payment?31DE12500105170648489890?32Max Mustermann\r\n:62F:C260314EUR9326,54\r\n-\r\n";

        let mut masker = TraceMasker::new();
        let masked = mask_mt940_bytes(mt940, &mut masker);
        let masked_str = String::from_utf8(masked.clone()).unwrap();

        for secret in [
            "0012345678",
            "9876,54",
            "9326,54",
            "550,00",
            "E2E-SECRET",
            "BANKREF-88",
            "Secret Rent Payment",
            "DE12500105170648489890",
            "Max Mustermann",
        ] {
            assert!(!masked_str.contains(secret), "leaked secret: {secret}");
        }

        let txns = parse_mt940(&masked, false).unwrap();
        assert_eq!(txns.len(), 1);
        assert_eq!(txns[0].amount.to_string(), "-10.00");
        assert_eq!(txns[0].currency.as_ref().map(|c| c.as_str()), Some("EUR"));
    }

    #[test]
    fn replay_transport_validates_format_tag() {
        let bad_json = r#"{"format":"wrong/99","exchanges":[]}"#;
        let err = ReplayTransport::from_json(bad_json).unwrap_err();
        assert!(matches!(err, FinTSError::StateFormat(_)));
    }
}
