//! Best-effort structural FinTS 3.0 trace masker, [`RecordingTransport`], and [`ReplayTransport`].
//!
//! Enabled via the `trace` Cargo feature. Every recorded exchange is structurally masked
//! **before** storage to pseudonymize or redact PINs, TANs, user/customer/system/dialog IDs,
//! IBANs, account numbers, balances, counterparty names, remittance text, TAN challenges,
//! `HIRMG`/`HIRMS` free-text notices, unrecognized segments, and non-allowlisted CAMT.052
//! XML content — while keeping FinTS envelopes, `HNHBK` lengths, CAMT.052 XML, and MT940
//! payloads syntactically valid for deterministic offline replay.
//!
//! # Best-Effort Masking & Manual Review
//!
//! Structural masking is **best-effort**, not a cryptographic guarantee of zero PII: real
//! banks can place customer-identifying data in non-standard positions or fields that appear
//! structural. Always inspect a recorded `"rs-fints-trace/1"` file before sharing it
//! publicly or attaching it to an issue report.
//!
//! # Recording and Replaying Traces
//!
//! 1. Wrap a live or test [`Transport`] with [`RecordingTransport::new`] (which defaults to
//!    [`crate::QuirkPipeline::default_tolerant`] for incoming responses, customizable via
//!    [`RecordingTransport::with_quirks`]).
//! 2. Pass the wrapper to [`crate::BankClientBuilder::with_transport`] and run your dialog.
//! 3. Export the masked JSON via [`RecordingTransport::to_json`].
//! 4. Replay offline in tests or bug reports with [`ReplayTransport::from_json`], and check
//!    `replay.remaining() == 0` at the end to verify that every recorded exchange was consumed.
//!
//! **Transport-error limitation:** [`RecordingTransport`] only records exchanges whose inner
//! [`Transport::exchange`] returned `Ok(response)` and whose wire bytes tokenized cleanly.
//! Failed HTTP, TLS, or network calls return the underlying [`TransportError`] without
//! adding an entry to the trace.
//!
//! **Replay verification limits:** [`ReplayTransport`] verifies protocol state transitions,
//! segment versions, canonical non-credential outgoing business elements, `HNSHK` security
//! function, `HNSHA` TAN presence, and statement parser structure (entry counts, currencies,
//! signs, dates, statuses, pagination). It does **not** verify live bank acceptance, exact
//! financial arithmetic (amounts and balances are replaced with synthetic placeholders),
//! HTTP/TLS transport behavior, or bank-side timeouts and rate limits.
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

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use quick_xml::events::{BytesDecl, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};
use serde::{Deserialize, Serialize};

use crate::banks::quirks::QuirkPipeline;
use crate::error::{FinTSError, Result, TransportError, TransportErrorKind};
use crate::segments::tan::{TanMedia, decode_hhduc};
use crate::transport::{BoxFuture, Transport};
use crate::types::{Currency, SecurityFunction};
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
/// IBANs, TAN media, pagination touchdowns, TAN task references, and order hashes) remains
/// internally consistent for offline replay while applying best-effort structural masking to
/// customer identifiers and financial figures.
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
    touchdowns: HashMap<String, String>,
    task_refs: HashMap<String, String>,
    order_hashes: HashMap<Vec<u8>, Vec<u8>>,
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

    /// Map a `3040` pagination touchdown (`Aufsetzpunkt`) to a deterministic pseudonym
    /// (`TD_001`, ...), preserving correlation between `HIRMS` `3040` and `HKCAZ`/`HKKAZ`.
    pub fn mask_touchdown(&mut self, raw: &str) -> String {
        let key = raw.trim().to_owned();
        let next = self.touchdowns.len() + 1;
        self.touchdowns
            .entry(key)
            .or_insert_with(|| format!("TD_{next:03}"))
            .clone()
    }

    /// Map a `HITAN`/`HKTAN` task reference (`Auftragsreferenz`) to a deterministic pseudonym
    /// (`TASK_001`, ...).
    pub fn mask_task_ref(&mut self, raw: &str) -> String {
        let key = raw.trim().to_owned();
        let next = self.task_refs.len() + 1;
        self.task_refs
            .entry(key)
            .or_insert_with(|| format!("TASK_{next:03}"))
            .clone()
    }

    /// Map a binary `HITAN`/`HKTAN` order hash (`Auftrags-Hashwert`) to a deterministic
    /// placeholder (`b"HASH_001"`, ...).
    fn mask_order_hash(&mut self, raw: &[u8]) -> Vec<u8> {
        let next = self.order_hashes.len() + 1;
        self.order_hashes
            .entry(raw.to_vec())
            .or_insert_with(|| format!("HASH_{next:03}").into_bytes())
            .clone()
    }
}

/// Structurally mask a complete FinTS 3.0 wire message (request or response).
///
/// Rewrites sensitive elements across outer envelope segments (`HNHBK`, `HNVSK`, `HNVSD`),
/// inner PIN/TAN & known business segments (`HNSHK`, `HNSHA`, `HKIDN`, `HKVVB`, `HISYN`,
/// `HKEND`, `HIUPA`, `HIUPD`, `HISPA`, `HKSAL`, `HISAL`, `HKCAZ`, `HICAZ`, `HKKAZ`, `HIKAZ`,
/// `HKTAN`, `HITAN`, `HITAB`, `HIRMG`/`HIRMS`), recursively redacts non-empty elements in
/// unrecognized segments, applies allowlist-based masking to CAMT.052 XML binary blobs and
/// structural masking to MT940/MT942 binary blobs, then re-serializes `HNVSD` and backpatches
/// the 12-digit `HNHBK` byte length so the output remains a valid FinTS 3.0 wire message.
pub fn mask_fints_message(raw: &[u8], masker: &mut TraceMasker) -> Result<Vec<u8>> {
    mask_and_extract_segments(raw, None, masker).map(|(masked, _)| masked)
}

fn mask_and_extract_segments(
    raw: &[u8],
    response_quirks: Option<&QuirkPipeline>,
    masker: &mut TraceMasker,
) -> Result<(Vec<u8>, Vec<String>)> {
    let outer_bytes: Cow<'_, [u8]> = match response_quirks {
        Some(q) => Cow::Owned(q.apply_raw_response(raw.to_vec())),
        None => Cow::Borrowed(raw),
    };
    let mut outer = tokenize(&outer_bytes)?;
    let mut business_segments = Vec::new();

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
                    if let Some(q) = response_quirks {
                        *inner_bytes = q.apply_unwrapped_response(std::mem::take(inner_bytes));
                    }
                    let mut inner_segs = tokenize(inner_bytes)?;
                    for inner_seg in &mut inner_segs {
                        if !is_envelope_segment(&inner_seg.code) {
                            business_segments.push(inner_seg.code.clone());
                        }
                        mask_inner_segment(inner_seg, masker)?;
                    }
                    *inner_bytes = serialize(&inner_segs)?;
                }
            }
            "HNHBS" => {}
            _ => {
                if !is_envelope_segment(&seg.code) {
                    business_segments.push(seg.code.clone());
                }
                mask_inner_segment(seg, masker)?;
            }
        }
    }

    let mut out = serialize(&outer)?;
    backpatch_hnhbk_length(&mut out)?;
    Ok((out, business_segments))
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
            // HIUPA:4 — DE 1 user_id, DE 2 upd_version, DE 3 upd_usage,
            // DE 4 Benutzername (customer full name), DE 5+ Erweiterung, allgemein.
            mask_text_or_redact(seg.elements.get_mut(0), |v| masker.mask_user_id(v));
            mask_text_or_redact(seg.elements.get_mut(3), |v| masker.mask_name(v));
            for elem in seg.elements.iter_mut().skip(4) {
                redact_element(elem);
            }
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
        "HKSAL" => {
            if seg.version <= 6 {
                mask_ktv_element(seg.elements.get_mut(0), masker);
            } else {
                mask_kti_element(seg.elements.get_mut(0), masker);
            }
        }
        "HKKAZ" => {
            if seg.version <= 6 {
                mask_ktv_element(seg.elements.get_mut(0), masker);
            } else {
                mask_kti_element(seg.elements.get_mut(0), masker);
            }
            // DE 6 (index 5): optional 3040 pagination touchdown token.
            mask_text_element(seg.elements.get_mut(5), |v| masker.mask_touchdown(v));
        }
        "HKCAZ" => {
            mask_kti_element(seg.elements.get_mut(0), masker);
            // DE 7 (index 6): optional 3040 pagination touchdown token.
            mask_text_element(seg.elements.get_mut(6), |v| masker.mask_touchdown(v));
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
            mask_order_hash_element(seg.elements.get_mut(3), masker);
            mask_text_element(seg.elements.get_mut(4), |v| masker.mask_task_ref(v));
            if let Some(elem) = seg.elements.get_mut(7) {
                redact_element(elem);
            }
            if let Some(elem) = seg.elements.get_mut(9) {
                redact_element(elem);
            }
            mask_text_element(seg.elements.get_mut(10), |v| masker.mask_tan_medium(v));
            for elem in seg.elements.iter_mut().skip(11) {
                redact_element(elem);
            }
        }
        "HITAN" => {
            mask_order_hash_element(seg.elements.get_mut(1), masker);
            mask_text_element(seg.elements.get_mut(2), |v| masker.mask_task_ref(v));
            if let Some(elem) = seg.elements.get_mut(3) {
                match elem {
                    Element::Text(s) => {
                        if !s.is_empty() && !s.trim().eq_ignore_ascii_case("nochallenge") {
                            *s = "REDACTED CHALLENGE".to_owned();
                        }
                    }
                    other => redact_element(other),
                }
            }
            if let Some(elem) = seg.elements.get_mut(4) {
                mask_hhduc_element(elem);
            }
            mask_text_element(seg.elements.get_mut(6), |v| masker.mask_tan_medium(v));
            for elem in seg.elements.iter_mut().skip(7) {
                redact_element(elem);
            }
        }
        "HITAB" => {
            if !matches!(seg.version, 4 | 5) {
                for elem in &mut seg.elements {
                    redact_element(elem);
                }
            } else {
                // DK FinTS 3.0 Security PIN/TAN `TAN-Medium-Liste`:
                // v4 (offset 0) omits `Sicherheitsfunktion`; v5 (offset 1) inserts it at [2].
                // KtvV3 (`Kontoverbindung Auftraggeber`) occupies [5+o..=8+o] and Kti
                // (`SMS-Abbuchungskonto`) occupies [15+o..=20+o].
                let offset = usize::from(seg.version == 5);
                for elem in seg.elements.iter_mut().skip(1) {
                    let Element::Group(comps) = elem else {
                        redact_element(elem);
                        continue;
                    };
                    if seg.version == 5
                        && let Some(sf_elem) = comps.get_mut(2)
                    {
                        match sf_elem {
                            Element::Text(s) if !s.is_empty() => {
                                if SecurityFunction::new(s.trim()).is_err() {
                                    *s = "REDACTED".to_owned();
                                }
                            }
                            Element::Text(_) | Element::Empty => {}
                            other => redact_element(other),
                        }
                    }
                    // Kartennummer
                    mask_text_or_redact(comps.get_mut(2 + offset), |v| masker.mask_ref(v));
                    // Kontoverbindung Auftraggeber (KtvV3): Kontonummer at [5 + offset]
                    mask_text_or_redact(comps.get_mut(5 + offset), |v| {
                        masker.mask_account_number(v)
                    });
                    // TAN-Listennummer
                    mask_text_or_redact(comps.get_mut(11 + offset), |v| masker.mask_ref(v));
                    // Bezeichnung des TAN-Mediums
                    mask_text_or_redact(comps.get_mut(12 + offset), |v| masker.mask_tan_medium(v));
                    // Mobiltelefonnummer, verschleiert / unverschleiert
                    mask_text_or_redact(comps.get_mut(13 + offset), |_| "+49***0000".to_owned());
                    mask_text_or_redact(comps.get_mut(14 + offset), |_| "+4900000000".to_owned());
                    // SMS-Abbuchungskonto (Kti): IBAN at [15 + offset], Kontonummer at [17 + offset]
                    mask_text_or_redact(comps.get_mut(15 + offset), |s| {
                        if looks_like_iban(s) {
                            masker.mask_iban(s)
                        } else {
                            masker.mask_account_number(s)
                        }
                    });
                    mask_text_or_redact(comps.get_mut(17 + offset), |v| {
                        masker.mask_account_number(v)
                    });
                    // Redact any unexpected trailing components beyond `Freigeschaltet am`.
                    for extra in comps.iter_mut().skip(24 + offset) {
                        redact_element(extra);
                    }
                }
            }
        }
        "HIRMG" | "HIRMS" => {
            for elem in &mut seg.elements {
                mask_return_code_deg(elem, masker);
            }
        }
        // Known non-PII structural outgoing and BPD parameter segments.
        "HKSYN" | "HKTAB" | "HKSPA" | "HIBPA" | "HIKOM" | "HIPINS" | "HITANS" | "HISPAS"
        | "HISALS" | "HICAZS" | "HIKAZS" | "HITABS" => {}
        // Unlisted / bank-specific segments: recursively redact all non-empty payloads while
        // preserving valid segment headers and FinTS framing.
        _ => {
            for elem in &mut seg.elements {
                redact_element(elem);
            }
        }
    }
    Ok(())
}

fn redact_element(elem: &mut Element) {
    match elem {
        Element::Empty => {}
        Element::Text(s) => {
            if !s.is_empty() {
                *s = "REDACTED".to_owned();
            }
        }
        Element::Binary(b) => {
            if !b.is_empty() {
                *b = b"REDACTED".to_vec();
            }
        }
        Element::Group(items) => {
            for item in items {
                redact_element(item);
            }
        }
    }
}

fn mask_order_hash_element(elem: Option<&mut Element>, masker: &mut TraceMasker) {
    match elem {
        Some(Element::Binary(b)) if !b.is_empty() => {
            *b = masker.mask_order_hash(b);
        }
        Some(Element::Text(s)) if !s.is_empty() => {
            let masked = masker.mask_order_hash(s.as_bytes());
            *s = String::from_utf8_lossy(&masked).into_owned();
        }
        Some(other @ Element::Group(_)) => redact_element(other),
        _ => {}
    }
}

fn mask_hhduc_element(elem: &mut Element) {
    match elem {
        Element::Empty => {}
        Element::Binary(bytes) => {
            if bytes.is_empty() {
                return;
            }
            match decode_hhduc(bytes) {
                Some(TanMedia::Image { mime_type, .. }) => {
                    *bytes = encode_masked_hhduc_image(&mime_type);
                }
                Some(TanMedia::Flicker(_)) => {
                    *bytes = b"00000000".to_vec();
                }
                None => {
                    *bytes = vec![0x00; 4];
                }
            }
        }
        Element::Text(text) => {
            if text.is_empty() {
                return;
            }
            match decode_hhduc(text.as_bytes()) {
                Some(TanMedia::Image { mime_type, .. }) => {
                    *elem = Element::Binary(encode_masked_hhduc_image(&mime_type));
                }
                Some(TanMedia::Flicker(_)) => {
                    *text = "00000000".to_owned();
                }
                None => {
                    *elem = Element::Binary(vec![0x00; 4]);
                }
            }
        }
        Element::Group(_) => redact_element(elem),
    }
}

fn encode_masked_hhduc_image(mime_type: &str) -> Vec<u8> {
    const PLACEHOLDER: &[u8] = b"REDACTED_IMAGE";
    let mime_bytes = mime_type.as_bytes();
    let mime_len = u16::try_from(mime_bytes.len()).unwrap_or(u16::MAX);
    let safe_mime = &mime_bytes[..usize::from(mime_len)];
    let data_len = u16::try_from(PLACEHOLDER.len()).unwrap_or(u16::MAX);
    let mut out = Vec::with_capacity(4 + safe_mime.len() + PLACEHOLDER.len());
    out.extend_from_slice(&mime_len.to_be_bytes());
    out.extend_from_slice(safe_mime);
    out.extend_from_slice(&data_len.to_be_bytes());
    out.extend_from_slice(PLACEHOLDER);
    out
}

fn mask_return_code_deg(elem: &mut Element, masker: &mut TraceMasker) {
    let Element::Group(comps) = elem else {
        redact_element(elem);
        return;
    };

    // Keep DEG [0] (return code) and DEG [1] (reference element).
    // Redact non-empty DEG [2] (bank free-text notice).
    if let Some(notice) = comps.get_mut(2) {
        redact_element(notice);
    }

    let code = comps.first().and_then(Element::as_text).unwrap_or("");
    match code {
        "3040" => {
            if let Some(td) = comps.get_mut(3) {
                match td {
                    Element::Text(s) if !s.is_empty() => *s = masker.mask_touchdown(s),
                    Element::Text(_) | Element::Empty => {}
                    other => redact_element(other),
                }
            }
            for param in comps.iter_mut().skip(4) {
                redact_element(param);
            }
        }
        "3072" => {
            for idx in [3usize, 4usize] {
                if let Some(uid) = comps.get_mut(idx) {
                    match uid {
                        Element::Text(s) if !s.is_empty() => *s = masker.mask_user_id(s),
                        Element::Text(_) | Element::Empty => {}
                        other => redact_element(other),
                    }
                }
            }
            for param in comps.iter_mut().skip(5) {
                redact_element(param);
            }
        }
        "3920" => {
            for param in comps.iter_mut().skip(3) {
                match param {
                    Element::Text(s) if !s.is_empty() => {
                        if SecurityFunction::new(s.trim()).is_err() {
                            *s = "REDACTED".to_owned();
                        }
                    }
                    Element::Text(_) | Element::Empty => {}
                    other => redact_element(other),
                }
            }
        }
        "9941" => {
            for param in comps.iter_mut().skip(3) {
                match param {
                    Element::Text(s) if !s.is_empty() => {
                        let t = s.trim();
                        let valid_u32 = !t.is_empty()
                            && t.bytes().all(|b| b.is_ascii_digit())
                            && t.parse::<u32>().is_ok();
                        if !valid_u32 {
                            *s = "REDACTED".to_owned();
                        }
                    }
                    Element::Text(_) | Element::Empty => {}
                    other => redact_element(other),
                }
            }
        }
        _ => {
            for param in comps.iter_mut().skip(3) {
                redact_element(param);
            }
        }
    }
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

fn mask_text_or_redact(elem: Option<&mut Element>, f: impl FnOnce(&str) -> String) {
    match elem {
        Some(Element::Text(s)) if !s.is_empty() => *s = f(s),
        Some(Element::Text(_) | Element::Empty) | None => {}
        Some(other) => redact_element(other),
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
                let masked = mask_xml_attributes(&e)?;
                writer
                    .write_event(Event::Start(masked))
                    .map_err(xml_write_err)?;
            }
            Ok(Event::Empty(e)) => {
                let masked = mask_xml_attributes(&e)?;
                writer
                    .write_event(Event::Empty(masked))
                    .map_err(xml_write_err)?;
            }
            Ok(Event::End(e)) => {
                stack.pop();
                writer.write_event(Event::End(e)).map_err(xml_write_err)?;
            }
            Ok(Event::Text(e)) => {
                let decoded = e
                    .decode()
                    .map_err(|err| FinTSError::Parse(format!("CAMT XML unescape error: {err}")))?;
                let raw = quick_xml::escape::unescape(&decoded)
                    .map_err(|err| FinTSError::Parse(format!("CAMT XML unescape error: {err}")))?;
                if let Some(masked) = mask_xml_text_for_path(&stack, &raw, masker) {
                    writer
                        .write_event(Event::Text(BytesText::new(&masked)))
                        .map_err(xml_write_err)?;
                } else {
                    writer.write_event(Event::Text(e)).map_err(xml_write_err)?;
                }
            }
            Ok(Event::GeneralRef(e)) => {
                let reference = e
                    .decode()
                    .map_err(|err| FinTSError::Parse(format!("CAMT XML reference error: {err}")))?;
                let raw_reference = format!("&{reference};");
                let decoded = quick_xml::escape::unescape(&raw_reference)
                    .map_err(|err| FinTSError::Parse(format!("CAMT XML reference error: {err}")))?;
                if let Some(masked) = mask_xml_text_for_path(&stack, &decoded, masker) {
                    writer
                        .write_event(Event::Text(BytesText::new(&masked)))
                        .map_err(xml_write_err)?;
                } else {
                    writer
                        .write_event(Event::GeneralRef(e))
                        .map_err(xml_write_err)?;
                }
            }
            Ok(Event::CData(e)) => {
                let raw = String::from_utf8_lossy(e.as_ref());
                if let Some(masked) = mask_xml_text_for_path(&stack, &raw, masker) {
                    writer
                        .write_event(Event::Text(BytesText::new(&masked)))
                        .map_err(xml_write_err)?;
                } else {
                    writer.write_event(Event::CData(e)).map_err(xml_write_err)?;
                }
            }
            Ok(Event::Comment(_) | Event::PI(_)) => {
                // Drop XML comments and non-declaration processing instructions.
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

fn mask_xml_attributes(e: &BytesStart<'_>) -> Result<BytesStart<'static>> {
    let qname = e.name();
    let name = std::str::from_utf8(qname.as_ref()).map_err(|err| {
        FinTSError::Parse(format!(
            "CAMT XML non-UTF-8 tag name during trace masking: {err}"
        ))
    })?;
    let mut out = BytesStart::new(name.to_owned());

    for attr_res in e.attributes() {
        let attr = attr_res.map_err(|err| {
            FinTSError::Parse(format!(
                "CAMT XML malformed attribute during trace masking: {err}"
            ))
        })?;
        let key_bytes = attr.key.as_ref();
        let key_str = std::str::from_utf8(key_bytes).map_err(|err| {
            FinTSError::Parse(format!(
                "CAMT XML non-UTF-8 attribute key during trace masking: {err}"
            ))
        })?;
        let local_key = key_str.rsplit(':').next().unwrap_or(key_str);
        let preserve = key_str == "xmlns"
            || key_str.starts_with("xmlns:")
            || key_str.starts_with("xsi:")
            || local_key == "Ccy";
        if preserve {
            out.push_attribute(attr);
        } else {
            out.push_attribute((key_bytes, b"REDACTED".as_slice()));
        }
    }

    Ok(out)
}

fn mask_xml_text_for_path(
    stack: &[String],
    raw_text: &str,
    masker: &mut TraceMasker,
) -> Option<String> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return None;
    }

    let tag = stack.last().map(String::as_str);
    let parent = stack
        .len()
        .checked_sub(2)
        .and_then(|idx| stack.get(idx))
        .map(String::as_str);

    // Typed masking for known financial and party fields.
    match tag {
        Some("IBAN") => return Some(masker.mask_iban(trimmed)),
        Some("Nm") => return Some(masker.mask_name(trimmed)),
        Some("Ustrd") => return Some("REDACTED REMITTANCE".to_owned()),
        Some("Amt" | "TtlChrgsAndTaxAmt") => return Some("10.00".to_owned()),
        Some(
            "EndToEndId" | "AcctSvcrRef" | "MndtId" | "Id" | "MsgId" | "TxId" | "InstrId"
            | "NtryRef" | "Ref",
        ) => return Some(masker.mask_ref(trimmed)),
        Some("BIC" | "BICFI") => return Some("BANKDEFFXXX".to_owned()),
        _ => {}
    }

    // Allowlist of verified structural paths read by `formats::camt052`.
    let preserve = match (parent, tag) {
        (Some("Acct"), Some("Ccy")) => Currency::new(trimmed).is_ok(),
        (_, Some("CdtDbtInd")) => matches!(trimmed, "CRDT" | "DBIT"),
        (_, Some("RvslInd")) => {
            trimmed.eq_ignore_ascii_case("true")
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed == "1"
                || trimmed == "0"
        }
        (Some("Ntry"), Some("Sts")) | (Some("Sts"), Some("Cd")) => is_short_upper_code(trimmed, 16),
        (Some("Purp"), Some("Cd")) => is_short_upper_code(trimmed, 4),
        (Some("BookgDt" | "ValDt"), Some("Dt" | "DtTm")) | (Some("Rpt"), Some("CreDtTm")) => {
            is_iso_date_or_datetime(trimmed)
        }
        _ => false,
    };

    if preserve {
        None
    } else {
        Some("REDACTED".to_owned())
    }
}

fn is_short_upper_code(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_iso_date_or_datetime(s: &str) -> bool {
    if !s.bytes().all(|b| {
        b.is_ascii_digit() || matches!(b, b'-' | b'T' | b't' | b':' | b'.' | b'Z' | b'z' | b'+')
    }) {
        return false;
    }
    s.parse::<Date>().is_ok() || s.parse::<DateTime>().is_ok() || s.parse::<Timestamp>().is_ok()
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
                "28C" => {
                    let t = body.trim();
                    if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit() || b == b'/') {
                        t.to_owned()
                    } else {
                        "00001/001".to_owned()
                    }
                }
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

fn is_ascii_blz(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_ascii_currency(s: &str) -> bool {
    s.len() == 3 && s.bytes().all(|b| b.is_ascii_uppercase())
}

fn mask_mt940_account(body: &str, masker: &mut TraceMasker) -> String {
    let trimmed = body.trim();
    if let Some((left, rest)) = trimmed.split_once('/') {
        if is_ascii_blz(left) {
            let mut parts = rest.split_whitespace();
            let acct = parts.next().unwrap_or("");
            let masked_acct = masker.mask_account_number(acct);
            if let Some(ccy) = parts.next()
                && is_ascii_currency(ccy)
            {
                format!("{left}/{masked_acct} {ccy}")
            } else {
                format!("{left}/{masked_acct}")
            }
        } else {
            let masked_left = if looks_like_iban(left) {
                masker.mask_iban(left)
            } else {
                masker.mask_account_number(left)
            };
            let rest_trimmed = rest.trim();
            if is_ascii_currency(rest_trimmed) {
                format!("{masked_left}/{rest_trimmed}")
            } else {
                masked_left
            }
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
    if b.len() < 10 || !b[..6].iter().all(u8::is_ascii_digit) {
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct CanonicalSegment {
    code: String,
    version: u16,
    elements: Vec<Element>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestSignature {
    security_function: Option<String>,
    has_tan: Option<bool>,
    segments: Vec<CanonicalSegment>,
}

fn canonicalize_request_segment(seg: &RawSegment) -> CanonicalSegment {
    let mut elements = seg.elements.clone();
    match seg.code.as_str() {
        "HKIDN" => {
            if let Some(elem) = elements.get_mut(1) {
                *elem = Element::Empty;
            }
            if let Some(elem) = elements.get_mut(2) {
                match elem {
                    Element::Text(s) if s == "0" => {}
                    other if !other.is_empty() => *other = Element::text("<assigned>"),
                    _ => *elem = Element::Empty,
                }
            }
        }
        "HKVVB" => {
            if let Some(elem) = elements.get_mut(3) {
                *elem = Element::Empty;
            }
            if let Some(elem) = elements.get_mut(4) {
                *elem = Element::Empty;
            }
        }
        "HKEND" => {
            if let Some(elem) = elements.get_mut(0) {
                *elem = Element::Empty;
            }
        }
        "HKTAN" => {
            for idx in [3usize, 10usize] {
                if let Some(elem) = elements.get_mut(idx) {
                    *elem = if elem.is_empty() {
                        Element::Empty
                    } else {
                        Element::text("<present>")
                    };
                }
            }
            for idx in [7usize, 9usize] {
                if let Some(elem) = elements.get_mut(idx) {
                    *elem = Element::Empty;
                }
            }
            elements.truncate(11);
        }
        _ => {}
    }

    while elements.last().is_some_and(Element::is_empty) {
        elements.pop();
    }

    CanonicalSegment {
        code: seg.code.clone(),
        version: seg.version,
        elements,
    }
}

fn extract_request_signature(raw: &[u8]) -> Result<RequestSignature> {
    let outer = tokenize(raw)?;
    let mut security_function = None;
    let mut has_tan = None;
    let mut segments = Vec::new();

    let mut visit = |seg: &RawSegment| match seg.code.as_str() {
        "HNSHK" => {
            security_function = seg
                .element(1)
                .and_then(Element::as_text)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        "HNSHA" => {
            has_tan = Some(match seg.element(2) {
                Some(Element::Group(comps)) => comps.get(1).is_some_and(|e| !e.is_empty()),
                _ => false,
            });
        }
        code if !is_envelope_segment(code) => {
            segments.push(canonicalize_request_segment(seg));
        }
        _ => {}
    };

    for seg in &outer {
        if seg.code == "HNVSD" {
            if let Some(Element::Binary(inner_bytes)) = seg.element(0) {
                let inner = tokenize(inner_bytes)?;
                for inner_seg in &inner {
                    visit(inner_seg);
                }
            }
        } else {
            visit(seg);
        }
    }

    Ok(RequestSignature {
        security_function,
        has_tan,
        segments,
    })
}

fn verify_request_signature(
    exchange_idx: usize,
    expected: &RequestSignature,
    actual: &RequestSignature,
) -> std::result::Result<(), TransportError> {
    if let Some(exp_sf) = expected.security_function.as_deref()
        && actual.security_function.as_deref() != Some(exp_sf)
    {
        let got = actual
            .security_function
            .as_deref()
            .map_or_else(|| "<missing>".to_owned(), |sf| format!("'{sf}'"));
        return Err(TransportError::new(
            TransportErrorKind::Other,
            format!(
                "replay exchange {exchange_idx} security function mismatch: expected '{exp_sf}', got {got}"
            ),
        ));
    }

    if let Some(exp_tan) = expected.has_tan
        && actual.has_tan != Some(exp_tan)
    {
        let got = actual
            .has_tan
            .map_or_else(|| "<missing>".to_owned(), |v| v.to_string());
        return Err(TransportError::new(
            TransportErrorKind::Other,
            format!(
                "replay exchange {exchange_idx} HNSHA TAN presence mismatch: expected {exp_tan}, got {got}"
            ),
        ));
    }

    if expected.segments.len() != actual.segments.len() {
        return Err(TransportError::new(
            TransportErrorKind::Other,
            format!(
                "replay exchange {exchange_idx} request segment count mismatch: expected {}, got {}",
                expected.segments.len(),
                actual.segments.len()
            ),
        ));
    }

    for (seg_idx, (exp_seg, act_seg)) in expected
        .segments
        .iter()
        .zip(actual.segments.iter())
        .enumerate()
    {
        if exp_seg.code != act_seg.code {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "replay exchange {exchange_idx} segment[{seg_idx}] code mismatch: expected '{}', got '{}'",
                    exp_seg.code, act_seg.code
                ),
            ));
        }
        if exp_seg.version != act_seg.version {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "replay exchange {exchange_idx} segment[{seg_idx}] ({}) version mismatch: expected v{}, got v{}",
                    exp_seg.code, exp_seg.version, act_seg.version
                ),
            ));
        }
        if exp_seg.elements != act_seg.elements {
            let max_len = exp_seg.elements.len().max(act_seg.elements.len());
            let diff_de = (0..max_len)
                .find(|&i| {
                    exp_seg.elements.get(i).unwrap_or(&Element::Empty)
                        != act_seg.elements.get(i).unwrap_or(&Element::Empty)
                })
                .map_or(1, |i| i + 1);
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "replay exchange {exchange_idx} segment[{seg_idx}] ({}:{}) canonical element mismatch at DE {diff_de}",
                    exp_seg.code, exp_seg.version
                ),
            ));
        }
    }

    Ok(())
}

fn is_envelope_segment(code: &str) -> bool {
    ENVELOPE_SEGMENTS.contains(&code)
}

struct RecordingState {
    masker: TraceMasker,
    trace: MaskedTrace,
}

/// Transparent [`Transport`] wrapper that records completed exchanges into a structurally
/// masked [`MaskedTrace`].
///
/// Applies [`QuirkPipeline::default_tolerant`] (customizable via [`Self::with_quirks`]) to
/// incoming responses (Stage 1 raw and Stage 2 unwrapped `HNVSD`) before masking so real-bank
/// framing quirks do not break trace capture, while returning the original unmodified response
/// bytes to the caller. Failed transport exchanges return the underlying [`TransportError`]
/// without appending a trace entry.
pub struct RecordingTransport {
    inner: Arc<dyn Transport>,
    quirks: QuirkPipeline,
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
            .field("quirks", &self.quirks)
            .finish_non_exhaustive()
    }
}

impl RecordingTransport {
    /// Wrap an inner [`Transport`] to capture masked request/response traces using
    /// [`QuirkPipeline::default_tolerant`] for incoming responses.
    #[must_use]
    pub fn new(inner: Arc<dyn Transport>) -> Self {
        Self {
            inner,
            quirks: QuirkPipeline::default_tolerant(),
            state: Mutex::new(RecordingState {
                masker: TraceMasker::new(),
                trace: MaskedTrace::new(),
            }),
        }
    }

    /// Override the [`QuirkPipeline`] applied to incoming responses during trace recording.
    ///
    /// Does not alter the response bytes returned to the caller.
    #[must_use]
    pub fn with_quirks(mut self, quirks: QuirkPipeline) -> Self {
        self.quirks = quirks;
        self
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
            let (masked_req, request_segments) =
                mask_and_extract_segments(fints_message, None, &mut guard.masker).map_err(
                    |err| {
                        TransportError::new(
                            TransportErrorKind::Other,
                            format!("failed to mask outgoing FinTS message: {err}"),
                        )
                    },
                )?;
            let (masked_resp, response_segments) =
                mask_and_extract_segments(&response, Some(&self.quirks), &mut guard.masker)
                    .map_err(|err| {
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

struct ReplayState {
    queue: VecDeque<MaskedExchange>,
    next_index: usize,
}

/// Offline [`Transport`] that replays responses from a recorded [`MaskedTrace`] while
/// asserting structural request equivalence (business segment codes, versions, canonical
/// non-credential elements, `HNSHK` security function, and `HNSHA` TAN presence) on each
/// exchange.
///
/// Callers should assert [`Self::remaining`] `== 0` after the replayed flow finishes to
/// confirm that no trailing recorded exchanges went unexecuted.
pub struct ReplayTransport {
    state: Mutex<ReplayState>,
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
            state: Mutex::new(ReplayState {
                queue: VecDeque::from(trace.exchanges),
                next_index: 0,
            }),
        })
    }

    /// Construct a [`ReplayTransport`] from a serialized `"rs-fints-trace/1"` JSON string.
    pub fn from_json(json: &str) -> Result<Self> {
        Self::new(MaskedTrace::from_json(json)?)
    }

    /// Number of recorded exchanges still waiting to be replayed.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .queue
            .len()
    }
}

impl Transport for ReplayTransport {
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            let actual_sig = extract_request_signature(fints_message).map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!("failed to parse outgoing FinTS message during replay: {err}"),
                )
            })?;
            let actual_segments: Vec<String> =
                actual_sig.segments.iter().map(|s| s.code.clone()).collect();

            let (exchange_idx, exchange) = {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let idx = guard.next_index;
                let item = guard.queue.pop_front();
                if item.is_some() {
                    guard.next_index += 1;
                }
                (idx, item)
            };

            let exchange = exchange.ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "replay trace exhausted at exchange {exchange_idx}: unexpected outgoing segments {actual_segments:?}"
                    ),
                )
            })?;

            if actual_segments != exchange.request_segments {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "replay exchange {exchange_idx} segment mismatch: expected {:?}, got {:?}",
                        exchange.request_segments, actual_segments
                    ),
                ));
            }

            if !exchange.request_b64.is_empty() {
                let expected_bytes = exchange.request_bytes().map_err(|err| {
                    TransportError::new(
                        TransportErrorKind::Base64Decode,
                        format!(
                            "failed to decode recorded request_b64 at exchange {exchange_idx}: {err}"
                        ),
                    )
                })?;
                let expected_sig = extract_request_signature(&expected_bytes).map_err(|err| {
                    TransportError::new(
                        TransportErrorKind::Other,
                        format!(
                            "failed to parse recorded request_b64 at exchange {exchange_idx}: {err}"
                        ),
                    )
                })?;
                verify_request_signature(exchange_idx, &expected_sig, &actual_sig)?;
            }

            STANDARD.decode(&exchange.response_b64).map_err(|err| {
                TransportError::new(
                    TransportErrorKind::Base64Decode,
                    format!(
                        "failed to decode recorded response_b64 at exchange {exchange_idx}: {err}"
                    ),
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
              <Cdtr><Pty><Nm>Acme &amp; Landlord GmbH</Nm></Pty><Id><PrvtId><Othr><Id>CRED-ID-77</Id></Othr></PrvtId></Id></Cdtr>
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
            "Acme",
            "Landlord GmbH",
            "&amp;",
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

    fn deg(parts: &[&str]) -> Element {
        Element::group(
            parts
                .iter()
                .map(|s| {
                    if s.is_empty() {
                        Element::Empty
                    } else {
                        Element::text(*s)
                    }
                })
                .collect(),
        )
    }

    fn wrap_inner(inner_segs: &[RawSegment]) -> Vec<u8> {
        let inner = serialize(inner_segs).unwrap();
        let outer = vec![
            RawSegment::new(
                "HNHBK",
                1,
                3,
                vec![
                    Element::text("000000000000"),
                    Element::text("300"),
                    Element::text("DLG_RAW"),
                    Element::text("1"),
                ],
            ),
            RawSegment::new("HNVSD", 999, 1, vec![Element::binary(inner)]),
            RawSegment::new("HNHBS", 99, 1, vec![Element::text("1")]),
        ];
        let mut out = serialize(&outer).unwrap();
        backpatch_hnhbk_length(&mut out).unwrap();
        out
    }

    fn unwrap_inner(raw: &[u8]) -> (Vec<RawSegment>, Vec<RawSegment>) {
        let outer = tokenize(raw).unwrap();
        let declared: usize = outer[0]
            .element(0)
            .unwrap()
            .as_text()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(declared, raw.len());
        let hnvsd = outer.iter().find(|s| s.code == "HNVSD").unwrap();
        let inner = tokenize(hnvsd.element(0).unwrap().as_binary().unwrap()).unwrap();
        (outer, inner)
    }

    #[test]
    fn masks_unknown_segments_recursively_while_preserving_allowlisted_structural_segments() {
        const ALLOWLISTED: &[&str] = &[
            "HKSYN", "HKTAB", "HKSPA", "HIBPA", "HIKOM", "HIPINS", "HITANS", "HISPAS", "HISALS",
            "HICAZS", "HIKAZS", "HITABS",
        ];

        let mut inner: Vec<RawSegment> = ALLOWLISTED
            .iter()
            .enumerate()
            .map(|(i, c)| {
                RawSegment::new(*c, (i as u16) + 2, 1, vec![Element::text(format!("S_{c}"))])
            })
            .collect();
        inner.push(
            RawSegment::new(
                "HKXZZ",
                50,
                3,
                vec![
                    Element::text("SECRET_TEXT"),
                    Element::Empty,
                    Element::binary(b"SECRET_BIN".to_vec()),
                    Element::group(vec![
                        Element::text("SECRET_G1"),
                        Element::Empty,
                        Element::binary(b"SECRET_G2".to_vec()),
                    ]),
                ],
            )
            .with_reference(7),
        );

        let mut masker = TraceMasker::new();
        let masked = mask_fints_message(&wrap_inner(&inner), &mut masker).unwrap();
        let masked_str = String::from_utf8_lossy(&masked);
        for s in ["SECRET_TEXT", "SECRET_BIN", "SECRET_G1", "SECRET_G2"] {
            assert!(!masked_str.contains(s), "leaked {s}");
        }

        let (outer, masked_inner) = unwrap_inner(&masked);
        assert_eq!(outer.last().unwrap().code, "HNHBS");
        assert_eq!(
            outer.last().unwrap().element(0).and_then(Element::as_text),
            Some("1")
        );
        for (i, c) in ALLOWLISTED.iter().enumerate() {
            assert_eq!(masked_inner[i].code, *c);
            assert_eq!(
                masked_inner[i].element(0).and_then(Element::as_text),
                Some(format!("S_{c}").as_str())
            );
        }
        let u = masked_inner.last().unwrap();
        assert_eq!(
            (u.code.as_str(), u.number, u.version, u.reference),
            ("HKXZZ", 50, 3, Some(7))
        );
        assert_eq!(
            u.elements,
            vec![
                Element::text("REDACTED"),
                Element::Empty,
                Element::binary(b"REDACTED".to_vec()),
                Element::group(vec![
                    Element::text("REDACTED"),
                    Element::Empty,
                    Element::binary(b"REDACTED".to_vec())
                ]),
            ]
        );
    }

    #[test]
    fn masks_hirmg_and_hirms_parameters_by_code_and_correlates_touchdowns() {
        let resp = wrap_inner(&[
            RawSegment::new(
                "HIRMG",
                2,
                2,
                vec![
                    deg(&[
                        "3072",
                        "",
                        "Benutzer geaendert",
                        "new_uid",
                        "new_cid",
                        "EXTRA_3072",
                    ]),
                    deg(&["3060", "2", "Warnung", "SECRET_3060"]),
                ],
            ),
            RawSegment::new(
                "HIRMS",
                3,
                2,
                vec![
                    deg(&["3040", "1", "Weitere Daten", "REAL_TD_99", "EXTRA_3040"]),
                    deg(&[
                        "3920",
                        "",
                        "Zugelassene Verfahren",
                        "921",
                        "922",
                        "BAD_SF",
                        "12345",
                    ]),
                    deg(&["9941", "", "TAN falsch", "2", "SECRET_HINT"]),
                    deg(&["0940", "4", "Bankhinweis", "SECRET_0940"]),
                ],
            ),
        ]);
        let req = wrap_inner(&[
            RawSegment::new(
                "HKCAZ",
                3,
                1,
                vec![
                    deg(&["DE89370400440532013000"]),
                    Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"),
                    Element::text("N"),
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::text("REAL_TD_99"),
                ],
            ),
            RawSegment::new(
                "HKKAZ",
                4,
                7,
                vec![
                    deg(&["DE89370400440532013000"]),
                    Element::text("N"),
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::text("REAL_TD_99"),
                ],
            ),
        ]);

        let mut masker = TraceMasker::new();
        let masked_resp = mask_fints_message(&resp, &mut masker).unwrap();
        let masked_req = mask_fints_message(&req, &mut masker).unwrap();
        let resp_str = String::from_utf8_lossy(&masked_resp);
        for s in [
            "new_uid",
            "new_cid",
            "EXTRA_3072",
            "SECRET_3060",
            "REAL_TD_99",
            "EXTRA_3040",
            "BAD_SF",
            "12345",
            "SECRET_HINT",
            "SECRET_0940",
        ] {
            assert!(!resp_str.contains(s), "leaked {s}");
        }

        let (_, ri) = unwrap_inner(&masked_resp);
        assert_eq!(
            ri[0].elements,
            vec![
                deg(&["3072", "", "REDACTED", "USER_001", "USER_002", "REDACTED"]),
                deg(&["3060", "2", "REDACTED", "REDACTED"]),
            ]
        );
        assert_eq!(
            ri[1].elements,
            vec![
                deg(&["3040", "1", "REDACTED", "TD_001", "REDACTED"]),
                deg(&["3920", "", "REDACTED", "921", "922", "REDACTED", "REDACTED"]),
                deg(&["9941", "", "REDACTED", "2", "REDACTED"]),
                deg(&["0940", "4", "REDACTED", "REDACTED"]),
            ]
        );
        let (_, qi) = unwrap_inner(&masked_req);
        assert_eq!(qi[0].element(6).and_then(Element::as_text), Some("TD_001"));
        assert_eq!(qi[1].element(5).and_then(Element::as_text), Some("TD_001"));
    }

    #[test]
    fn masks_hitan_and_hktan_fields_hhduc_variants_and_correlates_hashes_and_task_refs() {
        let mut raw_img = Vec::new();
        raw_img.extend_from_slice(&(9u16).to_be_bytes());
        raw_img.extend_from_slice(b"image/png");
        raw_img.extend_from_slice(&(11u16).to_be_bytes());
        raw_img.extend_from_slice(b"SECRET_PNG!");

        let resp = wrap_inner(&[
            RawSegment::new(
                "HITAN",
                2,
                7,
                vec![
                    Element::text("4"),
                    Element::binary(b"SECRET_HASH_99".to_vec()),
                    Element::text("SECRET_TASK_42"),
                    Element::text("Confirm 999 EUR to Bob"),
                    Element::binary(raw_img),
                    Element::Empty,
                    Element::text("My-Secret-Phone"),
                    Element::text("SECRET_HITAN_EXT"),
                ],
            ),
            RawSegment::new(
                "HITAN",
                3,
                7,
                vec![
                    Element::text("4"),
                    Element::Empty,
                    Element::text("SECRET_TASK_42"),
                    Element::text("NoChallenge"),
                    Element::binary(b"0F8105123456041234".to_vec()),
                ],
            ),
            RawSegment::new(
                "HITAN",
                4,
                7,
                vec![
                    Element::text("4"),
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::text("0F8105123456041234"),
                ],
            ),
            RawSegment::new(
                "HITAN",
                5,
                7,
                vec![
                    Element::text("4"),
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::binary(vec![0xFF, 0xFE, 0x01, 0x02, 0x03]),
                ],
            ),
        ]);
        let req = wrap_inner(&[RawSegment::new(
            "HKTAN",
            3,
            7,
            vec![
                Element::text("2"),
                Element::Empty,
                deg(&["DE89370400440532013000"]),
                Element::binary(b"SECRET_HASH_99".to_vec()),
                Element::text("SECRET_TASK_42"),
                Element::text("N"),
                Element::Empty,
                Element::text("SECRET_SMS"),
                Element::text("1"),
                Element::text("SECRET_CPARAM"),
                Element::text("My-Secret-Phone"),
                Element::text("SECRET_HKTAN_EXT"),
            ],
        )]);

        let mut masker = TraceMasker::new();
        let (_, ri) = unwrap_inner(&mask_fints_message(&resp, &mut masker).unwrap());
        let (_, qi) = unwrap_inner(&mask_fints_message(&req, &mut masker).unwrap());

        assert_eq!(
            ri[0].element(1),
            Some(&Element::binary(b"HASH_001".to_vec()))
        );
        assert_eq!(
            ri[0].element(2).and_then(Element::as_text),
            Some("TASK_001")
        );
        assert_eq!(
            ri[0].element(3).and_then(Element::as_text),
            Some("REDACTED CHALLENGE")
        );
        assert_eq!(
            decode_hhduc(ri[0].element(4).and_then(Element::as_binary).unwrap()),
            Some(TanMedia::Image {
                mime_type: "image/png".into(),
                data: b"REDACTED_IMAGE".to_vec()
            })
        );
        assert_eq!(
            ri[0].element(6).and_then(Element::as_text),
            Some("TAN_MEDIUM_001")
        );
        assert_eq!(
            ri[0].element(7).and_then(Element::as_text),
            Some("REDACTED")
        );

        assert_eq!(
            ri[1].element(3).and_then(Element::as_text),
            Some("NoChallenge")
        );
        assert_eq!(
            ri[1].element(4),
            Some(&Element::binary(b"00000000".to_vec()))
        );
        assert_eq!(ri[2].element(4), Some(&Element::text("00000000")));

        let raw_undef = ri[3].element(4).and_then(Element::as_binary).unwrap();
        assert_eq!(raw_undef, &[0x00; 4]);
        assert_eq!(decode_hhduc(raw_undef), None);
        assert_eq!(
            crate::segments::tan::decode_hitan(&ri[3])
                .unwrap()
                .challenge_hhduc,
            Some(vec![0x00; 4])
        );

        let hk = &qi[0];
        assert_eq!(hk.element(3), Some(&Element::binary(b"HASH_001".to_vec())));
        assert_eq!(hk.element(4).and_then(Element::as_text), Some("TASK_001"));
        assert_eq!(hk.element(7).and_then(Element::as_text), Some("REDACTED"));
        assert_eq!(hk.element(9).and_then(Element::as_text), Some("REDACTED"));
        assert_eq!(
            hk.element(10).and_then(Element::as_text),
            Some("TAN_MEDIUM_001")
        );
        assert_eq!(hk.element(11).and_then(Element::as_text), Some("REDACTED"));
    }

    #[test]
    fn masks_camt052_xml_allowlist_attributes_cdata_comments_pi_and_date_validation() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!-- SECRET_COMMENT --><?bank-pi secret="SECRET_PI"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:keep" data-bank="SECRET_DOC_ATTR">
  <BkToCstmrAcctRpt>
    <GrpHdr><MsgId>MSG-1</MsgId><CreDtTm>2026-03-15T09:00:00Z</CreDtTm></GrpHdr>
    <Rpt custom="SECRET_START_ATTR"><Id>RPT-1</Id><CreDtTm>2026-03-15T10:00:00Z</CreDtTm>
      <CustomEmpty secret="SECRET_EMPTY_ATTR" Ccy="EUR"/>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">4219.95</Amt><CdtDbtInd>DBIT</CdtDbtInd><RvslInd>false</RvslInd>
        <Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-03-14</Dt></BookgDt><ValDt><DtTm>2026-03-14T12:30:00</DtTm></ValDt>
        <BkTxCd><Domn><Cd>PMNT</Cd></Domn></BkTxCd><Other><Dt>2026-03-14</Dt></Other>
        <AddtlNtryInf><![CDATA[SECRET_CDATA_NOTE]]></AddtlNtryInf>
        <NtryDtls><TxDtls>
          <Refs><EndToEndId>E2E-SECRET</EndToEndId></Refs>
          <RltdPties><Cdtr><Pty><Nm>Secret Merchant</Nm><CtctDtls><EmailAdr>alice@secret.example</EmailAdr></CtctDtls></Pty></Cdtr></RltdPties>
          <RltdAgts><CdtrAgt><FinInstnId><BICFI>BYLADEM1001</BICFI><Othr><SchmeNm><Prtry>SECRET_PRTRY</Prtry></SchmeNm></Othr></FinInstnId></CdtrAgt></RltdAgts>
          <Purp><Cd>SALA</Cd></Purp><RmtInf><Ustrd><![CDATA[SECRET_CDATA_REMIT]]></Ustrd></RmtInf>
        </TxDtls></NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">55.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts>PDNG</Sts><BookgDt><Dt>2026-03-15</Dt></BookgDt>
        <NtryDtls><TxDtls><RltdAgts><DbtrAgt><FinInstnId><BIC>COBADEFFXXX</BIC></FinInstnId></DbtrAgt></RltdAgts></TxDtls></NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

        let mut masker = TraceMasker::new();
        let masked = mask_camt052_xml(xml, &mut masker).unwrap();
        let s = String::from_utf8(masked.clone()).unwrap();
        for secret in [
            "SECRET_COMMENT",
            "SECRET_PI",
            "SECRET_DOC_ATTR",
            "SECRET_START_ATTR",
            "SECRET_EMPTY_ATTR",
            "SECRET_CDATA_NOTE",
            "SECRET_CDATA_REMIT",
            "alice@secret.example",
            "SECRET_PRTRY",
            "PMNT",
            "2026-03-15T09:00:00Z",
            "BYLADEM1001",
            "COBADEFFXXX",
        ] {
            assert!(!s.contains(secret), "leaked {secret}");
        }
        assert!(s.contains(r#"xsi:schemaLocation="urn:keep""#));
        assert!(s.contains(r#"<Rpt custom="REDACTED">"#));
        assert!(s.contains(r#"<CustomEmpty secret="REDACTED" Ccy="EUR"/>"#));
        assert!(s.contains("<GrpHdr><MsgId>REF_001</MsgId><CreDtTm>REDACTED</CreDtTm></GrpHdr>"));
        assert!(s.contains("<Other><Dt>REDACTED</Dt></Other>"));
        assert!(s.contains("<CreDtTm>2026-03-15T10:00:00Z</CreDtTm>"));
        assert!(s.contains("<BICFI>BANKDEFFXXX</BICFI>") && s.contains("<BIC>BANKDEFFXXX</BIC>"));

        let txns = parse_camt052(&masked, false, BookingIdSource::CamtEntryAcctSvcrRef).unwrap();
        assert_eq!(txns.len(), 2);
        assert_eq!(txns[0].currency.as_ref().map(|c| c.as_str()), Some("EUR"));
        assert_eq!(txns[0].purpose_code.as_deref(), Some("SALA"));
        assert_eq!(
            txns[0].booking_date.map(|d| d.to_string()).as_deref(),
            Some("2026-03-14")
        );
        assert_eq!(
            txns[0].value_date.map(|d| d.to_string()).as_deref(),
            Some("2026-03-14")
        );
        assert_eq!(
            txns[0].counterparty.as_ref().and_then(|c| c.bic.as_deref()),
            Some("BANKDEFFXXX")
        );
        assert_eq!(txns[0].remittance.as_deref(), Some("REDACTED REMITTANCE"));
        assert_eq!(
            txns[1].counterparty.as_ref().and_then(|c| c.bic.as_deref()),
            Some("BANKDEFFXXX")
        );

        let bad_date = br#"<?xml version="1.0" encoding="UTF-8"?><Rpt><CreDtTm>BAD_TS</CreDtTm><BookgDt><Dt>NOT_ISO</Dt></BookgDt><ValDt><DtTm>BAD_DT</DtTm></ValDt></Rpt>"#;
        assert_eq!(
            String::from_utf8(mask_camt052_xml(bad_date, &mut masker).unwrap()).unwrap(),
            r#"<?xml version="1.0" encoding="UTF-8"?><Rpt><CreDtTm>REDACTED</CreDtTm><BookgDt><Dt>REDACTED</Dt></BookgDt><ValDt><DtTm>REDACTED</DtTm></ValDt></Rpt>"#
        );
    }

    #[test]
    fn masks_mt940_edge_cases_for_tag25_tag28c_and_tag61() {
        let mt = concat!(
            ":25:DE89370400440532013000/EUR\r\n",
            ":25:CUSTOMACCT99/EUR\r\n",
            ":25:12030000/0012345678 SECRET_TRAIL\r\n",
            ":25:CUSTOMACCT88/NOT_CCY\r\n",
            ":28C:SECRET/ABC\r\n",
            ":61:SECRETD100,00NMSCBADREF\r\n-\r\n",
        );
        let mut masker = TraceMasker::new();
        let masked = String::from_utf8(mask_mt940_bytes(mt.as_bytes(), &mut masker)).unwrap();
        for s in [
            "DE89370400440532013000",
            "CUSTOMACCT99",
            "0012345678",
            "SECRET_TRAIL",
            "CUSTOMACCT88",
            "NOT_CCY",
            "SECRET",
            "ABC",
            "BADREF",
        ] {
            assert!(!masked.contains(s), "leaked {s}");
        }
        for exp in [
            ":25:DE00000000000000000001/EUR\r\n",
            ":25:ACCT_001/EUR\r\n",
            ":25:12030000/ACCT_002\r\n",
            ":25:ACCT_003\r\n",
            ":28C:00001/001\r\n",
            ":61:260101C10,00NMSCNONREF\r\n",
        ] {
            assert!(masked.contains(exp), "missing {exp} in:\n{masked}");
        }
    }

    #[test]
    fn masks_hiupa_user_name_and_extensions() {
        let resp = wrap_inner(&[RawSegment::new(
            "HIUPA",
            5,
            4,
            vec![
                Element::text("secret_uid"),
                Element::text("19"),
                Element::text("0"),
                Element::text("Alice Secret Customer"),
                Element::text("BANK_CUSTOM_EXT_1"),
                Element::group(vec![
                    Element::text("BANK_CUSTOM_EXT_2"),
                    Element::text("BANK_CUSTOM_EXT_3"),
                ]),
            ],
        )]);

        let mut masker = TraceMasker::new();
        let masked = mask_fints_message(&resp, &mut masker).unwrap();
        let masked_str = String::from_utf8_lossy(&masked);
        for secret in [
            "secret_uid",
            "Alice Secret Customer",
            "BANK_CUSTOM_EXT_1",
            "BANK_CUSTOM_EXT_2",
            "BANK_CUSTOM_EXT_3",
        ] {
            assert!(!masked_str.contains(secret), "leaked {secret}");
        }

        let (_, inner) = unwrap_inner(&masked);
        assert_eq!(
            inner[0].element(0).and_then(Element::as_text),
            Some("USER_001")
        );
        assert_eq!(inner[0].element(1).and_then(Element::as_text), Some("19"));
        assert_eq!(inner[0].element(2).and_then(Element::as_text), Some("0"));
        assert_eq!(
            inner[0].element(3).and_then(Element::as_text),
            Some("NAME_001")
        );
        assert_eq!(
            inner[0].element(4).and_then(Element::as_text),
            Some("REDACTED")
        );
        assert_eq!(
            inner[0].element(5),
            Some(&Element::group(vec![
                Element::text("REDACTED"),
                Element::text("REDACTED"),
            ]))
        );
    }

    #[test]
    fn masks_hitab_v4_and_v5_and_correlates_tan_medium_with_hktan() {
        // HITAB:4 (no Sicherheitsfunktion): name at [12], card at [2], KtvV3 acct at [5],
        // TAN list at [11], mobiles at [13]/[14], SMS IBAN at [15], SMS acct at [17].
        let hitab4 = RawSegment::new(
            "HITAB",
            57,
            4,
            vec![
                Element::text("0"),
                deg(&[
                    "G",
                    "1",
                    "CARD_V4",
                    "01",
                    "02",
                    "11223344",
                    "EUR",
                    "280",
                    "10077777",
                    "20240101",
                    "20281231",
                    "LIST_V4",
                    "BestSign-Phone-1",
                    "+49***1111",
                    "+491701111111",
                    "DE89370400440532013000",
                    "COBADEFFXXX",
                    "0532013000",
                ]),
                deg(&[
                    "G",
                    "1",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "BestSign-Phone-2",
                ]),
            ],
        );
        // HITAB:5 (Sicherheitsfunktion at [2]): all subsequent indices shift by +1.
        let hitab5 = RawSegment::new(
            "HITAB",
            58,
            5,
            vec![
                Element::text("0"),
                deg(&[
                    "M",
                    "1",
                    "921",
                    "CARD_V5",
                    "01",
                    "02",
                    "55667788",
                    "EUR",
                    "280",
                    "12030000",
                    "20240101",
                    "20281231",
                    "LIST_V5",
                    "iPhone-Push-V5",
                    "+49***2222",
                    "+491702222222",
                    "DE44500105175407324931",
                    "INGDDEFFXXX",
                    "5407324931",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "",
                    "EXTRA_TRAILING_SECRET",
                ]),
            ],
        );
        let hktan = RawSegment::new(
            "HKTAN",
            5,
            7,
            vec![
                Element::text("4"),
                Element::text("HKIDN"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::text("BestSign-Phone-1"),
            ],
        );

        let mut masker = TraceMasker::new();
        let masked_resp = mask_fints_message(&wrap_inner(&[hitab4, hitab5]), &mut masker).unwrap();
        let masked_req = mask_fints_message(&wrap_inner(&[hktan]), &mut masker).unwrap();

        let resp_str = String::from_utf8_lossy(&masked_resp);
        for secret in [
            "CARD_V4",
            "11223344",
            "LIST_V4",
            "BestSign-Phone-1",
            "BestSign-Phone-2",
            "+49***1111",
            "+491701111111",
            "DE89370400440532013000",
            "0532013000",
            "CARD_V5",
            "55667788",
            "LIST_V5",
            "iPhone-Push-V5",
            "+49***2222",
            "+491702222222",
            "DE44500105175407324931",
            "5407324931",
            "EXTRA_TRAILING_SECRET",
        ] {
            assert!(!resp_str.contains(secret), "leaked {secret}");
        }

        let (_, ri) = unwrap_inner(&masked_resp);
        let (_, qi) = unwrap_inner(&masked_req);

        // Decoded masked HITAB:4 preserves both media with TAN_MEDIUM_* names matching HKTAN.
        let decoded4 = crate::segments::tan::decode_hitab(&ri[0]).unwrap();
        assert_eq!(decoded4.media.len(), 2);
        assert_eq!(decoded4.media[0].name, "TAN_MEDIUM_001");
        assert_eq!(
            decoded4.media[0].mobile_masked.as_deref(),
            Some("+49***0000")
        );
        assert_eq!(decoded4.media[1].name, "TAN_MEDIUM_002");
        assert_eq!(
            qi[0].element(10).and_then(Element::as_text),
            Some("TAN_MEDIUM_001")
        );

        // Decoded masked HITAB:5 preserves security function and masked TAN medium name.
        let decoded5 = crate::segments::tan::decode_hitab(&ri[1]).unwrap();
        assert_eq!(decoded5.media.len(), 1);
        assert_eq!(decoded5.media[0].name, "TAN_MEDIUM_003");
        assert_eq!(
            decoded5.media[0]
                .security_function
                .as_ref()
                .map(SecurityFunction::as_str),
            Some("921")
        );
        assert_eq!(
            decoded5.media[0].mobile_masked.as_deref(),
            Some("+49***0000")
        );
    }
}
