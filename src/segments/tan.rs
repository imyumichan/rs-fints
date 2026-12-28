//! FinTS 3.0 two-step TAN and TAN-media segment codecs
//! (`HKTAN:6/7`, `HITAN:6/7`, `HKTAB:4/5`, `HITAB:4/5`) and `HHD_UC` challenge decoder.

use jiff::civil::{Date, DateTime};
use serde::{Deserialize, Serialize};

use crate::segments::{CodecError, deg_components, opt_str, req_str, req_u16};
use crate::types::SecurityFunction;
use crate::wire::encoding::decode_iso8859_1_as_bank_text;
use crate::wire::{Element, RawSegment};

/// Two-step TAN process variant (`TAN-Prozess`) sent in `HKTAN` DE 1 and echoed in `HITAN` DE 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TanProcess {
    /// Process `4`: initiate two-step order / Strong Customer Authentication.
    Process4,
    /// Process `2`: submit a typed TAN or poll status (`HKTAN:6`).
    Process2,
    /// Process `S`: decoupled status poll (valid for `HKTAN:7` only).
    ProcessS,
}

impl TanProcess {
    /// FinTS wire representation (`"4"`, `"2"`, or `"S"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Process4 => "4",
            Self::Process2 => "2",
            Self::ProcessS => "S",
        }
    }

    /// Parse a FinTS wire `TAN-Prozess` value.
    #[must_use]
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "4" => Some(Self::Process4),
            "2" => Some(Self::Process2),
            "S" => Some(Self::ProcessS),
            _ => None,
        }
    }
}

/// Outgoing `HKTAN:6` or `HKTAN:7` two-step TAN control segment builder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HktanRequest {
    /// Negotiated `HKTAN` segment version (`6` or `7`).
    pub version: u16,
    /// TAN process variant (`4`, `2`, or `S`).
    pub tan_process: TanProcess,
    /// Order segment code (DE 2), e.g. `"HKIDN"`, `"HKTAB"`, `"HKSAL"`, `"HKCAZ"`, `"HKKAZ"`, `"HKSPA"`.
    pub order_code: Option<String>,
    /// Optional international account connection `KTI` DEG (DE 3).
    pub account_kti: Option<Element>,
    /// Optional binary order hash (DE 4).
    pub order_hash: Option<Vec<u8>>,
    /// Bank-assigned task reference (`Auftragsreferenz`, DE 5).
    pub task_reference: Option<String>,
    /// Whether another TAN follows (`Weitere TAN folgt`, DE 6).
    pub further_tan_follows: Option<bool>,
    /// Request cancellation of the pending TAN order (`Auftrag stornieren`, DE 7).
    pub cancel_order: Option<bool>,
    /// Selected TAN medium designation (`Bezeichnung des TAN-Mediums`, DE 11).
    pub tan_medium_name: Option<String>,
}

impl HktanRequest {
    /// Build a process `4` (`HKTAN`) initiation request for `order_code`.
    #[must_use]
    pub fn process_4(
        version: u16,
        order_code: impl Into<String>,
        tan_medium_name: Option<String>,
    ) -> Self {
        Self {
            version,
            tan_process: TanProcess::Process4,
            order_code: Some(order_code.into()),
            account_kti: None,
            order_hash: None,
            task_reference: None,
            further_tan_follows: None,
            cancel_order: None,
            tan_medium_name,
        }
    }

    /// Build a process `2` (`HKTAN`) TAN submission or v6 status poll for `task_reference`.
    #[must_use]
    pub fn process_2(version: u16, task_reference: impl Into<String>) -> Self {
        Self {
            version,
            tan_process: TanProcess::Process2,
            order_code: None,
            account_kti: None,
            order_hash: None,
            task_reference: Some(task_reference.into()),
            further_tan_follows: Some(false),
            cancel_order: None,
            tan_medium_name: None,
        }
    }

    /// Build a process `S` (`HKTAN:7`) decoupled status poll for `task_reference`.
    #[must_use]
    pub fn process_s(version: u16, task_reference: impl Into<String>) -> Self {
        Self {
            version,
            tan_process: TanProcess::ProcessS,
            order_code: None,
            account_kti: None,
            order_hash: None,
            task_reference: Some(task_reference.into()),
            further_tan_follows: Some(false),
            cancel_order: None,
            tan_medium_name: None,
        }
    }

    /// Build a cancellation `HKTAN` (`DE 7 = J`) for an active `task_reference`.
    #[must_use]
    pub fn cancel(version: u16, task_reference: impl Into<String>) -> Self {
        Self {
            version,
            tan_process: TanProcess::Process2,
            order_code: None,
            account_kti: None,
            order_hash: None,
            task_reference: Some(task_reference.into()),
            further_tan_follows: None,
            cancel_order: Some(true),
            tan_medium_name: None,
        }
    }

    /// Encode this request as a FinTS 3.0 [`RawSegment`] (`HKTAN:0:<version>`).
    ///
    /// Trailing empty data elements are trimmed automatically during wire serialization
    /// per FinTS 3.0 Formals H.1.5.
    pub fn encode(&self) -> Result<RawSegment, CodecError> {
        if self.version != 6 && self.version != 7 {
            return Err(CodecError::UnsupportedVersion {
                segment: "HKTAN".into(),
                version: self.version,
            });
        }

        if self.tan_process == TanProcess::ProcessS && self.version < 7 {
            return Err(CodecError::InvalidField {
                segment: "HKTAN".into(),
                field: "tan_process",
                value: "S requires HKTAN:7".into(),
            });
        }

        let requires_task_ref = matches!(
            self.tan_process,
            TanProcess::Process2 | TanProcess::ProcessS
        ) || self.cancel_order == Some(true);
        if requires_task_ref
            && self
                .task_reference
                .as_deref()
                .is_none_or(|r| r.trim().is_empty())
        {
            return Err(CodecError::MissingField {
                segment: "HKTAN".into(),
                field: "task_reference",
            });
        }

        let opt_text = |opt: &Option<String>| -> Element {
            opt.as_deref()
                .filter(|s| !s.is_empty())
                .map_or(Element::Empty, Element::text)
        };
        let opt_jn = |opt: Option<bool>| -> Element {
            match opt {
                Some(true) => Element::text("J"),
                Some(false) => Element::text("N"),
                None => Element::Empty,
            }
        };

        let elements = vec![
            // DE 1: TAN-Prozess
            Element::text(self.tan_process.as_str()),
            // DE 2: Segmentkennung (order_code)
            opt_text(&self.order_code),
            // DE 3: Kontoverbindung international Auftraggeber (KTI)
            self.account_kti.clone().unwrap_or(Element::Empty),
            // DE 4: Auftrags-Hashwert
            self.order_hash
                .as_ref()
                .map_or(Element::Empty, |b| Element::binary(b.clone())),
            // DE 5: Auftragsreferenz
            opt_text(&self.task_reference),
            // DE 6: Weitere TAN folgt
            opt_jn(self.further_tan_follows),
            // DE 7: Auftrag stornieren
            opt_jn(self.cancel_order),
            // DE 8: SMS-Abbuchungskonto
            Element::Empty,
            // DE 9: Challenge-Klasse
            Element::Empty,
            // DE 10: Challenge-Klasse-Parameter
            Element::Empty,
            // DE 11: Bezeichnung des TAN-Mediums
            opt_text(&self.tan_medium_name),
        ];

        Ok(RawSegment::new("HKTAN", 0, self.version, elements))
    }
}

/// Decoded `HITAN:6` or `HITAN:7` bank TAN response segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitanResponse {
    /// Segment version (`6` or `7`).
    pub version: u16,
    /// Echoed TAN process variant (`4`, `2`, or `S`).
    pub tan_process: TanProcess,
    /// Optional binary order hash (DE 2).
    pub order_hash: Option<Vec<u8>>,
    /// Bank-assigned task reference (DE 3; required on `0030`/`3955`, optional on completion).
    pub task_reference: Option<String>,
    /// Human-readable challenge text (DE 4), with literal `"nochallenge"` placeholders stripped.
    pub challenge_text: Option<String>,
    /// Raw `HHD_UC` challenge payload bytes (DE 5), if supplied.
    pub challenge_hhduc: Option<Vec<u8>>,
    /// Optional challenge validity deadline (DE 6: `YYYYMMDD:HHMMSS`).
    pub valid_until: Option<DateTime>,
    /// Optional TAN medium name echoed by the bank (DE 7).
    pub tan_medium_name: Option<String>,
}

/// Decode a `HITAN:6` or `HITAN:7` segment.
pub fn decode_hitan(seg: &RawSegment) -> Result<HitanResponse, CodecError> {
    if seg.code != "HITAN" {
        return Err(CodecError::UnexpectedSegment {
            expected: "HITAN",
            found: seg.code.clone(),
        });
    }
    if seg.version != 6 && seg.version != 7 {
        return Err(CodecError::UnsupportedVersion {
            segment: seg.code.clone(),
            version: seg.version,
        });
    }

    let raw_proc = req_str(&seg.elements, 0, "HITAN", "tan_process")?;
    let tan_process = TanProcess::from_wire(raw_proc).ok_or_else(|| CodecError::InvalidField {
        segment: "HITAN".into(),
        field: "tan_process",
        value: raw_proc.to_owned(),
    })?;

    let order_hash = seg.element(1).and_then(|e| match e {
        Element::Binary(b) if !b.is_empty() => Some(b.clone()),
        _ => None,
    });

    let task_reference = opt_str(&seg.elements, 2).map(str::to_owned);

    let challenge_text = opt_str(&seg.elements, 3)
        .map(decode_iso8859_1_as_bank_text)
        .filter(|s| !s.trim().eq_ignore_ascii_case("nochallenge"));

    let challenge_hhduc = seg.element(4).and_then(|e| match e {
        Element::Binary(b) if !b.is_empty() => Some(b.clone()),
        Element::Text(s) if !s.is_empty() => Some(s.as_bytes().to_vec()),
        _ => None,
    });

    let valid_until = match seg.element(5) {
        None | Some(Element::Empty) => None,
        Some(elem) => {
            let comps = deg_components(elem);
            if comps.is_empty() {
                None
            } else {
                Some(parse_fints_datetime(comps)?)
            }
        }
    };

    let tan_medium_name = opt_str(&seg.elements, 6).map(decode_iso8859_1_as_bank_text);

    Ok(HitanResponse {
        version: seg.version,
        tan_process,
        order_hash,
        task_reference,
        challenge_text,
        challenge_hhduc,
        valid_until,
        tan_medium_name,
    })
}

/// Decoded visual or optical TAN challenge payload extracted from `HITAN` `HHD_UC` bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TanMedia {
    /// Matrix code / photoTAN / QR image (`mime_type` such as `"image/png"` plus raw image bytes).
    Image {
        /// IANA MIME type advertised in the `HHD_UC` header (e.g., `"image/png"`).
        mime_type: String,
        /// Raw image bytes.
        data: Vec<u8>,
    },
    /// Optical chipTAN flicker code (printable ASCII hex string).
    Flicker(String),
}

/// Decode a FinTS `HHD_UC` binary challenge payload into [`TanMedia::Image`] or [`TanMedia::Flicker`].
///
/// Format detection:
/// 1. Matrix / photoTAN format: `[mime_len: u16 BE][mime_bytes][data_len: u16 BE][image_bytes]`
///    where `mime_bytes` is non-empty printable ASCII containing `'/'` and both lengths fit
///    within `bytes`.
/// 2. Fallback flicker format: non-empty printable ASCII (`0x20..=0x7E`, allowing surrounding
///    ASCII whitespace), returned trimmed as [`TanMedia::Flicker`].
/// 3. Otherwise returns `None` (callers retain access to the raw bytes via `TanChallenge::raw_hhduc`).
#[must_use]
pub fn decode_hhduc(bytes: &[u8]) -> Option<TanMedia> {
    if bytes.is_empty() {
        return None;
    }

    if let Some(image) = try_decode_matrix_image(bytes) {
        return Some(image);
    }

    let trimmed = trim_ascii_whitespace(bytes);
    if !trimmed.is_empty() && trimmed.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        let s = std::str::from_utf8(trimmed).ok()?;
        return Some(TanMedia::Flicker(s.to_owned()));
    }

    None
}

fn try_decode_matrix_image(bytes: &[u8]) -> Option<TanMedia> {
    if bytes.len() < 4 {
        return None;
    }

    let mime_len = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    if mime_len == 0 {
        return None;
    }

    let mime_end = 2usize.checked_add(mime_len)?;
    let data_len_end = mime_end.checked_add(2)?;
    if data_len_end > bytes.len() {
        return None;
    }

    let mime_bytes = &bytes[2..mime_end];
    if !mime_bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) || !mime_bytes.contains(&b'/') {
        return None;
    }

    let data_len = usize::from(u16::from_be_bytes([bytes[mime_end], bytes[mime_end + 1]]));
    if data_len == 0 {
        return None;
    }

    let data_end = data_len_end.checked_add(data_len)?;
    if data_end > bytes.len() {
        return None;
    }

    let mime_type = std::str::from_utf8(mime_bytes).ok()?.to_owned();
    let data = bytes[data_len_end..data_end].to_vec();
    Some(TanMedia::Image { mime_type, data })
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}

/// Outgoing `HKTAB:4` or `HKTAB:5` request to query the user's registered TAN media.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HktabRequest {
    /// Negotiated `HKTAB` segment version (`4` or `5`).
    pub version: u16,
    /// TAN media list type (`0` = all, `1` = active, `2` = available).
    pub list_type: u8,
    /// TAN media class (`"A"` = all media classes).
    pub media_class: String,
}

impl HktabRequest {
    /// Build a standard `HKTAB` request querying all media (`type = 0`, `class = "A"`).
    #[must_use]
    pub fn all(version: u16) -> Self {
        Self {
            version,
            list_type: 0,
            media_class: "A".to_owned(),
        }
    }

    /// Encode as `HKTAB:0:<version>+<list_type>+<media_class>'`.
    pub fn encode(&self) -> Result<RawSegment, CodecError> {
        if self.version != 4 && self.version != 5 {
            return Err(CodecError::UnsupportedVersion {
                segment: "HKTAB".into(),
                version: self.version,
            });
        }
        Ok(RawSegment::new(
            "HKTAB",
            0,
            self.version,
            vec![
                Element::text(self.list_type.to_string()),
                Element::text(self.media_class.as_str()),
            ],
        ))
    }
}

/// Active or available TAN medium (e.g., pushTAN device or chipTAN card) returned by `HITAB`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanMedium {
    /// Bank-assigned TAN medium designation (`Bezeichnung des TAN-Mediums`:
    /// DEG `[12]` in `HITAB:4`, DEG `[13]` in `HITAB:5`).
    pub name: String,
    /// Optional TAN medium class (DEG `[0]`, e.g., `"A"`, `"B"`, `"G"`, `"M"`, `"L"`, `"S"`).
    pub class: Option<String>,
    /// Optional status code (DEG `[1]`: `1` = active, `2` = available, `0` = used).
    pub status: Option<u8>,
    /// Optional associated security function (DEG `[2]` in `HITAB:5`; absent in `HITAB:4`).
    pub security_function: Option<SecurityFunction>,
    /// Optional start of validity (`YYYYMMDD`: DEG `[9]` in `HITAB:4`, DEG `[10]` in `HITAB:5`).
    pub valid_from: Option<Date>,
    /// Optional end of validity (`YYYYMMDD`: DEG `[10]` in `HITAB:4`, DEG `[11]` in `HITAB:5`).
    pub valid_to: Option<Date>,
    /// Optional masked mobile phone number (DEG `[13]` in `HITAB:4`, DEG `[14]` in `HITAB:5`).
    pub mobile_masked: Option<String>,
}

/// Decoded `HITAB:4` or `HITAB:5` TAN media list response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitabResponse {
    /// Segment version (`4` or `5`).
    pub version: u16,
    /// TAN usage option advertised in DE 1.
    pub usage_option: u16,
    /// Registered TAN media decoded from DE 2..N.
    pub media: Vec<TanMedium>,
}

/// Decode a `HITAB:4` or `HITAB:5` segment.
///
/// Per DK FinTS 3.0 Security PIN/TAN (`TAN-Medium-Liste`), `HITAB:5` inserts
/// `Sicherheitsfunktion, kodiert` at DEG `[2]` (shifting all subsequent fields by `+1`
/// compared to `HITAB:4`), and `Kontoverbindung Auftraggeber` (`KtvV3`, 4 flattened
/// components) precedes `Gültig ab`, `Gültig bis`, `TAN-Listennummer`, and
/// `Bezeichnung des TAN-Mediums`.
pub fn decode_hitab(seg: &RawSegment) -> Result<HitabResponse, CodecError> {
    if seg.code != "HITAB" {
        return Err(CodecError::UnexpectedSegment {
            expected: "HITAB",
            found: seg.code.clone(),
        });
    }
    if seg.version != 4 && seg.version != 5 {
        return Err(CodecError::UnsupportedVersion {
            segment: seg.code.clone(),
            version: seg.version,
        });
    }

    let usage_option = req_u16(&seg.elements, 0, "HITAB", "usage_option")?;
    let offset = usize::from(seg.version >= 5);
    let mut media = Vec::new();

    for elem in seg.elements.iter().skip(1) {
        let comps = deg_components(elem);
        if comps.is_empty() {
            continue;
        }
        let Some(raw_name) = opt_str(comps, 12 + offset) else {
            continue;
        };
        let name = decode_iso8859_1_as_bank_text(raw_name);
        let class = opt_str(comps, 0).map(str::to_owned);
        let status = match opt_str(comps, 1) {
            None => None,
            Some(raw) => Some(raw.parse::<u8>().map_err(|_| CodecError::InvalidField {
                segment: "HITAB".into(),
                field: "status",
                value: raw.to_owned(),
            })?),
        };
        let security_function = if seg.version >= 5 {
            opt_str(comps, 2).and_then(|s| SecurityFunction::new(s).ok())
        } else {
            None
        };
        let valid_from = opt_str(comps, 9 + offset).and_then(parse_fints_date_opt);
        let valid_to = opt_str(comps, 10 + offset).and_then(parse_fints_date_opt);
        let mobile_masked = opt_str(comps, 13 + offset).map(decode_iso8859_1_as_bank_text);

        media.push(TanMedium {
            name,
            class,
            status,
            security_function,
            valid_from,
            valid_to,
            mobile_masked,
        });
    }

    Ok(HitabResponse {
        version: seg.version,
        usage_option,
        media,
    })
}

fn parse_fints_date_opt(raw: &str) -> Option<Date> {
    if raw.len() != 8 || raw == "00000000" || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i16 = raw[0..4].parse().ok()?;
    let month: i8 = raw[4..6].parse().ok()?;
    let day: i8 = raw[6..8].parse().ok()?;
    Date::new(year, month, day).ok()
}

fn parse_fints_datetime(comps: &[Element]) -> Result<DateTime, CodecError> {
    let date_raw = req_str(comps, 0, "HITAN", "valid_until.date")?;
    let time_raw = req_str(comps, 1, "HITAN", "valid_until.time")?;

    let date = parse_fints_date_opt(date_raw).ok_or_else(|| CodecError::InvalidField {
        segment: "HITAN".into(),
        field: "valid_until.date",
        value: date_raw.to_owned(),
    })?;

    if time_raw.len() != 6 || !time_raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CodecError::InvalidField {
            segment: "HITAN".into(),
            field: "valid_until.time",
            value: time_raw.to_owned(),
        });
    }
    let hour: i8 = time_raw[0..2]
        .parse()
        .map_err(|_| CodecError::InvalidField {
            segment: "HITAN".into(),
            field: "valid_until.time",
            value: time_raw.to_owned(),
        })?;
    let minute: i8 = time_raw[2..4]
        .parse()
        .map_err(|_| CodecError::InvalidField {
            segment: "HITAN".into(),
            field: "valid_until.time",
            value: time_raw.to_owned(),
        })?;
    let second: i8 = time_raw[4..6]
        .parse()
        .map_err(|_| CodecError::InvalidField {
            segment: "HITAN".into(),
            field: "valid_until.time",
            value: time_raw.to_owned(),
        })?;

    DateTime::new(
        date.year(),
        date.month(),
        date.day(),
        hour,
        minute,
        second,
        0,
    )
    .map_err(|_| CodecError::InvalidField {
        segment: "HITAN".into(),
        field: "valid_until",
        value: format!("{date_raw}:{time_raw}"),
    })
}

#[cfg(test)]
mod tests;
