//! FinTS 3.0 PIN/TAN message envelope (`HNHBK`, `HNVSK`, `HNVSD`, `HNSHK`, `HNSHA`, `HNHBS`).

use jiff::Timestamp;
use jiff::tz::TimeZone;
use rand::Rng;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{FinTSError, Result};
use crate::secret::{Pin, Tan};
use crate::types::{Blz, SecurityFunction, SystemId, UserId};
use crate::wire::{Element, RawSegment, serialize_segment_into, serialize_zeroizing, tokenize};

const HBCI_VERSION: &str = "300";
const COUNTRY_CODE_DE: &str = "280";
const HNHBK_PLACEHOLDER_PREFIX: &[u8] = b"HNHBK:1:3+000000000000";

/// Parameters controlling PIN/TAN envelope framing for an outgoing message.
#[derive(Debug, Clone)]
pub struct EnvelopeConfig {
    /// 8-digit German Bankleitzahl.
    pub blz: Blz,
    /// Online-banking user ID (`Benutzerkennung`).
    pub user_id: UserId,
    /// Bank-assigned system ID (or `"0"` before synchronisation).
    pub system_id: SystemId,
    /// Active FinTS dialog ID (`"0"` on dialog initialization).
    pub dialog_id: String,
    /// 1-based message sequence number within the dialog.
    pub message_number: u32,
    /// Selected PIN/TAN security function (`"999"` for one-step, `"9xx"` for two-step).
    pub security_function: SecurityFunction,
    /// Random security control reference matched between `HNSHK` and `HNSHA`.
    pub control_ref: String,
    /// Wall-clock timestamp stamped into `HNSHK` and `HNVSK`.
    pub timestamp: Timestamp,
}

/// Generate a random 14-digit ASCII security control reference for `HNSHK`/`HNSHA`.
#[must_use]
pub fn generate_control_ref() -> String {
    let mut rng = rand::rng();
    let n: u64 = rng.random_range(10_000_000_000_000..100_000_000_000_000);
    n.to_string()
}

/// Format a [`Timestamp`] into FinTS `(YYYYMMDD, HHMMSS)` using German local time (UTC fallback).
fn format_fints_datetime(ts: Timestamp) -> (String, String) {
    let tz = TimeZone::get("Europe/Berlin").unwrap_or(TimeZone::UTC);
    let zoned = ts.to_zoned(tz);
    let date = format!("{:04}{:02}{:02}", zoned.year(), zoned.month(), zoned.day());
    let time = format!(
        "{:02}{:02}{:02}",
        zoned.hour(),
        zoned.minute(),
        zoned.second()
    );
    (date, time)
}

/// Wrap business segments in a complete FinTS 3.0 PIN/TAN envelope.
///
/// Segment numbering follows FinTS 3.0 PIN/TAN rules strictly:
/// - `HNHBK:1:3` (outer header with 12-digit zero-padded exact byte length)
/// - `HNVSK:998:3` (outer encryption header)
/// - `HNVSD:999:1` (outer encrypted container holding inner segments):
///   - `HNSHK:2:4` (signature header; `PIN:1` for `999`, `PIN:2` for two-step `9xx`)
///   - `business_segments` renumbered `3..=K`
///   - `HNSHA:<K+1>:2` (`<pin>` with no trailing `:` when `tan` is `None`, else `<pin>:<tan>`)
/// - `HNHBS:<K+2>:1` (outer trailer; segment number equals `last_inner_seg_num + 1`)
///
/// Both the inner plaintext buffer and returned outer buffer are wrapped in `Zeroizing`
/// so PIN/TAN bytes are wiped on drop.
pub fn wrap_pin_tan(
    config: &EnvelopeConfig,
    business_segments: &[RawSegment],
    pin: &Pin,
    tan: Option<&Tan>,
) -> Result<Zeroizing<Vec<u8>>> {
    let (date, time) = format_fints_datetime(config.timestamp);
    let profile_ver = if config.security_function.is_pin_only() {
        "1"
    } else {
        "2"
    };

    // Build inner segments: HNSHK:2:4, business segments 3..=K, HNSHA:<K+1>:2
    let mut inner_segments = Vec::with_capacity(business_segments.len() + 2);

    let hnshk = RawSegment::new(
        "HNSHK",
        2,
        4,
        vec![
            Element::group(vec![Element::text("PIN"), Element::text(profile_ver)]),
            Element::text(config.security_function.as_str()),
            Element::text(config.control_ref.as_str()),
            Element::text("1"),
            Element::text("1"),
            Element::group(vec![
                Element::text("1"),
                Element::Empty,
                Element::text(config.system_id.as_str()),
            ]),
            Element::text("1"),
            Element::group(vec![
                Element::text("1"),
                Element::text(date.as_str()),
                Element::text(time.as_str()),
            ]),
            Element::group(vec![
                Element::text("1"),
                Element::text("999"),
                Element::text("1"),
            ]),
            Element::group(vec![
                Element::text("6"),
                Element::text("10"),
                Element::text("16"),
            ]),
            Element::group(vec![
                Element::text(COUNTRY_CODE_DE),
                Element::text(config.blz.as_str()),
                Element::text(config.user_id.as_str()),
                Element::text("S"),
                Element::text("0"),
                Element::text("0"),
            ]),
        ],
    );
    inner_segments.push(hnshk);

    let mut next_seg_num: u16 = 3;
    for seg in business_segments {
        let mut numbered = seg.clone();
        numbered.number = next_seg_num;
        inner_segments.push(numbered);
        next_seg_num = next_seg_num
            .checked_add(1)
            .ok_or_else(|| FinTSError::InvalidConfig("segment count overflow".into()))?;
    }

    let hnsha_num = next_seg_num;
    let hnhbs_num = hnsha_num
        .checked_add(1)
        .ok_or_else(|| FinTSError::InvalidConfig("segment count overflow".into()))?;
    let sig_elem = match tan {
        None => Element::text(pin.expose()),
        Some(t) => Element::group(vec![Element::text(pin.expose()), Element::text(t.expose())]),
    };
    let hnsha = RawSegment::new(
        "HNSHA",
        hnsha_num,
        2,
        vec![
            Element::text(config.control_ref.as_str()),
            Element::Empty,
            sig_elem,
        ],
    );
    inner_segments.push(hnsha);

    let inner_result = serialize_zeroizing(&inner_segments);
    if let Some(hnsha_seg) = inner_segments.last_mut() {
        zeroize_segment_elements(hnsha_seg);
    }
    drop(inner_segments);
    let inner_bytes = inner_result?;

    // Build outer segments: HNHBK:1:3, HNVSK:998:3, HNVSD:999:1, HNHBS:<hnsha_num+1>:1
    let msg_num_str = config.message_number.to_string();

    let hnhbk = RawSegment::new(
        "HNHBK",
        1,
        3,
        vec![
            Element::text("000000000000"),
            Element::text(HBCI_VERSION),
            Element::text(config.dialog_id.as_str()),
            Element::text(msg_num_str.as_str()),
        ],
    );

    let hnvsk = RawSegment::new(
        "HNVSK",
        998,
        3,
        vec![
            Element::group(vec![Element::text("PIN"), Element::text(profile_ver)]),
            Element::text("998"),
            Element::text("1"),
            Element::group(vec![
                Element::text("1"),
                Element::Empty,
                Element::text(config.system_id.as_str()),
            ]),
            Element::group(vec![
                Element::text("1"),
                Element::text(date),
                Element::text(time),
            ]),
            Element::group(vec![
                Element::text("2"),
                Element::text("2"),
                Element::text("13"),
                Element::binary(vec![0u8; 8]),
                Element::text("5"),
                Element::text("1"),
            ]),
            Element::group(vec![
                Element::text(COUNTRY_CODE_DE),
                Element::text(config.blz.as_str()),
                Element::text(config.user_id.as_str()),
                Element::text("V"),
                Element::text("0"),
                Element::text("0"),
            ]),
            Element::text("0"),
        ],
    );

    let hnhbs = RawSegment::new("HNHBS", hnhbs_num, 1, vec![Element::text(msg_num_str)]);

    let mut outer = Zeroizing::new(Vec::with_capacity(inner_bytes.len() + 256));
    serialize_segment_into(&hnhbk, &mut outer)?;
    serialize_segment_into(&hnvsk, &mut outer)?;
    outer.extend_from_slice(b"HNVSD:999:1+@");
    outer.extend_from_slice(inner_bytes.len().to_string().as_bytes());
    outer.push(b'@');
    outer.extend_from_slice(&inner_bytes);
    outer.push(b'\'');
    serialize_segment_into(&hnhbs, &mut outer)?;

    backpatch_hnhbk_length(&mut outer)?;
    Ok(outer)
}

fn zeroize_element(elem: &mut Element) {
    match elem {
        Element::Empty => {}
        Element::Text(s) => s.zeroize(),
        Element::Binary(b) => b.zeroize(),
        Element::Group(items) => {
            for item in items {
                zeroize_element(item);
            }
        }
    }
}

fn zeroize_segment_elements(seg: &mut RawSegment) {
    for elem in &mut seg.elements {
        zeroize_element(elem);
    }
}

fn backpatch_hnhbk_length(outer: &mut [u8]) -> Result<()> {
    if outer.len() < HNHBK_PLACEHOLDER_PREFIX.len()
        || &outer[..HNHBK_PLACEHOLDER_PREFIX.len()] != HNHBK_PLACEHOLDER_PREFIX
    {
        return Err(FinTSError::InvalidState(
            "missing HNHBK length placeholder during envelope assembly".into(),
        ));
    }

    let len_str = format!("{:012}", outer.len());
    if len_str.len() != 12 {
        return Err(FinTSError::InvalidConfig(
            "outgoing FinTS message exceeds 12-digit HNHBK length field".into(),
        ));
    }

    outer[10..22].copy_from_slice(len_str.as_bytes());
    Ok(())
}

/// Decoded outer envelope metadata and inner segments from a bank FinTS response.
#[derive(Debug, Clone)]
pub struct UnwrappedMessage {
    /// Dialog ID reported by the bank in `HNHBK` DE 3.
    pub dialog_id: String,
    /// Message sequence number reported by the bank in `HNHBK` DE 4.
    pub message_number: u32,
    /// Inner FinTS segments unpacked from `HNVSD`.
    pub segments: Vec<RawSegment>,
    /// Message byte length declared by the bank in `HNHBK` DE 1.
    pub declared_length: usize,
    /// Actual byte length of the raw response buffer.
    pub actual_length: usize,
}

/// Unwrap an incoming FinTS 3.0 PIN/TAN response message.
///
/// Fails closed if `HNHBK` or `HNVSD` is missing or unreadable. Logs a warning
/// without aborting when the bank's declared `HNHBK` byte length differs from
/// `raw_bytes.len()`.
pub fn unwrap_pin_tan(raw_bytes: &[u8]) -> Result<UnwrappedMessage> {
    unwrap_pin_tan_with_inner_transform(raw_bytes, |inner| inner.to_vec())
}

/// Unwrap an incoming FinTS 3.0 PIN/TAN response while applying a Stage-2 transform
/// to the raw `HNVSD` payload bytes prior to inner tokenization.
pub fn unwrap_pin_tan_with_inner_transform<F>(
    raw_bytes: &[u8],
    transform_inner: F,
) -> Result<UnwrappedMessage>
where
    F: FnOnce(&[u8]) -> Vec<u8>,
{
    let actual_length = raw_bytes.len();
    let outer_segments = tokenize(raw_bytes)?;

    let hnhbk = outer_segments
        .iter()
        .find(|s| s.code == "HNHBK")
        .ok_or_else(|| FinTSError::InvalidResponse("missing HNHBK segment".into()))?;

    let declared_str = hnhbk
        .element(0)
        .and_then(Element::as_text)
        .ok_or_else(|| FinTSError::InvalidResponse("HNHBK missing declared length".into()))?;
    let declared_length = declared_str.parse::<usize>().map_err(|_| {
        FinTSError::InvalidResponse(format!("HNHBK invalid declared length: '{declared_str}'"))
    })?;

    if declared_length != actual_length {
        tracing::warn!(
            declared_length,
            actual_length,
            "HNHBK declared length does not match actual response length; continuing"
        );
    }

    let dialog_id = hnhbk
        .element(2)
        .and_then(Element::as_text)
        .ok_or_else(|| FinTSError::InvalidResponse("HNHBK missing dialog ID".into()))?
        .to_owned();

    let msg_num_str = hnhbk
        .element(3)
        .and_then(Element::as_text)
        .ok_or_else(|| FinTSError::InvalidResponse("HNHBK missing message number".into()))?;
    let message_number = msg_num_str.parse::<u32>().map_err(|_| {
        FinTSError::InvalidResponse(format!("HNHBK invalid message number: '{msg_num_str}'"))
    })?;

    let hnvsd = outer_segments
        .iter()
        .find(|s| s.code == "HNVSD")
        .ok_or_else(|| FinTSError::InvalidResponse("missing HNVSD segment".into()))?;

    let inner_payload = hnvsd
        .element(0)
        .and_then(Element::as_binary)
        .ok_or_else(|| FinTSError::InvalidResponse("HNVSD missing binary payload".into()))?;

    let repaired_inner = transform_inner(inner_payload);
    let segments = tokenize(&repaired_inner)?;

    Ok(UnwrappedMessage {
        dialog_id,
        message_number,
        segments,
        declared_length,
        actual_length,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config(sec_func: &str) -> EnvelopeConfig {
        EnvelopeConfig {
            blz: Blz::new("12030000").unwrap(),
            user_id: UserId::new("testuser").unwrap(),
            system_id: SystemId::unassigned(),
            dialog_id: "0".into(),
            message_number: 1,
            security_function: SecurityFunction::new(sec_func).unwrap(),
            control_ref: "12345678901234".into(),
            timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
        }
    }

    #[test]
    fn wrap_sets_exact_hnhbk_length_and_hnhbs_number_and_omits_tan_colon() {
        let cfg = sample_config("999");
        let pin = Pin::new("12345").unwrap();
        let biz = vec![
            RawSegment::new("HKIDN", 99, 2, vec![Element::text("x")]),
            RawSegment::new("HKVVB", 99, 3, vec![Element::text("y")]),
        ];

        let msg = wrap_pin_tan(&cfg, &biz, &pin, None).unwrap();
        let outer = tokenize(&msg).unwrap();

        assert_eq!(outer[0].code, "HNHBK");
        assert_eq!(
            outer[0].element(0).and_then(Element::as_text),
            Some(format!("{:012}", msg.len()).as_str())
        );

        // Business segments are 3 and 4, HNSHA is 5, so HNHBS must be 6
        assert_eq!(outer[3].code, "HNHBS");
        assert_eq!(outer[3].number, 6);

        let inner = tokenize(outer[2].element(0).and_then(Element::as_binary).unwrap()).unwrap();
        assert_eq!(inner[0].code, "HNSHK");
        assert_eq!(inner[0].number, 2);
        assert_eq!(
            inner[0].element(0),
            Some(&Element::group(vec![
                Element::text("PIN"),
                Element::text("1")
            ]))
        );
        assert_eq!(inner[1].number, 3);
        assert_eq!(inner[2].number, 4);
        assert_eq!(inner[3].code, "HNSHA");
        assert_eq!(inner[3].number, 5);
        // No trailing ':' when TAN is None
        let raw_str = String::from_utf8_lossy(&msg);
        assert!(raw_str.contains("HNSHA:5:2+12345678901234++12345'"));
    }

    #[test]
    fn wrap_two_step_uses_pin2_and_includes_tan() {
        let cfg = sample_config("921");
        let pin = Pin::new("12345").unwrap();
        let tan = Tan::new("678901").unwrap();
        let biz = vec![RawSegment::new("HKTAN", 1, 7, vec![Element::text("2")])];

        let msg = wrap_pin_tan(&cfg, &biz, &pin, Some(&tan)).unwrap();
        let raw_str = String::from_utf8_lossy(&msg);
        assert!(raw_str.contains("HNSHK:2:4+PIN:2+921+"));
        assert!(raw_str.contains("HNSHA:4:2+12345678901234++12345:678901'"));
        assert!(raw_str.contains("HNHBS:5:1+1'"));
    }

    #[test]
    fn unwrap_tolerates_declared_length_mismatch_and_fails_without_hnvsd() {
        let inner = b"HIRMG:2:2+0010::OK'";
        let bad_len = format!(
            "HNHBK:1:3+000000000999+300+DLG1+1'HNVSD:999:1+@{}@{}'HNHBS:3:1+1'",
            inner.len(),
            std::str::from_utf8(inner).unwrap()
        );
        let unwrapped = unwrap_pin_tan(bad_len.as_bytes()).unwrap();
        assert_eq!(unwrapped.dialog_id, "DLG1");
        assert_eq!(unwrapped.message_number, 1);
        assert_eq!(unwrapped.declared_length, 999);
        assert_eq!(unwrapped.actual_length, bad_len.len());
        assert_eq!(unwrapped.segments.len(), 1);

        let no_hnvsd = b"HNHBK:1:3+000000000038+300+DLG1+1'HNHBS:2:1+1'";
        assert!(unwrap_pin_tan(no_hnvsd).is_err());
    }

    #[test]
    fn wrap_binary_payload_and_unwrap_hnhbk_validation_and_inner_transform() {
        // 1. wrap_pin_tan with Element::Binary inside business segment
        let cfg = sample_config("922");
        let pin = Pin::new("12345").unwrap();
        let biz_with_bin = vec![RawSegment::new(
            "HKTAN",
            0,
            7,
            vec![
                Element::text("4"),
                Element::text("HKSAL"),
                Element::Empty,
                Element::binary(vec![0x01, 0x02, 0x03, 0x04]),
            ],
        )];
        let wrapped = wrap_pin_tan(&cfg, &biz_with_bin, &pin, None).unwrap();
        let unwrapped = unwrap_pin_tan(&wrapped).unwrap();
        assert_eq!(unwrapped.segments[1].code, "HKTAN");
        assert_eq!(
            unwrapped.segments[1].element(3),
            Some(&Element::binary(vec![0x01, 0x02, 0x03, 0x04]))
        );

        // 2. unwrap_pin_tan_with_inner_transform malformed HNHBK cases & inner transform hook
        let inner = b"HIRMG:2:2+0010::OK'";
        let inner_str = std::str::from_utf8(inner).unwrap();
        let bad_hnhbk_cases = [
            (
                "missing declared length",
                format!(
                    "HNHBK:1:3++300+DLG1+1'HNVSD:999:1+@{}@{}'",
                    inner.len(),
                    inner_str
                ),
                "missing declared length",
            ),
            (
                "non-numeric declared length",
                format!(
                    "HNHBK:1:3+notanum+300+DLG1+1'HNVSD:999:1+@{}@{}'",
                    inner.len(),
                    inner_str
                ),
                "invalid declared length",
            ),
            (
                "missing dialog ID",
                format!(
                    "HNHBK:1:3+000000000050+300++1'HNVSD:999:1+@{}@{}'",
                    inner.len(),
                    inner_str
                ),
                "missing dialog ID",
            ),
            (
                "missing message number",
                format!(
                    "HNHBK:1:3+000000000050+300+DLG1'HNVSD:999:1+@{}@{}'",
                    inner.len(),
                    inner_str
                ),
                "missing message number",
            ),
            (
                "non-numeric message number",
                format!(
                    "HNHBK:1:3+000000000050+300+DLG1+xyz'HNVSD:999:1+@{}@{}'",
                    inner.len(),
                    inner_str
                ),
                "invalid message number",
            ),
        ];
        for (label, raw, expected_substr) in bad_hnhbk_cases {
            let err =
                unwrap_pin_tan_with_inner_transform(raw.as_bytes(), |b| b.to_vec()).unwrap_err();
            assert!(
                matches!(err, FinTSError::InvalidResponse(ref m) if m.contains(expected_substr)),
                "HNHBK case '{label}': {err:?}"
            );
        }

        // Declared length mismatch with Stage-2 inner transform repairing inner payload
        let repaired_msg = format!(
            "HNHBK:1:3+000000008888+300+DLG2+7'HNVSD:999:1+@{}@{inner_str}\r\n'HNHBS:3:1+7'",
            inner.len() + 2,
        );
        let unwrapped_repaired =
            unwrap_pin_tan_with_inner_transform(repaired_msg.as_bytes(), |b| {
                b.strip_suffix(b"\r\n").unwrap_or(b).to_vec()
            })
            .unwrap();
        assert_eq!(unwrapped_repaired.declared_length, 8888);
        assert_eq!(unwrapped_repaired.dialog_id, "DLG2");
        assert_eq!(unwrapped_repaired.message_number, 7);
        assert_eq!(unwrapped_repaired.segments.len(), 1);
    }
}
