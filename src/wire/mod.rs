//! FinTS 3.0 wire-format tokenizer and serializer (`'`, `+`, `:`, `?`, `@len@`).

pub mod encoding;
pub mod envelope;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::wire::encoding::{decode_iso8859_1, encode_iso8859_1_into};

/// Low-level FinTS 3.0 wire syntax errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    /// Segment header does not match `CODE:num:ver[:ref]`.
    #[error("invalid segment header: {0}")]
    InvalidHeader(String),

    /// Input ended unexpectedly before a delimiter or segment terminator.
    #[error("unexpected end of FinTS wire input while parsing {0}")]
    UnexpectedEof(&'static str),

    /// Binary `@len@` prefix contained a non-numeric or missing length.
    #[error("invalid binary length prefix: {0}")]
    InvalidBinaryLength(String),

    /// Binary `@len@` declared more bytes than remain in the input buffer.
    #[error("binary length {declared} exceeds remaining {remaining} bytes")]
    BinaryLengthOutOfBounds {
        /// Byte length declared inside `@<len>@`.
        declared: usize,
        /// Bytes actually available in the input slice.
        remaining: usize,
    },

    /// Byte immediately following a binary payload was not `+`, `:`, or `'`.
    #[error("expected delimiter after binary payload, found byte 0x{0:02X}")]
    MissingBinaryDelimiter(u8),

    /// Escape marker `?` was followed by a non-syntax byte.
    #[error("invalid escape sequence for byte 0x{0:02X}")]
    InvalidEscape(u8),

    /// Outgoing text contained a character outside ISO-8859-1.
    #[error("character '{0}' cannot be encoded in ISO-8859-1")]
    UnencodableChar(char),

    /// Segment code did not consist of 2..=6 ASCII uppercase alphanumerics.
    #[error("invalid FinTS segment code: '{0}'")]
    InvalidSegmentCode(String),
}

/// A FinTS 3.0 data element (DE) or data element group (DEG).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Element {
    /// Omitted / empty element.
    Empty,
    /// Simple text element decoded from ISO-8859-1 (unescaped).
    Text(String),
    /// Length-prefixed raw binary payload (`@<len>@<bytes>`).
    Binary(Vec<u8>),
    /// Composite data element group (`comp1:comp2:...`).
    Group(Vec<Element>),
}

impl Element {
    /// Construct a text element (or [`Element::Empty`] if empty).
    #[must_use]
    pub fn text(value: impl Into<String>) -> Self {
        let s = value.into();
        if s.is_empty() {
            Self::Empty
        } else {
            Self::Text(s)
        }
    }

    /// Construct a binary element.
    #[must_use]
    pub fn binary(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Binary(bytes.into())
    }

    /// Construct a composite DEG element.
    #[must_use]
    pub fn group(components: Vec<Element>) -> Self {
        Self::Group(components)
    }

    /// Returns `true` if this element carries no data (including empty groups).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Empty => true,
            Self::Text(s) => s.is_empty(),
            Self::Binary(_) => false,
            Self::Group(items) => items.iter().all(Self::is_empty),
        }
    }

    /// Borrow text content if this is [`Element::Text`].
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Borrow raw bytes if this is [`Element::Binary`].
    #[must_use]
    pub fn as_binary(&self) -> Option<&[u8]> {
        match self {
            Self::Binary(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    /// Borrow group components if this is [`Element::Group`].
    #[must_use]
    pub fn as_group(&self) -> Option<&[Element]> {
        match self {
            Self::Group(items) => Some(items.as_slice()),
            _ => None,
        }
    }
}

/// A parsed or outgoing FinTS 3.0 segment with header metadata and elements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSegment {
    /// Segment identifier (e.g., `"HNHBK"`, `"HKIDN"`, `"HIRMG"`).
    pub code: String,
    /// 1-based segment sequence number within the message.
    pub number: u16,
    /// Segment version number.
    pub version: u16,
    /// Optional reference to a request segment number (e.g., on `HIRMS`, `HISAL`).
    pub reference: Option<u16>,
    /// Data elements following the segment header (`+`-separated).
    pub elements: Vec<Element>,
}

impl RawSegment {
    /// Construct a new [`RawSegment`] without a reference segment number.
    #[must_use]
    pub fn new(code: impl Into<String>, number: u16, version: u16, elements: Vec<Element>) -> Self {
        Self {
            code: code.into(),
            number,
            version,
            reference: None,
            elements,
        }
    }

    /// Attach a reference segment number.
    #[must_use]
    pub fn with_reference(mut self, reference: u16) -> Self {
        self.reference = Some(reference);
        self
    }

    /// Return the element at 0-based `index` (corresponding to FinTS DE `index + 1`).
    #[must_use]
    pub fn element(&self, index: usize) -> Option<&Element> {
        self.elements.get(index)
    }
}

fn is_valid_segment_code(code: &[u8]) -> bool {
    (2..=6).contains(&code.len())
        && code
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_syntax_char(b: u8) -> bool {
    matches!(b, b'+' | b':' | b'\'' | b'?' | b'@')
}

/// Tokenize a FinTS 3.0 wire byte slice into [`RawSegment`]s.
///
/// Guarantees:
/// - Never panics on arbitrary input bytes.
/// - Enforces strict bounds checks on `@<len>@` binary fields against remaining input length.
/// - Unescapes `?+`, `?:`, `?'`, `??`, `?@` outside binary payloads.
pub fn tokenize(input: &[u8]) -> Result<Vec<RawSegment>, WireError> {
    let mut segments = Vec::new();
    let mut pos = 0;

    while pos < input.len() {
        let (code, number, version, reference, delim) = parse_header(input, &mut pos)?;
        let mut elements = Vec::new();

        if delim == b'+' {
            loop {
                let elem = parse_data_element(input, &mut pos)?;
                elements.push(elem);

                if pos >= input.len() {
                    return Err(WireError::UnexpectedEof("segment terminator"));
                }
                match input[pos] {
                    b'+' => pos += 1,
                    b'\'' => {
                        pos += 1;
                        break;
                    }
                    other => {
                        return Err(WireError::InvalidHeader(format!(
                            "unexpected delimiter 0x{other:02X} after element"
                        )));
                    }
                }
            }
        }

        segments.push(RawSegment {
            code,
            number,
            version,
            reference,
            elements,
        });
    }

    Ok(segments)
}

fn parse_header(
    input: &[u8],
    pos: &mut usize,
) -> Result<(String, u16, u16, Option<u16>, u8), WireError> {
    let start = *pos;
    while *pos < input.len() && input[*pos] != b'+' && input[*pos] != b'\'' {
        *pos += 1;
    }

    if *pos >= input.len() {
        return Err(WireError::UnexpectedEof("segment header"));
    }

    let header_bytes = &input[start..*pos];
    let delim = input[*pos];
    *pos += 1;

    let parts: Vec<&[u8]> = header_bytes.split(|&b| b == b':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        return Err(WireError::InvalidHeader(decode_iso8859_1(header_bytes)));
    }

    if !is_valid_segment_code(parts[0]) {
        return Err(WireError::InvalidSegmentCode(decode_iso8859_1(parts[0])));
    }

    let code = decode_iso8859_1(parts[0]);
    let number = parse_ascii_u16(parts[1])
        .ok_or_else(|| WireError::InvalidHeader(decode_iso8859_1(header_bytes)))?;
    let version = parse_ascii_u16(parts[2])
        .ok_or_else(|| WireError::InvalidHeader(decode_iso8859_1(header_bytes)))?;

    let reference = if parts.len() == 4 && !parts[3].is_empty() {
        let r = parse_ascii_u16(parts[3])
            .ok_or_else(|| WireError::InvalidHeader(decode_iso8859_1(header_bytes)))?;
        Some(r)
    } else {
        None
    };

    Ok((code, number, version, reference, delim))
}

fn parse_ascii_u16(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse::<u16>().ok()
}

fn parse_data_element(input: &[u8], pos: &mut usize) -> Result<Element, WireError> {
    let first = parse_component(input, pos)?;
    if *pos < input.len() && input[*pos] == b':' {
        let mut group = vec![first];
        while *pos < input.len() && input[*pos] == b':' {
            *pos += 1;
            let next = parse_component(input, pos)?;
            group.push(next);
        }
        Ok(Element::Group(group))
    } else {
        Ok(first)
    }
}

fn parse_component(input: &[u8], pos: &mut usize) -> Result<Element, WireError> {
    if *pos >= input.len() {
        return Err(WireError::UnexpectedEof("data element"));
    }

    if input[*pos] == b'@' {
        return parse_binary(input, pos);
    }

    let mut buf = Vec::new();
    while *pos < input.len() {
        let b = input[*pos];
        match b {
            b'+' | b':' | b'\'' => break,
            b'?' => {
                *pos += 1;
                if *pos >= input.len() {
                    return Err(WireError::UnexpectedEof("escape sequence"));
                }
                let escaped = input[*pos];
                if !is_syntax_char(escaped) {
                    return Err(WireError::InvalidEscape(escaped));
                }
                buf.push(escaped);
                *pos += 1;
            }
            other => {
                buf.push(other);
                *pos += 1;
            }
        }
    }

    if *pos >= input.len() {
        return Err(WireError::UnexpectedEof("element delimiter"));
    }

    if buf.is_empty() {
        Ok(Element::Empty)
    } else {
        Ok(Element::Text(decode_iso8859_1(&buf)))
    }
}

fn parse_binary(input: &[u8], pos: &mut usize) -> Result<Element, WireError> {
    // Advance past opening '@'
    *pos += 1;
    let len_start = *pos;

    while *pos < input.len() && input[*pos].is_ascii_digit() {
        *pos += 1;
    }

    if *pos >= input.len() {
        return Err(WireError::UnexpectedEof("binary length terminator '@'"));
    }

    if input[*pos] != b'@' || *pos == len_start {
        return Err(WireError::InvalidBinaryLength(decode_iso8859_1(
            &input[len_start..*pos],
        )));
    }

    let len_slice = &input[len_start..*pos];
    // Advance past closing '@'
    *pos += 1;

    let remaining = input.len().saturating_sub(*pos);
    let declared = parse_bounded_usize(len_slice, remaining)?;

    if declared > remaining {
        return Err(WireError::BinaryLengthOutOfBounds {
            declared,
            remaining,
        });
    }

    let payload = input[*pos..*pos + declared].to_vec();
    *pos += declared;

    if *pos >= input.len() {
        return Err(WireError::UnexpectedEof("delimiter after binary payload"));
    }

    match input[*pos] {
        b'+' | b':' | b'\'' => Ok(Element::Binary(payload)),
        other => Err(WireError::MissingBinaryDelimiter(other)),
    }
}

fn parse_bounded_usize(digits: &[u8], remaining: usize) -> Result<usize, WireError> {
    let mut acc: usize = 0;
    for &d in digits {
        let digit = usize::from(d - b'0');
        acc = match acc.checked_mul(10).and_then(|v| v.checked_add(digit)) {
            Some(v) => v,
            None => {
                return Err(WireError::BinaryLengthOutOfBounds {
                    declared: usize::MAX,
                    remaining,
                });
            }
        };
    }
    Ok(acc)
}

/// Serialize a slice of [`RawSegment`]s into FinTS 3.0 wire bytes.
///
/// Escapes syntax characters (`+`, `:`, `'`, `?`, `@`) inside text fields, validates
/// strict ISO-8859-1 encoding, and trims trailing empty data elements and group
/// components per FinTS 3.0 Formals H.1.5.
pub fn serialize(segments: &[RawSegment]) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    for seg in segments {
        serialize_segment_into(seg, &mut out)?;
    }
    Ok(out)
}

/// Serialize a slice of [`RawSegment`]s into a `Zeroizing` buffer (for secret payloads).
pub fn serialize_zeroizing(segments: &[RawSegment]) -> Result<Zeroizing<Vec<u8>>, WireError> {
    let mut out = Zeroizing::new(Vec::new());
    for seg in segments {
        serialize_segment_into(seg, &mut out)?;
    }
    Ok(out)
}

/// Append a single serialized [`RawSegment`] to `out`.
pub fn serialize_segment_into(seg: &RawSegment, out: &mut Vec<u8>) -> Result<(), WireError> {
    if !is_valid_segment_code(seg.code.as_bytes()) {
        return Err(WireError::InvalidSegmentCode(seg.code.clone()));
    }

    out.extend_from_slice(seg.code.as_bytes());
    out.push(b':');
    out.extend_from_slice(seg.number.to_string().as_bytes());
    out.push(b':');
    out.extend_from_slice(seg.version.to_string().as_bytes());
    if let Some(reference) = seg.reference {
        out.push(b':');
        out.extend_from_slice(reference.to_string().as_bytes());
    }

    let trimmed = trim_trailing_empty(&seg.elements);
    for elem in trimmed {
        out.push(b'+');
        serialize_element_into(elem, out)?;
    }

    out.push(b'\'');
    Ok(())
}

fn trim_trailing_empty(elements: &[Element]) -> &[Element] {
    let mut end = elements.len();
    while end > 0 && elements[end - 1].is_empty() {
        end -= 1;
    }
    &elements[..end]
}

fn serialize_element_into(elem: &Element, out: &mut Vec<u8>) -> Result<(), WireError> {
    match elem {
        Element::Empty => Ok(()),
        Element::Text(s) => serialize_escaped_text(s, out),
        Element::Binary(bytes) => {
            out.push(b'@');
            out.extend_from_slice(bytes.len().to_string().as_bytes());
            out.push(b'@');
            out.extend_from_slice(bytes);
            Ok(())
        }
        Element::Group(items) => {
            let trimmed = trim_trailing_empty(items);
            for (idx, item) in trimmed.iter().enumerate() {
                if idx > 0 {
                    out.push(b':');
                }
                serialize_element_into(item, out)?;
            }
            Ok(())
        }
    }
}

fn serialize_escaped_text(text: &str, out: &mut Vec<u8>) -> Result<(), WireError> {
    let mut raw = Zeroizing::new(Vec::with_capacity(text.len()));
    encode_iso8859_1_into(text, &mut raw)?;
    for &b in raw.iter() {
        if is_syntax_char(b) {
            out.push(b'?');
        }
        out.push(b);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenize_and_serialize_round_trip_with_escapes_and_binary() {
        let seg = RawSegment::new(
            "TEST",
            3,
            1,
            vec![
                Element::text("a+b:c'd?e@f"),
                Element::Empty,
                Element::group(vec![
                    Element::text("280"),
                    Element::text("12030000"),
                    Element::Empty,
                ]),
                Element::binary(b"raw+:'?@bytes".to_vec()),
                Element::Empty,
            ],
        );

        let wire = serialize(&[seg]).unwrap();
        assert_eq!(
            wire,
            b"TEST:3:1+a?+b?:c?'d??e?@f++280:12030000+@13@raw+:'?@bytes'"
        );

        let parsed = tokenize(&wire).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].code, "TEST");
        assert_eq!(parsed[0].number, 3);
        assert_eq!(parsed[0].version, 1);
        assert_eq!(parsed[0].elements[0], Element::text("a+b:c'd?e@f"));
        assert_eq!(parsed[0].elements[1], Element::Empty);
        assert_eq!(
            parsed[0].elements[2],
            Element::group(vec![Element::text("280"), Element::text("12030000")])
        );
        assert_eq!(
            parsed[0].elements[3],
            Element::binary(b"raw+:'?@bytes".to_vec())
        );
    }

    #[test]
    fn rejects_malicious_binary_length_without_panic() {
        let err = tokenize(b"HNVSD:999:1+@999999999999999999999999@abc'").unwrap_err();
        assert!(matches!(err, WireError::BinaryLengthOutOfBounds { .. }));

        let err2 = tokenize(b"HNVSD:999:1+@50@short'").unwrap_err();
        assert!(matches!(
            err2,
            WireError::BinaryLengthOutOfBounds {
                declared: 50,
                remaining: 6
            }
        ));
    }

    #[test]
    fn rejects_dangling_escape_at_eof() {
        let err = tokenize(b"HKIDN:3:2+abc?").unwrap_err();
        assert!(matches!(err, WireError::UnexpectedEof(_)));
    }

    #[test]
    fn tokenizer_eof_header_and_serializer_code_edge_cases() {
        assert!(matches!(
            tokenize(b"HKIDN:3:2"),
            Err(WireError::UnexpectedEof("segment header"))
        ));
        assert!(matches!(
            tokenize(b"HKIDN:3:2+"),
            Err(WireError::UnexpectedEof("data element"))
        ));
        assert!(matches!(
            tokenize(b"HKIDN:3:2+abc?"),
            Err(WireError::UnexpectedEof("escape sequence"))
        ));
        assert!(matches!(
            tokenize(b"HKIDN:3:2+abc"),
            Err(WireError::UnexpectedEof("element delimiter"))
        ));
        assert!(matches!(
            tokenize(b"HNVSD:999:1+@123"),
            Err(WireError::UnexpectedEof("binary length terminator '@'"))
        ));
        assert!(matches!(
            tokenize(b"HNVSD:999:1+@3@abc"),
            Err(WireError::UnexpectedEof("delimiter after binary payload"))
        ));
        assert!(matches!(
            tokenize(b"HNVSD:999:1+@10@abc'"),
            Err(WireError::BinaryLengthOutOfBounds {
                declared: 10,
                remaining: 4
            })
        ));

        for bad_header in [
            &b"HKIDN:3'"[..],       // missing version
            &b"HKIDN:3:2:1:9'"[..], // too many parts
            &b"HKIDN:x:2'"[..],     // non-numeric seg num
            &b"HKIDN:3:x'"[..],     // non-numeric version
            &b"HIRMS:3:2:x'"[..],   // non-numeric ref
        ] {
            assert!(
                matches!(tokenize(bad_header), Err(WireError::InvalidHeader(_))),
                "expected InvalidHeader for {}",
                String::from_utf8_lossy(bad_header)
            );
        }
        assert!(matches!(
            tokenize(b"bad:3:2'"),
            Err(WireError::InvalidSegmentCode(_))
        ));

        for bad_code in ["", "H", "TOOLONG", "HK-ID", "hkidn"] {
            let mut out = Vec::new();
            let seg = RawSegment::new(bad_code, 1, 1, vec![]);
            assert!(
                matches!(
                    serialize_segment_into(&seg, &mut out),
                    Err(WireError::InvalidSegmentCode(_))
                ),
                "expected InvalidSegmentCode for '{bad_code}'"
            );
        }
    }
}
