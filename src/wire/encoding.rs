//! Character encoding helpers for FinTS 3.0 wire text and bank free-text notices.

use encoding_rs::WINDOWS_1252;

use crate::wire::WireError;

/// Losslessly decode ISO-8859-1 bytes to a Rust [`String`].
///
/// Every byte `0x00..=0xFF` maps 1:1 to Unicode codepoint `U+0000..=U+00FF`.
#[must_use]
pub fn decode_iso8859_1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// Decode Windows-1252 bytes (a superset of ISO-8859-1 used in many MT940 and bank texts).
#[must_use]
pub fn decode_windows_1252(bytes: &[u8]) -> String {
    let (decoded, _) = WINDOWS_1252.decode_without_bom_handling(bytes);
    decoded.into_owned()
}

/// Decode bank free-text notices with UTF-8 detection and Windows-1252 fallback.
///
/// Some German banks emit UTF-8 sequences inside otherwise ISO-8859-1 `HIRMG`/`HIRMS`
/// status messages. Valid UTF-8 is accepted directly; invalid UTF-8 falls back to
/// Windows-1252 (covering ISO-8859-1 plus `€` and typographic punctuation).
#[must_use]
pub fn decode_bank_text(bytes: &[u8]) -> String {
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_owned();
    }
    decode_windows_1252(bytes)
}

/// Re-interpret an ISO-8859-1-decoded string as raw bytes and apply [`decode_bank_text`].
///
/// Because [`decode_iso8859_1`] maps every byte 1:1 to `U+0000..=U+00FF`, this recovers
/// any UTF-8 or Windows-1252 sequences present in the original wire bytes.
#[must_use]
pub fn decode_iso8859_1_as_bank_text(latin1: &str) -> String {
    let mut raw = Vec::with_capacity(latin1.len());
    for ch in latin1.chars() {
        let code = u32::from(ch);
        if let Ok(byte) = u8::try_from(code) {
            raw.push(byte);
        } else {
            return latin1.to_owned();
        }
    }
    decode_bank_text(&raw)
}

/// Strictly encode a UTF-8 string into ISO-8859-1 bytes.
///
/// Rejects any character outside `U+0000..=U+00FF` with [`WireError::UnencodableChar`]
/// rather than silently replacing or corrupting bytes.
pub fn encode_iso8859_1(text: &str) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::with_capacity(text.len());
    encode_iso8859_1_into(text, &mut out)?;
    Ok(out)
}

/// Strictly append ISO-8859-1 bytes for `text` into `out`.
pub fn encode_iso8859_1_into(text: &str, out: &mut Vec<u8>) -> Result<(), WireError> {
    for ch in text.chars() {
        let byte = u8::try_from(u32::from(ch)).map_err(|_| WireError::UnencodableChar(ch))?;
        out.push(byte);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8859_1_round_trip() {
        let s = "Überweisung Größe 100";
        let bytes = encode_iso8859_1(s).unwrap();
        assert_eq!(decode_iso8859_1(&bytes), s);
    }

    #[test]
    fn strict_iso8859_1_rejects_non_latin1() {
        assert!(matches!(
            encode_iso8859_1("10 €"),
            Err(WireError::UnencodableChar('€'))
        ));
    }

    #[test]
    fn bank_text_handles_utf8_and_latin1_and_cp1252() {
        // UTF-8 umlaut
        assert_eq!(
            decode_bank_text("Auftrag ausgeführt".as_bytes()),
            "Auftrag ausgeführt"
        );
        // Latin-1 umlaut (0xFC = ü)
        assert_eq!(
            decode_bank_text(b"Auftrag ausgef\xFChrt"),
            "Auftrag ausgeführt"
        );
        // Windows-1252 Euro sign (0x80 = €)
        assert_eq!(decode_bank_text(b"Geb\xFChr: 5 \x80"), "Gebühr: 5 €");
    }

    #[test]
    fn latin1_redecode_recovers_utf8_notice() {
        let raw_utf8 = "Ungültige PIN".as_bytes();
        let latin1_mojibake = decode_iso8859_1(raw_utf8);
        assert_eq!(
            decode_iso8859_1_as_bank_text(&latin1_mojibake),
            "Ungültige PIN"
        );
    }
}
