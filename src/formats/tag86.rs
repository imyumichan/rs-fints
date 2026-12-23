//! Structured German DK FinTS MT940 `:86:` (Verwendungszweck) and SEPA subtag parser.

use std::str::FromStr;

use rust_decimal::Decimal;

use crate::formats::{Counterparty, filter_placeholder};
use crate::types::{Currency, Iban, Money};

/// Known DK SEPA subtag markers inside structured `:86:` remittance fields (`?20`..`?29`, `?60`..`?63`).
const SEPA_TAGS: &[&str] = &[
    "EREF+", "KREF+", "MREF+", "CRED+", "DEBT+", "COAM+", "OAMT+", "SVWZ+", "ABWA+", "ABWE+",
    "PURP+",
];

/// Decoded structured or unstructured MT940 `:86:` narrative.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedTag86 {
    /// 3-digit German Geschäftsvorfallcode (GVC), if structured.
    pub gvc: Option<String>,
    /// Posting text (`?00`, `Buchungstext`).
    pub posting_text: Option<String>,
    /// Prima-Nota reference (`?10`).
    pub prima_nota: Option<String>,
    /// Human-readable remittance / purpose text (`SVWZ+` or joined `?20`..`?29`/`?60`..`?63` or unstructured).
    pub remittance: Option<String>,
    /// Counterparty extracted from `?30`, `?31`, `?32`, `?33`.
    pub counterparty: Option<Counterparty>,
    /// SEPA End-to-End ID (`EREF+`).
    pub end_to_end_id: Option<String>,
    /// SEPA Customer Reference (`KREF+`).
    pub customer_reference: Option<String>,
    /// SEPA Mandate ID (`MREF+`).
    pub mandate_id: Option<String>,
    /// SEPA Creditor ID (`CRED+`).
    pub creditor_id: Option<String>,
    /// SEPA Debtor ID (`DEBT+`).
    pub debtor_id: Option<String>,
    /// ISO 20022 Purpose Code (`PURP+`).
    pub purpose_code: Option<String>,
    /// Original instructed amount (`OAMT+`), if parseable as exact decimal + ISO currency.
    pub original_amount: Option<Money>,
    /// Fees / compensation amount (`COAM+`), if parseable as exact decimal + ISO currency.
    pub fees: Option<Money>,
    /// Text key extension (`?34`).
    pub text_key_ext: Option<String>,
    /// Deviating payer (`ABWA+`), if present.
    pub deviating_payer: Option<String>,
    /// Deviating payee (`ABWE+`), if present.
    pub deviating_payee: Option<String>,
}

/// Parse an MT940 `:86:` payload (either DK structured `NNN?00...` or unstructured free text).
///
/// Line breaks (`\r`, `\n`) are stripped directly without inserting spaces because MT940
/// wraps 65-character lines and 27-character `:86:` subfields mid-word.
///
/// # Examples
///
/// ```
/// use rs_fints::formats::tag86::parse_tag86;
///
/// let parsed = parse_tag86(
///     "166?00SEPA-UEBERWEISUNG?20EREF+INV-2026-01?21SVWZ+Invoice 42?32Example GmbH",
/// );
/// assert_eq!(parsed.gvc.as_deref(), Some("166"));
/// assert_eq!(parsed.end_to_end_id.as_deref(), Some("INV-2026-01"));
/// assert_eq!(parsed.remittance.as_deref(), Some("Invoice 42"));
/// assert_eq!(
///     parsed.counterparty.as_ref().and_then(|c| c.name.as_deref()),
///     Some("Example GmbH"),
/// );
/// ```
#[must_use]
pub fn parse_tag86(raw: &str) -> ParsedTag86 {
    let cleaned: String = raw.chars().filter(|&c| c != '\r' && c != '\n').collect();
    if cleaned.trim().is_empty() {
        return ParsedTag86::default();
    }

    let bytes = cleaned.as_bytes();
    let is_structured = bytes.len() >= 6
        && bytes[0].is_ascii_digit()
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
        && bytes[3] == b'?'
        && is_subfield_code(&bytes[4..6]);

    if !is_structured {
        return ParsedTag86 {
            remittance: non_empty_trimmed(&cleaned),
            ..ParsedTag86::default()
        };
    }

    let gvc = Some(cleaned[..3].to_owned());
    let subfields = split_subfields(&cleaned[3..]);

    let mut out = ParsedTag86 {
        gvc,
        ..ParsedTag86::default()
    };

    let mut remittance_joined = String::new();
    let mut name_part_1 = String::new();
    let mut name_part_2 = String::new();
    let mut cp = Counterparty::default();

    for (code, val) in subfields {
        match code {
            "00" => out.posting_text = non_empty_trimmed(val),
            "10" => out.prima_nota = filter_placeholder(Some(val)),
            "20" | "21" | "22" | "23" | "24" | "25" | "26" | "27" | "28" | "29" | "60" | "61"
            | "62" | "63" => {
                // Join directly without inserting spaces across 27-char subfield splits.
                remittance_joined.push_str(val);
            }
            "30" => {
                if let Some(trimmed) = filter_placeholder(Some(val)) {
                    if trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                        cp.blz = Some(trimmed);
                    } else if (trimmed.len() == 8 || trimmed.len() == 11)
                        && trimmed.bytes().all(|b| b.is_ascii_alphanumeric())
                    {
                        cp.bic = Some(trimmed.to_ascii_uppercase());
                    } else {
                        cp.blz = Some(trimmed);
                    }
                }
            }
            "31" => {
                if let Some(trimmed) = filter_placeholder(Some(val)) {
                    if let Ok(iban) = Iban::new(&trimmed) {
                        cp.iban = Some(iban.as_str().to_owned());
                    } else {
                        cp.account_number = Some(trimmed);
                    }
                }
            }
            "32" => name_part_1.push_str(val),
            "33" => name_part_2.push_str(val),
            "34" => out.text_key_ext = non_empty_trimmed(val),
            _ => {}
        }
    }

    let combined_name = format!("{name_part_1}{name_part_2}");
    cp.name = filter_placeholder(Some(&combined_name));
    if !cp.is_empty() {
        out.counterparty = Some(cp);
    }

    extract_sepa_subtags(&remittance_joined, &mut out);

    out
}

fn is_subfield_code(pair: &[u8]) -> bool {
    if pair.len() != 2 || !pair[0].is_ascii_digit() || !pair[1].is_ascii_digit() {
        return false;
    }
    matches!(
        pair,
        b"00"
            | b"10"
            | b"20"
            | b"21"
            | b"22"
            | b"23"
            | b"24"
            | b"25"
            | b"26"
            | b"27"
            | b"28"
            | b"29"
            | b"30"
            | b"31"
            | b"32"
            | b"33"
            | b"34"
            | b"60"
            | b"61"
            | b"62"
            | b"63"
    )
}

/// Split `?XX<value>?YY<value>...` preserving literal `?` characters that are not valid DK subfield markers.
fn split_subfields(rest: &str) -> Vec<(&str, &str)> {
    let bytes = rest.as_bytes();
    let mut markers: Vec<usize> = Vec::new();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'?' && is_subfield_code(&bytes[i + 1..i + 3]) {
            markers.push(i);
            i += 3;
        } else {
            i += 1;
        }
    }

    let mut out = Vec::with_capacity(markers.len());
    for (idx, &start) in markers.iter().enumerate() {
        let code = &rest[start + 1..start + 3];
        let val_start = start + 3;
        let val_end = markers.get(idx + 1).copied().unwrap_or(rest.len());
        out.push((code, &rest[val_start..val_end]));
    }
    out
}

fn extract_sepa_subtags(joined: &str, out: &mut ParsedTag86) {
    let mut found: Vec<(usize, &'static str)> = Vec::new();
    let mut pos = 0;
    while pos < joined.len() {
        let slice = &joined[pos..];
        if let Some(&tag) = SEPA_TAGS.iter().find(|&&t| slice.starts_with(t)) {
            found.push((pos, tag));
            pos += tag.len();
        } else if let Some(ch) = slice.chars().next() {
            pos += ch.len_utf8();
        } else {
            break;
        }
    }

    if found.is_empty() {
        out.remittance = non_empty_trimmed(joined);
        return;
    }

    let prefix = non_empty_trimmed(&joined[..found[0].0]);
    let mut svwz: Option<String> = None;

    for (idx, &(start, tag)) in found.iter().enumerate() {
        let val_start = start + tag.len();
        let val_end = found.get(idx + 1).map_or(joined.len(), |&(next, _)| next);
        let raw_val = &joined[val_start..val_end];

        match tag {
            "EREF+" => out.end_to_end_id = filter_placeholder(Some(raw_val)),
            "KREF+" => out.customer_reference = filter_placeholder(Some(raw_val)),
            "MREF+" => out.mandate_id = filter_placeholder(Some(raw_val)),
            "CRED+" => out.creditor_id = filter_placeholder(Some(raw_val)),
            "DEBT+" => out.debtor_id = filter_placeholder(Some(raw_val)),
            "PURP+" => out.purpose_code = filter_placeholder(Some(raw_val)),
            "ABWA+" => out.deviating_payer = filter_placeholder(Some(raw_val)),
            "ABWE+" => out.deviating_payee = filter_placeholder(Some(raw_val)),
            "OAMT+" => out.original_amount = parse_sepa_money(raw_val),
            "COAM+" => out.fees = parse_sepa_money(raw_val),
            "SVWZ+" => svwz = non_empty_trimmed(raw_val),
            _ => {}
        }
    }

    out.remittance = svwz.or(prefix);
}

/// Parse a SEPA `OAMT+` / `COAM+` monetary token such as `"USD100,50"`, `"EUR 12,34"`, or `"100,50 USD"`.
fn parse_sepa_money(raw: &str) -> Option<Money> {
    let s = raw.trim();
    if s.len() < 4 {
        return None;
    }

    // Form 1: leading 3-letter ISO currency (`USD100,50` or `USD 100,50` or `USD+100,50`)
    if s.is_char_boundary(3) && s.as_bytes()[..3].iter().all(u8::is_ascii_alphabetic) {
        let currency = Currency::new(&s[..3]).ok()?;
        let amount_str = s[3..].trim();
        let amount = parse_decimal_comma(amount_str)?;
        return Some(Money::new(amount, currency));
    }

    // Form 2: trailing 3-letter ISO currency (`100,50 USD` or `100,50USD`)
    if s.len() >= 4
        && s.is_char_boundary(s.len() - 3)
        && s.as_bytes()[s.len() - 3..]
            .iter()
            .all(u8::is_ascii_alphabetic)
    {
        let currency = Currency::new(&s[s.len() - 3..]).ok()?;
        let amount_str = s[..s.len() - 3].trim();
        let amount = parse_decimal_comma(amount_str)?;
        return Some(Money::new(amount, currency));
    }

    None
}

fn parse_decimal_comma(raw: &str) -> Option<Decimal> {
    let normalized = raw.trim().replace(',', ".");
    let trimmed = normalized.strip_suffix('.').unwrap_or(&normalized);
    if trimmed.is_empty() {
        return None;
    }
    Decimal::from_str(trimmed).ok()
}

fn non_empty_trimmed(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_structured_sepa_tag86_across_27_char_splits_without_spurious_spaces() {
        let raw = concat!(
            "166?00SEPA-LASTSCHRIFT?10931?20EREF+END2END-12345?21MREF+MANDATE-01?22CRED+DE98ZZZ09999999999",
            "?23SVWZ+Stromabrechnung Janu?24ar 2026 Kundennummer 42?25PURP+UTIL?26OAMT+USD100,50?27COAM+EUR1,25",
            "?30COBADEFFXXX?31DE89370400440532013000?32Stadtwerke Muenchen Gm?33bH?34999"
        );

        let parsed = parse_tag86(raw);
        assert_eq!(parsed.gvc.as_deref(), Some("166"));
        assert_eq!(parsed.posting_text.as_deref(), Some("SEPA-LASTSCHRIFT"));
        assert_eq!(parsed.prima_nota.as_deref(), Some("931"));
        assert_eq!(parsed.end_to_end_id.as_deref(), Some("END2END-12345"));
        assert_eq!(parsed.mandate_id.as_deref(), Some("MANDATE-01"));
        assert_eq!(parsed.creditor_id.as_deref(), Some("DE98ZZZ09999999999"));
        assert_eq!(
            parsed.remittance.as_deref(),
            Some("Stromabrechnung Januar 2026 Kundennummer 42")
        );
        assert_eq!(parsed.purpose_code.as_deref(), Some("UTIL"));
        assert_eq!(
            parsed.original_amount,
            Some(Money::new(
                Decimal::from_str("100.50").unwrap(),
                Currency::new("USD").unwrap()
            ))
        );
        assert_eq!(
            parsed.fees,
            Some(Money::new(
                Decimal::from_str("1.25").unwrap(),
                Currency::new("EUR").unwrap()
            ))
        );
        assert_eq!(parsed.text_key_ext.as_deref(), Some("999"));

        let cp = parsed.counterparty.unwrap();
        assert_eq!(cp.name.as_deref(), Some("Stadtwerke Muenchen GmbH"));
        assert_eq!(cp.iban.as_deref(), Some("DE89370400440532013000"));
        assert_eq!(cp.bic.as_deref(), Some("COBADEFFXXX"));
        assert_eq!(cp.blz, None);
    }

    #[test]
    fn filters_notprovided_and_nonref_and_handles_unstructured_tag86() {
        let structured = "166?00UEBERWEISUNG?20EREF+NOTPROVIDED?21MREF+NONREF?22SVWZ+Hello?3012030000?3112345678?32Alice";
        let p = parse_tag86(structured);
        assert_eq!(p.end_to_end_id, None);
        assert_eq!(p.mandate_id, None);
        assert_eq!(p.remittance.as_deref(), Some("Hello"));
        let cp = p.counterparty.unwrap();
        assert_eq!(cp.blz.as_deref(), Some("12030000"));
        assert_eq!(cp.account_number.as_deref(), Some("12345678"));
        assert_eq!(cp.name.as_deref(), Some("Alice"));

        let unstructured = "Free text remittance\r\nwithout GVC";
        let u = parse_tag86(unstructured);
        assert_eq!(u.gvc, None);
        assert_eq!(
            u.remittance.as_deref(),
            Some("Free text remittancewithout GVC")
        );
    }
}
