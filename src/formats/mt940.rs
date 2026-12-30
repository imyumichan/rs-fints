//! Exact-decimal SWIFT MT940 / MT942 statement parser (Windows-1252 decoded).

use std::str::FromStr;

use jiff::civil::Date;
use rust_decimal::Decimal;

use crate::error::{FinTSError, Result};
use crate::formats::tag86::parse_tag86;
use crate::formats::{Transaction, TransactionStatus, filter_placeholder};
use crate::types::Currency;
use crate::wire::encoding::decode_windows_1252;

/// Parse a SWIFT MT940 or MT942 byte stream into normalized [`Transaction`] records.
///
/// Decodes input bytes using Windows-1252 (`€` and German umlauts preserved), parses
/// `:60F:`/`:60M:`, `:61:`, `:86:`, and `:62F:`/`:62M:` tags across all statement blocks
/// in the buffer, and uses exact `Decimal` arithmetic throughout.
///
/// # Examples
///
/// ```
/// use rs_fints::formats::mt940::parse_mt940;
/// use rust_decimal::Decimal;
/// use std::str::FromStr;
///
/// let mt940 = concat!(
///     ":20:STARTUMS\r\n",
///     ":25:12030000/1234567890\r\n",
///     ":28C:00001/001\r\n",
///     ":60F:C260301EUR1000,00\r\n",
///     ":61:2603140314D42,50NMSCEREF-1//BANKREF-1\r\n",
///     ":86:166?00SEPA-LASTSCHRIFT?20SVWZ+Monthly Rent?32ACME GMBH\r\n",
///     ":62F:C260314EUR957,50\r\n",
///     "-\r\n",
/// );
///
/// let txns = parse_mt940(mt940.as_bytes(), false)?;
/// assert_eq!(txns.len(), 1);
/// assert_eq!(txns[0].amount, Decimal::from_str("-42.50").unwrap());
/// assert_eq!(txns[0].remittance.as_deref(), Some("Monthly Rent"));
/// # Ok::<(), rs_fints::FinTSError>(())
/// ```
pub fn parse_mt940(raw_bytes: &[u8], default_pending: bool) -> Result<Vec<Transaction>> {
    if raw_bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Vec::new());
    }

    let decoded = decode_windows_1252(raw_bytes);
    let normalized = decoded.replace("\r\n", "\n").replace('\r', "\n");

    let tags = tokenize_swift_tags(&normalized);

    let mut all_txns: Vec<Transaction> = Vec::new();
    let mut block_start_idx: usize = 0;
    let mut block_currency: Option<Currency> = None;

    for tag in tags {
        match tag.code.as_str() {
            "BLOCK_END" => {
                block_start_idx = all_txns.len();
                block_currency = None;
            }
            "20" => {
                // Start of a new MT940 statement block.
                block_start_idx = all_txns.len();
                block_currency = None;
            }
            "60F" | "60M" => {
                if let Some(ccy) = parse_balance_currency(&tag.body) {
                    block_currency = Some(ccy);
                }
            }
            "62F" | "62M" => {
                if block_currency.is_none()
                    && let Some(ccy) = parse_balance_currency(&tag.body)
                {
                    block_currency = Some(ccy.clone());
                    for tx in &mut all_txns[block_start_idx..] {
                        if tx.currency.is_none() {
                            tx.currency = Some(ccy.clone());
                        }
                    }
                }
            }
            "61" => {
                let tx = parse_tag61(&tag.body, block_currency.clone(), default_pending)?;
                all_txns.push(tx);
            }
            "86" => {
                if let Some(last_tx) = all_txns.last_mut() {
                    apply_tag86(last_tx, &tag.body);
                }
            }
            _ => {}
        }
    }

    Ok(all_txns)
}

struct SwiftTag {
    code: String,
    body: String,
}

fn tokenize_swift_tags(text: &str) -> Vec<SwiftTag> {
    let mut tags: Vec<SwiftTag> = Vec::new();

    for line in text.split('\n') {
        let trimmed = line.trim();
        if trimmed == "-" || trimmed == "-}" {
            tags.push(SwiftTag {
                code: "BLOCK_END".to_owned(),
                body: String::new(),
            });
            continue;
        }

        if let Some((code, rest)) = parse_tag_header(line) {
            tags.push(SwiftTag {
                code: code.to_owned(),
                body: rest.to_owned(),
            });
        } else if let Some(last) = tags.last_mut()
            && last.code != "BLOCK_END"
        {
            if !last.body.is_empty() {
                last.body.push('\n');
            }
            last.body.push_str(line);
        }
    }

    tags
}

/// Match `:NN:` or `:NNA:` at the start of a line (e.g., `:61:`, `:86:`, `:60F:`, `:28C:`).
fn parse_tag_header(line: &str) -> Option<(&str, &str)> {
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

/// Extract the 3-letter ISO currency code from `:60F:`/`:60M:`/`:62F:`/`:62M:` (`[C|D][YYMMDD][CCC][amt]`).
fn parse_balance_currency(body: &str) -> Option<Currency> {
    let trimmed = body.trim();
    let b = trimmed.as_bytes();
    if b.len() < 10 {
        return None;
    }
    if b[0] != b'C' && b[0] != b'D' {
        return None;
    }
    if !b[1..7].iter().all(u8::is_ascii_digit) || !b[7..10].iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    Currency::new(&trimmed[7..10]).ok()
}

fn parse_tag61(
    body: &str,
    currency: Option<Currency>,
    default_pending: bool,
) -> Result<Transaction> {
    let mut lines = body.split('\n');
    let line1 = lines.next().unwrap_or("").trim();
    let b = line1.as_bytes();

    if b.len() < 10 {
        return Err(FinTSError::Parse(format!(
            "MT940 :61: line too short (len {})",
            line1.len()
        )));
    }

    // 1. Value date YYMMDD (verify ASCII digits before slicing so multi-byte UTF-8 never panics)
    if !b[..6].iter().all(u8::is_ascii_digit) {
        return Err(FinTSError::Parse(format!(
            "MT940 :61: invalid value date (len {})",
            line1.len()
        )));
    }
    let value_date = parse_yymmdd(&line1[..6])?;
    let mut pos = 6;

    // 2. Optional booking/entry date MMDD (4 digits followed by C/D/R)
    let booking_date = if pos + 4 < b.len()
        && b[pos..pos + 4].iter().all(u8::is_ascii_digit)
        && matches!(b[pos + 4], b'C' | b'D' | b'R')
    {
        let mmdd = &line1[pos..pos + 4];
        pos += 4;
        Some(resolve_booking_date(mmdd, value_date)?)
    } else {
        None
    };

    // 3. Debit/Credit mark: RC, RD, C, D
    let (is_debit, reversal) = if b.get(pos..pos + 2) == Some(b"RC") {
        pos += 2;
        (false, true)
    } else if b.get(pos..pos + 2) == Some(b"RD") {
        pos += 2;
        (true, true)
    } else if b.get(pos) == Some(&b'C') {
        pos += 1;
        (false, false)
    } else if b.get(pos) == Some(&b'D') {
        pos += 1;
        (true, false)
    } else {
        return Err(FinTSError::Parse(format!(
            "MT940 :61: missing C/D/RC/RD mark (len {})",
            line1.len()
        )));
    };

    // 4. Optional 1-char funds code (ASCII letter immediately before amount digits/comma)
    if let Some(&ch) = b.get(pos)
        && ch.is_ascii_alphabetic()
    {
        pos += 1;
    }

    // 5. Exact decimal amount (digits and comma)
    let amt_start = pos;
    while pos < b.len() && (b[pos].is_ascii_digit() || b[pos] == b',') {
        pos += 1;
    }
    let raw_amt = &line1[amt_start..pos];
    if raw_amt.is_empty() {
        return Err(FinTSError::Parse(format!(
            "MT940 :61: missing amount (len {})",
            line1.len()
        )));
    }

    let mut amount = parse_mt940_decimal(raw_amt)?;
    if is_debit && !amount.is_zero() {
        amount = -amount;
    }

    // 6. Transaction type identification code (4 chars, e.g. NMSC, FTRF)
    let rest = if pos + 4 <= line1.len() && line1.is_char_boundary(pos + 4) {
        &line1[pos + 4..]
    } else {
        ""
    };

    // 7. Customer reference and optional `//` bank reference
    let bank_reference = if let Some((_, after_slashes)) = rest.split_once("//") {
        filter_placeholder(Some(after_slashes))
    } else {
        None
    };

    let status = if default_pending {
        TransactionStatus::Pending
    } else {
        TransactionStatus::Booked
    };

    Ok(Transaction {
        booking_date,
        value_date: Some(value_date),
        report_date_fallback: None,
        amount,
        currency,
        status,
        reversal,
        counterparty: None,
        remittance: None,
        posting_text: None,
        bank_reference,
        booking_id: None,
        end_to_end_id: None,
        mandate_id: None,
        creditor_id: None,
        debtor_id: None,
        purpose_code: None,
        gvc: None,
        prima_nota: None,
        original_amount: None,
        fees: None,
        batch_details: Vec::new(),
    })
}

fn apply_tag86(tx: &mut Transaction, body: &str) {
    let parsed = parse_tag86(body);
    tx.gvc = parsed.gvc;
    tx.posting_text = parsed.posting_text;
    tx.prima_nota = parsed.prima_nota;
    tx.remittance = parsed.remittance;
    tx.counterparty = parsed.counterparty;
    tx.end_to_end_id = parsed.end_to_end_id;
    tx.mandate_id = parsed.mandate_id;
    tx.creditor_id = parsed.creditor_id;
    tx.debtor_id = parsed.debtor_id;
    tx.purpose_code = parsed.purpose_code;
    tx.original_amount = parsed.original_amount;
    tx.fees = parsed.fees;
}

fn parse_yymmdd(raw: &str) -> Result<Date> {
    if raw.len() != 6 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FinTSError::Parse(format!(
            "MT940 invalid YYMMDD date '{raw}'"
        )));
    }
    let yy: i16 = raw[0..2]
        .parse()
        .map_err(|_| FinTSError::Parse(format!("MT940 invalid year in '{raw}'")))?;
    let month: i8 = raw[2..4]
        .parse()
        .map_err(|_| FinTSError::Parse(format!("MT940 invalid month in '{raw}'")))?;
    let day: i8 = raw[4..6]
        .parse()
        .map_err(|_| FinTSError::Parse(format!("MT940 invalid day in '{raw}'")))?;
    let year = if yy <= 69 { 2000 + yy } else { 1900 + yy };
    Date::new(year, month, day)
        .map_err(|err| FinTSError::Parse(format!("MT940 invalid calendar date '{raw}': {err}")))
}

fn resolve_booking_date(mmdd: &str, value_date: Date) -> Result<Date> {
    if mmdd.len() != 4 || !mmdd.bytes().all(|b| b.is_ascii_digit()) {
        return Err(FinTSError::Parse(format!(
            "MT940 invalid MMDD booking date '{mmdd}'"
        )));
    }
    let month: i8 = mmdd[0..2]
        .parse()
        .map_err(|_| FinTSError::Parse(format!("MT940 invalid booking month '{mmdd}'")))?;
    let day: i8 = mmdd[2..4]
        .parse()
        .map_err(|_| FinTSError::Parse(format!("MT940 invalid booking day '{mmdd}'")))?;

    let val_year = value_date.year();
    let val_month = value_date.month();
    let year = if month == 12 && val_month == 1 {
        val_year - 1
    } else if month == 1 && val_month == 12 {
        val_year + 1
    } else {
        val_year
    };

    Date::new(year, month, day).map_err(|err| {
        FinTSError::Parse(format!(
            "MT940 invalid booking date '{mmdd}' for year {year}: {err}"
        ))
    })
}

fn parse_mt940_decimal(raw: &str) -> Result<Decimal> {
    let replaced = raw.replace(',', ".");
    let cleaned = replaced.strip_suffix('.').unwrap_or(&replaced);
    if cleaned.is_empty() {
        return Err(FinTSError::Parse(format!("MT940 invalid amount '{raw}'")));
    }
    Decimal::from_str(cleaned)
        .map_err(|err| FinTSError::Parse(format!("MT940 invalid decimal amount '{raw}': {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mt940_with_windows1252_year_rollover_reversals_and_tag86() {
        // Contains Windows-1252 bytes: 0x80 = '€', 0xFC = 'ü'
        let mut raw = Vec::new();
        raw.extend_from_slice(
            b"\r\n:20:STARTUMS\r\n:25:12030000/0012345678\r\n:28C:00001/001\r\n\
              :60F:C260101EUR1000,00\r\n\
              :61:2601021231DR42,50NMSCCUST1//BANKREF-1\r\n\
              :86:166?00LASTSCHRIFT?10931?20EREF+E2E-1?21SVWZ+Geb\xFChr 5 \x80\r\n\
              ?22 f\xFCr Konto?30COBADEFFXXX?31DE89370400440532013000?32M\xFCller GmbH\r\n\
              :61:2601030103RC100,NTRFNONREF//REV-2\r\n\
              :86:Unstructured reversal text\r\n\
              :62F:C260103EUR1057,50\r\n-\r\n",
        );

        let txns = parse_mt940(&raw, false).unwrap();
        assert_eq!(txns.len(), 2);

        let t0 = &txns[0];
        assert_eq!(t0.value_date, Some(Date::constant(2026, 1, 2)));
        // Dec 31 booking date with Jan 2 value date rolls back to 2025!
        assert_eq!(t0.booking_date, Some(Date::constant(2025, 12, 31)));
        assert_eq!(t0.amount, Decimal::from_str("-42.50").unwrap());
        assert_eq!(t0.amount.scale(), 2);
        assert_eq!(t0.currency.as_ref().map(Currency::as_str), Some("EUR"));
        assert_eq!(t0.status, TransactionStatus::Booked);
        assert!(!t0.reversal);
        assert_eq!(t0.bank_reference.as_deref(), Some("BANKREF-1"));
        assert_eq!(t0.gvc.as_deref(), Some("166"));
        assert_eq!(t0.remittance.as_deref(), Some("Gebühr 5 € für Konto"));
        assert_eq!(
            t0.counterparty.as_ref().and_then(|c| c.name.as_deref()),
            Some("Müller GmbH")
        );

        let t1 = &txns[1];
        assert_eq!(t1.value_date, Some(Date::constant(2026, 1, 3)));
        assert_eq!(t1.booking_date, Some(Date::constant(2026, 1, 3)));
        assert_eq!(t1.amount, Decimal::from_str("100").unwrap());
        assert!(t1.reversal);
        assert_eq!(t1.bank_reference.as_deref(), Some("REV-2"));
        assert_eq!(t1.remittance.as_deref(), Some("Unstructured reversal text"));
    }

    #[test]
    fn handles_missing_currency_without_defaulting_and_rejects_invalid_feb29() {
        let no_ccy = b":20:X\r\n:61:260310C15,25NMSCNONREF\r\n:86:Test\r\n-\r\n";
        let txns = parse_mt940(no_ccy, true).unwrap();
        assert_eq!(txns.len(), 1);
        assert_eq!(txns[0].currency, None);
        assert_eq!(txns[0].status, TransactionStatus::Pending);

        // 2025 is not a leap year -> Feb 29 booking date must fail cleanly without panicking
        let bad_feb29 = b":20:X\r\n:61:2503010229D10,00NMSCNONREF\r\n";
        assert!(matches!(
            parse_mt940(bad_feb29, false),
            Err(FinTSError::Parse(_))
        ));
    }
}
