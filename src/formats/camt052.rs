//! Streaming, namespace-agnostic ISO 20022 `camt.052.001.02`–`.08` XML statement parser.

use std::borrow::Cow;
use std::str::FromStr;

use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE};
use jiff::civil::Date;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Decoder, Reader, XmlVersion};
use rust_decimal::Decimal;

use crate::banks::BookingIdSource;
use crate::error::{FinTSError, Result};
use crate::formats::{
    Counterparty, Transaction, TransactionStatus, TxDetail, clear_colliding_booking_ids,
    filter_placeholder,
};
use crate::types::{Currency, Money};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CdtDbt {
    Credit,
    Debit,
}

impl CdtDbt {
    fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "CRDT" => Ok(Self::Credit),
            "DBIT" => Ok(Self::Debit),
            other => Err(FinTSError::Parse(format!(
                "CAMT.052 invalid CdtDbtInd '{other}'"
            ))),
        }
    }

    fn apply(self, amount: Decimal) -> Decimal {
        match self {
            Self::Credit => amount,
            Self::Debit => {
                if amount.is_zero() {
                    amount
                } else {
                    -amount
                }
            }
        }
    }
}

#[derive(Default)]
struct TxDetailBuilder {
    amount: Option<Decimal>,
    currency: Option<Currency>,
    cdt_dbt: Option<CdtDbt>,
    debtor: Counterparty,
    creditor: Counterparty,
    ustrd_parts: Vec<String>,
    end_to_end_id: Option<String>,
    mandate_id: Option<String>,
    creditor_id: Option<String>,
    debtor_id: Option<String>,
    purpose_code: Option<String>,
    bank_reference: Option<String>,
    original_amount: Option<Money>,
    fees: Option<Money>,
}

impl TxDetailBuilder {
    fn finish(self, parent_dir: CdtDbt) -> (TxDetail, Option<Money>, Option<Money>) {
        let dir = self.cdt_dbt.unwrap_or(parent_dir);
        let signed_amount = self.amount.map(|a| dir.apply(a));

        let counterparty = match dir {
            CdtDbt::Credit => {
                if !self.debtor.is_empty() {
                    Some(self.debtor)
                } else if !self.creditor.is_empty() {
                    Some(self.creditor)
                } else {
                    None
                }
            }
            CdtDbt::Debit => {
                if !self.creditor.is_empty() {
                    Some(self.creditor)
                } else if !self.debtor.is_empty() {
                    Some(self.debtor)
                } else {
                    None
                }
            }
        };

        let remittance = if self.ustrd_parts.is_empty() {
            None
        } else {
            let joined = self.ustrd_parts.join(" ");
            let trimmed = joined.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        };

        let detail = TxDetail {
            amount: signed_amount,
            currency: self.currency,
            counterparty,
            remittance,
            end_to_end_id: self.end_to_end_id,
            mandate_id: self.mandate_id,
            creditor_id: self.creditor_id,
            debtor_id: self.debtor_id,
            purpose_code: self.purpose_code,
            bank_reference: self.bank_reference,
        };

        (detail, self.original_amount, self.fees)
    }
}

#[derive(Default)]
struct EntryBuilder {
    amount: Option<Decimal>,
    currency: Option<Currency>,
    cdt_dbt: Option<CdtDbt>,
    reversal: bool,
    status: Option<TransactionStatus>,
    booking_date: Option<Date>,
    value_date: Option<Date>,
    bank_reference: Option<String>,
    posting_text: Option<String>,
    original_amount: Option<Money>,
    fees: Option<Money>,
    details: Vec<TxDetailBuilder>,
}

/// Parse an ISO 20022 `camt.052.001.02`–`.08` XML document into normalized [`Transaction`] records.
///
/// # Guarantees
///
/// - Detects BOMs and `<?xml ... encoding="..."?>` declarations (including ISO-8859-1, Windows-1252, ISO-8859-15, and UTF-16LE/BE), transcoding strictly to UTF-8 and failing closed on unsupported, conflicting, malformed, or unmappable encodings.
/// - Rejects non-CAMT.052 documents (such as `camt.053` `<BkToCstmrStmt>`) with [`FinTSError::Parse`].
/// - Preserves exact `Decimal` scale with zero floating-point conversion.
/// - Never invents a default currency or copies `<Rpt><CreDtTm>` into `booking_date`.
/// - Preserves every `<TxDtls>` child inside [`Transaction::batch_details`].
/// - Clears any colliding `booking_id` values within the statement.
///
/// # Examples
///
/// ```
/// use rs_fints::BookingIdSource;
/// use rs_fints::formats::camt052::parse_camt052;
/// use rust_decimal::Decimal;
/// use std::str::FromStr;
///
/// let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
/// <Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
///   <BkToCstmrAcctRpt>
///     <Rpt>
///       <Ntry>
///         <Amt Ccy="EUR">19.95</Amt>
///         <CdtDbtInd>DBIT</CdtDbtInd>
///         <Sts><Cd>BOOK</Cd></Sts>
///         <BookgDt><Dt>2026-03-14</Dt></BookgDt>
///         <AcctSvcrRef>REF-001</AcctSvcrRef>
///       </Ntry>
///     </Rpt>
///   </BkToCstmrAcctRpt>
/// </Document>"#;
///
/// let txns = parse_camt052(xml, false, BookingIdSource::CamtEntryAcctSvcrRef)?;
/// assert_eq!(txns.len(), 1);
/// assert_eq!(txns[0].amount, Decimal::from_str("-19.95").unwrap());
/// assert_eq!(txns[0].booking_id.as_deref(), Some("REF-001"));
/// # Ok::<(), rs_fints::FinTSError>(())
/// ```
pub fn parse_camt052(
    xml: &[u8],
    default_pending: bool,
    booking_id_source: BookingIdSource,
) -> Result<Vec<Transaction>> {
    let decoded = decode_xml_to_utf8(xml)?;
    if decoded.bytes().all(|b| b.is_ascii_whitespace()) {
        return Err(FinTSError::Parse("CAMT.052 XML payload is empty".into()));
    }

    let mut reader = Reader::from_str(decoded.as_ref());
    reader.config_mut().trim_text(false);

    let mut stack: Vec<String> = Vec::new();
    let mut text_buf = String::new();
    let mut current_ccy_attr: Option<String> = None;

    let mut saw_root_doc = false;
    let mut saw_acct_rpt = false;

    let mut rpt_cre_dt: Option<Date> = None;
    let mut rpt_acct_ccy: Option<Currency> = None;

    let mut cur_entry: Option<EntryBuilder> = None;
    let mut cur_detail: Option<TxDetailBuilder> = None;

    let mut transactions: Vec<Transaction> = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = local_name(e.name().as_ref())?;
                validate_root(&stack, &local, &mut saw_root_doc, &mut saw_acct_rpt)?;

                current_ccy_attr = extract_attr(&e, "Ccy", reader.decoder())?;
                text_buf.clear();
                stack.push(local.clone());

                if is_path(&stack, &["Document", "BkToCstmrAcctRpt", "Rpt"]) {
                    rpt_cre_dt = None;
                    rpt_acct_ccy = None;
                } else if is_path(&stack, &["Document", "BkToCstmrAcctRpt", "Rpt", "Ntry"]) {
                    cur_entry = Some(EntryBuilder::default());
                } else if is_path(
                    &stack,
                    &[
                        "Document",
                        "BkToCstmrAcctRpt",
                        "Rpt",
                        "Ntry",
                        "NtryDtls",
                        "TxDtls",
                    ],
                ) {
                    cur_detail = Some(TxDetailBuilder::default());
                }
            }
            Ok(Event::Empty(e)) => {
                let local = local_name(e.name().as_ref())?;
                validate_root(&stack, &local, &mut saw_root_doc, &mut saw_acct_rpt)?;
                text_buf.clear();
                current_ccy_attr = None;
            }
            Ok(Event::Text(e)) => {
                let decoded = e
                    .decode()
                    .map_err(|err| FinTSError::Parse(format!("CAMT.052 XML text error: {err}")))?;
                let unescaped = quick_xml::escape::unescape(&decoded)
                    .map_err(|err| FinTSError::Parse(format!("CAMT.052 XML text error: {err}")))?;
                text_buf.push_str(&unescaped);
            }
            Ok(Event::GeneralRef(e)) => {
                let reference = e
                    .decode()
                    .map_err(|err| FinTSError::Parse(format!("CAMT.052 XML text error: {err}")))?;
                let raw_reference = format!("&{reference};");
                let unescaped = quick_xml::escape::unescape(&raw_reference)
                    .map_err(|err| FinTSError::Parse(format!("CAMT.052 XML text error: {err}")))?;
                text_buf.push_str(&unescaped);
            }
            Ok(Event::CData(e)) => {
                let decoded = std::str::from_utf8(e.as_ref()).map_err(|err| {
                    FinTSError::Parse(format!("CAMT.052 XML invalid UTF-8 CDATA: {err}"))
                })?;
                text_buf.push_str(decoded);
            }
            Ok(Event::End(_)) => {
                if let Some(detail) = cur_detail.as_mut() {
                    if let Some(rel) = relative_after(&stack, "TxDtls") {
                        apply_detail_field(detail, rel, &text_buf, current_ccy_attr.as_deref())?;
                    }
                } else if let Some(entry) = cur_entry.as_mut() {
                    if let Some(rel) = relative_after(&stack, "Ntry") {
                        apply_entry_field(entry, rel, &text_buf, current_ccy_attr.as_deref())?;
                    }
                } else if is_path(&stack, &["Document", "BkToCstmrAcctRpt", "Rpt", "CreDtTm"]) {
                    if let Some(date) = parse_iso_date(&text_buf) {
                        rpt_cre_dt = Some(date);
                    }
                } else if is_path(
                    &stack,
                    &["Document", "BkToCstmrAcctRpt", "Rpt", "Acct", "Ccy"],
                ) {
                    let trimmed = text_buf.trim();
                    if !trimmed.is_empty() {
                        rpt_acct_ccy = Some(Currency::new(trimmed).map_err(|e| {
                            FinTSError::Parse(format!("CAMT.052 invalid report Acct/Ccy: {e}"))
                        })?);
                    }
                }

                if is_path(
                    &stack,
                    &[
                        "Document",
                        "BkToCstmrAcctRpt",
                        "Rpt",
                        "Ntry",
                        "NtryDtls",
                        "TxDtls",
                    ],
                ) {
                    if let (Some(entry), Some(detail)) = (cur_entry.as_mut(), cur_detail.take()) {
                        entry.details.push(detail);
                    }
                } else if is_path(&stack, &["Document", "BkToCstmrAcctRpt", "Rpt", "Ntry"])
                    && let Some(entry) = cur_entry.take()
                {
                    let tx = finalize_entry(
                        entry,
                        rpt_cre_dt,
                        rpt_acct_ccy.as_ref(),
                        default_pending,
                        booking_id_source,
                    )?;
                    transactions.push(tx);
                }

                stack.pop();
                text_buf.clear();
                current_ccy_attr = None;
            }
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(FinTSError::Parse(format!(
                    "CAMT.052 XML parse error: {err}"
                )));
            }
            _ => {}
        }
    }

    if !saw_root_doc || !saw_acct_rpt {
        return Err(FinTSError::Parse(
            "CAMT.052 XML missing required <Document><BkToCstmrAcctRpt> root".into(),
        ));
    }

    clear_colliding_booking_ids(&mut transactions);
    Ok(transactions)
}

/// Decode raw CAMT.052 XML bytes to UTF-8, honoring BOMs and `<?xml ... encoding="..."?>`
/// declarations and failing closed on unsupported, conflicting, malformed, or unmappable inputs.
pub(crate) fn decode_xml_to_utf8(xml: &[u8]) -> Result<Cow<'_, str>> {
    // Check 4-byte UTF-32 BOMs before 2-byte UTF-16LE (`FF FE`), which shares the prefix.
    if xml.starts_with(b"\xFF\xFE\x00\x00") || xml.starts_with(b"\x00\x00\xFE\xFF") {
        return Err(FinTSError::Parse(
            "CAMT.052 XML uses unsupported UTF-32 encoding".into(),
        ));
    }

    if let Some(rest) = xml.strip_prefix(b"\xFF\xFE") {
        return decode_utf16(rest, UTF_16LE);
    }
    if let Some(rest) = xml.strip_prefix(b"\xFE\xFF") {
        return decode_utf16(rest, UTF_16BE);
    }
    if xml.starts_with(b"\x3C\x00\x3F\x00") {
        return decode_utf16(xml, UTF_16LE);
    }
    if xml.starts_with(b"\x00\x3C\x00\x3F") {
        return decode_utf16(xml, UTF_16BE);
    }

    if let Some(rest) = xml.strip_prefix(b"\xEF\xBB\xBF") {
        if let Some(label) = parse_xml_decl_encoding(rest)? {
            let declared =
                Encoding::for_label_no_replacement(label.as_bytes()).ok_or_else(|| {
                    FinTSError::Parse(format!(
                        "CAMT.052 XML declares unsupported encoding '{label}'"
                    ))
                })?;
            if declared != UTF_8 {
                return Err(FinTSError::Parse(format!(
                    "CAMT.052 XML declared encoding '{label}' conflicts with UTF-8 BOM"
                )));
            }
        }
        let decoded = std::str::from_utf8(rest).map_err(|err| {
            FinTSError::Parse(format!("CAMT.052 XML contains invalid UTF-8: {err}"))
        })?;
        return Ok(Cow::Borrowed(decoded));
    }

    let encoding = match parse_xml_decl_encoding(xml)? {
        None => UTF_8,
        Some(label) => {
            let enc = Encoding::for_label_no_replacement(label.as_bytes()).ok_or_else(|| {
                FinTSError::Parse(format!(
                    "CAMT.052 XML declares unsupported encoding '{label}'"
                ))
            })?;
            if enc == UTF_16LE || enc == UTF_16BE {
                return Err(FinTSError::Parse(format!(
                    "CAMT.052 XML declares '{label}' in an 8-bit XML declaration"
                )));
            }
            enc
        }
    };

    if encoding == UTF_8 {
        let decoded = std::str::from_utf8(xml).map_err(|err| {
            FinTSError::Parse(format!("CAMT.052 XML contains invalid UTF-8: {err}"))
        })?;
        return Ok(Cow::Borrowed(decoded));
    }

    encoding
        .decode_without_bom_handling_and_without_replacement(xml)
        .ok_or_else(|| {
            FinTSError::Parse(format!(
                "CAMT.052 XML contains unmappable bytes for declared encoding '{}'",
                encoding.name()
            ))
        })
}

fn decode_utf16<'a>(bytes: &'a [u8], encoding: &'static Encoding) -> Result<Cow<'a, str>> {
    let decoded = encoding
        .decode_without_bom_handling_and_without_replacement(bytes)
        .ok_or_else(|| {
            FinTSError::Parse(format!(
                "CAMT.052 XML contains invalid {} byte sequence",
                encoding.name()
            ))
        })?;
    validate_utf16_decl(decoded.as_ref(), encoding)?;
    Ok(decoded)
}

fn validate_utf16_decl(decoded: &str, actual: &'static Encoding) -> Result<()> {
    let Some(label) = parse_xml_decl_encoding(decoded.as_bytes())? else {
        return Ok(());
    };
    if label.trim().eq_ignore_ascii_case("utf-16") {
        return Ok(());
    }
    let declared = Encoding::for_label_no_replacement(label.as_bytes()).ok_or_else(|| {
        FinTSError::Parse(format!(
            "CAMT.052 XML declares unsupported encoding '{label}'"
        ))
    })?;
    if declared != actual {
        return Err(FinTSError::Parse(format!(
            "CAMT.052 XML declared encoding '{label}' conflicts with detected {} encoding",
            actual.name()
        )));
    }
    Ok(())
}

fn parse_xml_decl_encoding(xml: &[u8]) -> Result<Option<String>> {
    let trimmed = xml.trim_ascii_start();
    if !trimmed.starts_with(b"<?xml") {
        return Ok(None);
    }

    match trimmed.get(5) {
        None => {
            return Err(FinTSError::Parse(
                "CAMT.052 XML has unclosed XML declaration".into(),
            ));
        }
        Some(&b) if b.is_ascii_whitespace() || b == b'?' => {}
        Some(_) => {
            // Processing instruction such as `<?xml-stylesheet ...?>`, not an XML declaration.
            return Ok(None);
        }
    }

    let after_open = trimmed
        .strip_prefix(b"<?")
        .ok_or_else(|| FinTSError::Parse("CAMT.052 XML has malformed XML declaration".into()))?;
    let end_pos = after_open
        .windows(2)
        .position(|w| w == b"?>")
        .ok_or_else(|| FinTSError::Parse("CAMT.052 XML has unclosed XML declaration".into()))?;
    let decl_bytes = after_open
        .get(..end_pos)
        .ok_or_else(|| FinTSError::Parse("CAMT.052 XML has malformed XML declaration".into()))?;

    if !decl_bytes.is_ascii() {
        return Err(FinTSError::Parse(
            "CAMT.052 XML declaration contains non-ASCII bytes".into(),
        ));
    }
    if decl_bytes
        .iter()
        .any(|&b| matches!(b, b'<' | b'>' | b'?' | b'/'))
    {
        return Err(FinTSError::Parse(
            "CAMT.052 XML declaration contains invalid syntax".into(),
        ));
    }

    let decl_str = std::str::from_utf8(decl_bytes).map_err(|err| {
        FinTSError::Parse(format!(
            "CAMT.052 XML declaration is not valid ASCII: {err}"
        ))
    })?;

    let mut has_version = false;
    let mut encoding: Option<String> = None;

    for attr_res in BytesStart::from_content(decl_str, 3).attributes() {
        let attr = attr_res.map_err(|err| {
            FinTSError::Parse(format!("CAMT.052 malformed XML declaration: {err}"))
        })?;
        match attr.key.as_ref() {
            b"version" => {
                has_version = true;
            }
            b"encoding" => {
                let val = std::str::from_utf8(attr.value.as_ref()).map_err(|err| {
                    FinTSError::Parse(format!(
                        "CAMT.052 XML declaration encoding is not valid ASCII: {err}"
                    ))
                })?;
                encoding = Some(val.to_owned());
            }
            b"standalone" => {}
            other => {
                let name = String::from_utf8_lossy(other);
                return Err(FinTSError::Parse(format!(
                    "CAMT.052 XML declaration contains unsupported attribute '{name}'"
                )));
            }
        }
    }

    if !has_version {
        return Err(FinTSError::Parse(
            "CAMT.052 XML declaration missing required 'version' attribute".into(),
        ));
    }

    Ok(encoding)
}

fn validate_root(
    stack: &[String],
    local: &str,
    saw_root_doc: &mut bool,
    saw_acct_rpt: &mut bool,
) -> Result<()> {
    if stack.is_empty() {
        if local != "Document" {
            return Err(FinTSError::Parse(format!(
                "expected CAMT.052 root element <Document>, found <{local}>"
            )));
        }
        *saw_root_doc = true;
    } else if stack.len() == 1 && stack[0] == "Document" {
        if local != "BkToCstmrAcctRpt" {
            return Err(FinTSError::Parse(format!(
                "expected CAMT.052 <BkToCstmrAcctRpt>, found <{local}>"
            )));
        }
        *saw_acct_rpt = true;
    }
    Ok(())
}

fn apply_entry_field(
    entry: &mut EntryBuilder,
    rel: &[String],
    text: &str,
    ccy_attr: Option<&str>,
) -> Result<()> {
    let trimmed = text.trim();
    match rel {
        [a] if a == "Amt" => {
            entry.amount = Some(parse_camt_decimal(trimmed, "Ntry/Amt")?);
            if let Some(raw_ccy) = ccy_attr.filter(|c| !c.trim().is_empty()) {
                entry.currency = Some(Currency::new(raw_ccy).map_err(|e| {
                    FinTSError::Parse(format!("CAMT.052 invalid Ntry/Amt Ccy: {e}"))
                })?);
            }
        }
        [a] if a == "CdtDbtInd" => {
            entry.cdt_dbt = Some(CdtDbt::parse(trimmed)?);
        }
        [a] if a == "RvslInd" => {
            entry.reversal = trimmed.eq_ignore_ascii_case("true") || trimmed == "1";
        }
        [a] if a == "Sts" => {
            // CAMT.052.001.02–.07 carries status directly as text inside <Sts>BOOK</Sts>.
            if entry.status.is_none() && !trimmed.is_empty() {
                entry.status = Some(parse_status(trimmed));
            }
        }
        [a, b] if a == "Sts" && b == "Cd" => {
            // CAMT.052.001.08 wraps status inside <Sts><Cd>BOOK</Cd></Sts>.
            if !trimmed.is_empty() {
                entry.status = Some(parse_status(trimmed));
            }
        }
        [a, b] if a == "BookgDt" && (b == "Dt" || b == "DtTm") => {
            if !trimmed.is_empty() {
                entry.booking_date = Some(parse_iso_date_strict(trimmed, "BookgDt")?);
            }
        }
        [a, b] if a == "ValDt" && (b == "Dt" || b == "DtTm") => {
            if !trimmed.is_empty() {
                entry.value_date = Some(parse_iso_date_strict(trimmed, "ValDt")?);
            }
        }
        [a] if a == "AcctSvcrRef" => {
            entry.bank_reference = filter_placeholder(Some(trimmed));
        }
        [a] if a == "AddtlNtryInf" => {
            if !trimmed.is_empty() {
                entry.posting_text = Some(trimmed.to_owned());
            }
        }
        [a, b] if a == "Chrgs" && b == "TtlChrgsAndTaxAmt" => {
            if !trimmed.is_empty()
                && let Some(raw_ccy) = ccy_attr.filter(|c| !c.trim().is_empty())
                && let Ok(ccy) = Currency::new(raw_ccy)
            {
                let amt = parse_camt_decimal(trimmed, "Chrgs/TtlChrgsAndTaxAmt")?;
                entry.fees = Some(Money::new(amt, ccy));
            }
        }
        _ => {}
    }
    Ok(())
}

fn apply_detail_field(
    detail: &mut TxDetailBuilder,
    rel: &[String],
    text: &str,
    ccy_attr: Option<&str>,
) -> Result<()> {
    let trimmed = text.trim();
    let names: Vec<&str> = rel.iter().map(String::as_str).collect();

    match names.as_slice() {
        ["Amt"] | ["AmtDtls", "TxAmt", "Amt"] => {
            if !trimmed.is_empty() {
                detail.amount = Some(parse_camt_decimal(trimmed, "TxDtls/Amt")?);
                if let Some(raw_ccy) = ccy_attr.filter(|c| !c.trim().is_empty()) {
                    detail.currency = Some(Currency::new(raw_ccy).map_err(|e| {
                        FinTSError::Parse(format!("CAMT.052 invalid TxDtls/Amt Ccy: {e}"))
                    })?);
                }
            }
        }
        ["AmtDtls", "InstdAmt", "Amt"] => {
            if !trimmed.is_empty()
                && let Some(raw_ccy) = ccy_attr.filter(|c| !c.trim().is_empty())
                && let Ok(ccy) = Currency::new(raw_ccy)
            {
                let amt = parse_camt_decimal(trimmed, "TxDtls/AmtDtls/InstdAmt/Amt")?;
                detail.original_amount = Some(Money::new(amt, ccy));
            }
        }
        ["Chrgs", "TtlChrgsAndTaxAmt"] | ["Chrgs", "Rcrd", "Amt"] => {
            if detail.fees.is_none()
                && !trimmed.is_empty()
                && let Some(raw_ccy) = ccy_attr.filter(|c| !c.trim().is_empty())
                && let Ok(ccy) = Currency::new(raw_ccy)
            {
                let amt = parse_camt_decimal(trimmed, "TxDtls/Chrgs")?;
                detail.fees = Some(Money::new(amt, ccy));
            }
        }
        ["CdtDbtInd"] => {
            if !trimmed.is_empty() {
                detail.cdt_dbt = Some(CdtDbt::parse(trimmed)?);
            }
        }
        ["Refs", "EndToEndId"] => {
            detail.end_to_end_id = filter_placeholder(Some(trimmed));
        }
        ["Refs", "MndtId"] => {
            detail.mandate_id = filter_placeholder(Some(trimmed));
        }
        ["Refs", "AcctSvcrRef"] => {
            detail.bank_reference = filter_placeholder(Some(trimmed));
        }
        // Debtor name (.02-.07 and .08)
        ["RltdPties", "Dbtr", "Nm"] | ["RltdPties", "Dbtr", "Pty", "Nm"] => {
            detail.debtor.name = filter_placeholder(Some(trimmed));
        }
        ["RltdPties", "DbtrAcct", "Id", "IBAN"] => {
            detail.debtor.iban = filter_placeholder(Some(trimmed));
        }
        ["RltdPties", "DbtrAcct", "Id", "Othr", "Id"] => {
            if detail.debtor.iban.is_none() {
                detail.debtor.account_number = filter_placeholder(Some(trimmed));
            }
        }
        ["RltdPties", "Dbtr", "Id", "PrvtId", "Othr", "Id"]
        | ["RltdPties", "Dbtr", "Pty", "Id", "PrvtId", "Othr", "Id"] => {
            detail.debtor_id = filter_placeholder(Some(trimmed));
        }
        // Creditor name (.02-.07 and .08)
        ["RltdPties", "Cdtr", "Nm"] | ["RltdPties", "Cdtr", "Pty", "Nm"] => {
            detail.creditor.name = filter_placeholder(Some(trimmed));
        }
        ["RltdPties", "CdtrAcct", "Id", "IBAN"] => {
            detail.creditor.iban = filter_placeholder(Some(trimmed));
        }
        ["RltdPties", "CdtrAcct", "Id", "Othr", "Id"] => {
            if detail.creditor.iban.is_none() {
                detail.creditor.account_number = filter_placeholder(Some(trimmed));
            }
        }
        ["RltdPties", "Cdtr", "Id", "PrvtId", "Othr", "Id"]
        | ["RltdPties", "Cdtr", "Pty", "Id", "PrvtId", "Othr", "Id"] => {
            detail.creditor_id = filter_placeholder(Some(trimmed));
        }
        // Related agents BIC / BICFI
        ["RltdAgts", "DbtrAgt", "FinInstnId", "BIC"]
        | ["RltdAgts", "DbtrAgt", "FinInstnId", "BICFI"] => {
            detail.debtor.bic = filter_placeholder(Some(trimmed));
        }
        ["RltdAgts", "CdtrAgt", "FinInstnId", "BIC"]
        | ["RltdAgts", "CdtrAgt", "FinInstnId", "BICFI"] => {
            detail.creditor.bic = filter_placeholder(Some(trimmed));
        }
        ["Purp", "Cd"] => {
            detail.purpose_code = filter_placeholder(Some(trimmed));
        }
        ["RmtInf", "Ustrd"] if !trimmed.is_empty() => {
            detail.ustrd_parts.push(trimmed.to_owned());
        }
        _ => {}
    }

    Ok(())
}

fn finalize_entry(
    entry: EntryBuilder,
    rpt_cre_dt: Option<Date>,
    rpt_acct_ccy: Option<&Currency>,
    default_pending: bool,
    booking_id_source: BookingIdSource,
) -> Result<Transaction> {
    let raw_amount = entry
        .amount
        .ok_or_else(|| FinTSError::Parse("CAMT.052 <Ntry> missing required <Amt>".into()))?;
    let cdt_dbt = entry
        .cdt_dbt
        .ok_or_else(|| FinTSError::Parse("CAMT.052 <Ntry> missing required <CdtDbtInd>".into()))?;
    let amount = cdt_dbt.apply(raw_amount);

    let currency = entry.currency.or_else(|| rpt_acct_ccy.cloned());

    let status = entry.status.unwrap_or_else(|| {
        if default_pending {
            TransactionStatus::Pending
        } else {
            TransactionStatus::Unknown(String::new())
        }
    });

    let report_date_fallback = if status == TransactionStatus::Pending
        && entry.booking_date.is_none()
        && entry.value_date.is_none()
    {
        rpt_cre_dt
    } else {
        None
    };

    let booking_id = if booking_id_source == BookingIdSource::CamtEntryAcctSvcrRef
        && status == TransactionStatus::Booked
    {
        entry.bank_reference.clone()
    } else {
        None
    };

    let mut original_amount = entry.original_amount;
    let mut fees = entry.fees;
    let is_single = entry.details.len() == 1;
    let mut batch_details = Vec::with_capacity(entry.details.len());

    for d_builder in entry.details {
        let (detail, d_orig, d_fees) = d_builder.finish(cdt_dbt);
        if is_single {
            if original_amount.is_none() {
                original_amount = d_orig;
            }
            if fees.is_none() {
                fees = d_fees;
            }
        }
        batch_details.push(detail);
    }

    let mut bank_reference = entry.bank_reference;
    let mut counterparty = None;
    let mut remittance = None;
    let mut end_to_end_id = None;
    let mut mandate_id = None;
    let mut creditor_id = None;
    let mut debtor_id = None;
    let mut purpose_code = None;

    if is_single {
        let d = &batch_details[0];
        counterparty = d.counterparty.clone();
        remittance = d.remittance.clone();
        end_to_end_id = d.end_to_end_id.clone();
        mandate_id = d.mandate_id.clone();
        creditor_id = d.creditor_id.clone();
        debtor_id = d.debtor_id.clone();
        purpose_code = d.purpose_code.clone();
        if bank_reference.is_none() {
            bank_reference = d.bank_reference.clone();
        }
    } else {
        // Multi-<TxDtls> batch booking: do not merge child-specific original_amount/fees
        // unless present at entry level, and keep every child intact in batch_details.
    }

    Ok(Transaction {
        booking_date: entry.booking_date,
        value_date: entry.value_date,
        report_date_fallback,
        amount,
        currency,
        status,
        reversal: entry.reversal,
        counterparty,
        remittance,
        posting_text: entry.posting_text,
        bank_reference,
        booking_id,
        end_to_end_id,
        mandate_id,
        creditor_id,
        debtor_id,
        purpose_code,
        gvc: None,
        prima_nota: None,
        original_amount,
        fees,
        batch_details,
    })
}

fn parse_status(raw: &str) -> TransactionStatus {
    match raw.trim() {
        "BOOK" => TransactionStatus::Booked,
        "PDNG" => TransactionStatus::Pending,
        "INFO" => TransactionStatus::Info,
        other => TransactionStatus::Unknown(other.to_owned()),
    }
}

fn parse_camt_decimal(raw: &str, field: &str) -> Result<Decimal> {
    if raw.is_empty() {
        return Err(FinTSError::Parse(format!(
            "CAMT.052 empty decimal in {field}"
        )));
    }
    Decimal::from_str(raw).map_err(|err| {
        FinTSError::Parse(format!(
            "CAMT.052 invalid decimal '{raw}' in {field}: {err}"
        ))
    })
}

fn parse_iso_date(raw: &str) -> Option<Date> {
    let s = raw.trim();
    if s.len() < 10 {
        return None;
    }
    let b = s.as_bytes();
    if b[4] != b'-'
        || b[7] != b'-'
        || !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let year: i16 = s[0..4].parse().ok()?;
    let month: i8 = s[5..7].parse().ok()?;
    let day: i8 = s[8..10].parse().ok()?;
    Date::new(year, month, day).ok()
}

fn parse_iso_date_strict(raw: &str, field: &str) -> Result<Date> {
    parse_iso_date(raw)
        .ok_or_else(|| FinTSError::Parse(format!("CAMT.052 invalid date '{raw}' in {field}")))
}

fn local_name(raw: &[u8]) -> Result<String> {
    let s = std::str::from_utf8(raw)
        .map_err(|e| FinTSError::Parse(format!("CAMT.052 non-UTF8 tag name: {e}")))?;
    Ok(s.rsplit(':').next().unwrap_or(s).to_owned())
}

fn extract_attr(e: &BytesStart<'_>, target: &str, decoder: Decoder) -> Result<Option<String>> {
    for attr_res in e.attributes() {
        let attr = attr_res
            .map_err(|err| FinTSError::Parse(format!("CAMT.052 malformed XML attribute: {err}")))?;
        let key = local_name(attr.key.as_ref())?;
        if key == target {
            let val = attr
                .decoded_and_normalized_value(XmlVersion::Implicit1_0, decoder)
                .map_err(|err| {
                    FinTSError::Parse(format!("CAMT.052 invalid attribute value: {err}"))
                })?;
            return Ok(Some(val.into_owned()));
        }
    }
    Ok(None)
}

fn is_path(stack: &[String], expected: &[&str]) -> bool {
    stack.len() == expected.len() && stack.iter().zip(expected.iter()).all(|(a, &b)| a == b)
}

fn relative_after<'a>(stack: &'a [String], anchor: &str) -> Option<&'a [String]> {
    let idx = stack.iter().rposition(|s| s == anchor)?;
    Some(&stack[idx + 1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_camt052_v02_and_v08_including_status_pty_batch_and_pending_fallback() {
        let xml_v08 = br#"<?xml version="1.0" encoding="UTF-8"?>
<ns:Document xmlns:ns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <ns:BkToCstmrAcctRpt>
    <ns:Rpt>
      <ns:CreDtTm>2026-03-15T10:20:30+01:00</ns:CreDtTm>
      <ns:Acct>
        <ns:Ccy>EUR</ns:Ccy>
      </ns:Acct>
      <ns:Ntry>
        <ns:Amt Ccy="EUR">1234.50</ns:Amt>
        <ns:CdtDbtInd>CRDT</ns:CdtDbtInd>
        <ns:Sts><ns:Cd>BOOK</ns:Cd></ns:Sts>
        <ns:BookgDt><ns:Dt>2026-03-14</ns:Dt></ns:BookgDt>
        <ns:ValDt><ns:Dt>2026-03-14</ns:Dt></ns:ValDt>
        <ns:AcctSvcrRef>BANK-REF-001</ns:AcctSvcrRef>
        <ns:NtryDtls>
          <ns:TxDtls>
            <ns:Refs>
              <ns:EndToEndId>E2E-SALARY</ns:EndToEndId>
              <ns:MndtId>NOTPROVIDED</ns:MndtId>
            </ns:Refs>
            <ns:RltdPties>
              <ns:Dbtr><ns:Pty><ns:Nm>Acme GmbH</ns:Nm></ns:Pty></ns:Dbtr>
              <ns:DbtrAcct><ns:Id><ns:IBAN>DE89370400440532013000</ns:IBAN></ns:Id></ns:DbtrAcct>
            </ns:RltdPties>
            <ns:RltdAgts>
              <ns:DbtrAgt><ns:FinInstnId><ns:BICFI>COBADEFFXXX</ns:BICFI></ns:FinInstnId></ns:DbtrAgt>
            </ns:RltdAgts>
            <ns:Purp><ns:Cd>SALA</ns:Cd></ns:Purp>
            <ns:RmtInf><ns:Ustrd>Salary</ns:Ustrd><ns:Ustrd>March 2026</ns:Ustrd></ns:RmtInf>
          </ns:TxDtls>
        </ns:NtryDtls>
        <ns:AddtlNtryInf>Gutschrift</ns:AddtlNtryInf>
      </ns:Ntry>
      <ns:Ntry>
        <ns:Amt>49.990</ns:Amt>
        <ns:CdtDbtInd>DBIT</ns:CdtDbtInd>
        <ns:RvslInd>true</ns:RvslInd>
        <ns:Sts><ns:Cd>PDNG</ns:Cd></ns:Sts>
        <ns:AcctSvcrRef>PEND-REF-002</ns:AcctSvcrRef>
      </ns:Ntry>
    </ns:Rpt>
  </ns:BkToCstmrAcctRpt>
</ns:Document>"#;

        let txns = parse_camt052(xml_v08, false, BookingIdSource::CamtEntryAcctSvcrRef).unwrap();
        assert_eq!(txns.len(), 2);

        let t0 = &txns[0];
        assert_eq!(t0.amount, Decimal::from_str("1234.50").unwrap());
        assert_eq!(t0.amount.scale(), 2);
        assert_eq!(t0.currency.as_ref().map(Currency::as_str), Some("EUR"));
        assert_eq!(t0.status, TransactionStatus::Booked);
        assert_eq!(t0.booking_date, Some(Date::constant(2026, 3, 14)));
        assert_eq!(t0.report_date_fallback, None);
        assert_eq!(t0.booking_id.as_deref(), Some("BANK-REF-001"));
        assert_eq!(t0.end_to_end_id.as_deref(), Some("E2E-SALARY"));
        assert_eq!(t0.mandate_id, None);
        assert_eq!(t0.purpose_code.as_deref(), Some("SALA"));
        assert_eq!(t0.remittance.as_deref(), Some("Salary March 2026"));
        assert_eq!(t0.posting_text.as_deref(), Some("Gutschrift"));
        let cp = t0.counterparty.as_ref().unwrap();
        assert_eq!(cp.name.as_deref(), Some("Acme GmbH"));
        assert_eq!(cp.iban.as_deref(), Some("DE89370400440532013000"));
        assert_eq!(cp.bic.as_deref(), Some("COBADEFFXXX"));
        assert_eq!(t0.batch_details.len(), 1);

        let t1 = &txns[1];
        assert_eq!(t1.amount, Decimal::from_str("-49.990").unwrap());
        assert_eq!(t1.amount.scale(), 3);
        assert_eq!(t1.currency.as_ref().map(Currency::as_str), Some("EUR"));
        assert_eq!(t1.status, TransactionStatus::Pending);
        assert!(t1.reversal);
        assert_eq!(t1.booking_date, None);
        assert_eq!(t1.value_date, None);
        assert_eq!(t1.report_date_fallback, Some(Date::constant(2026, 3, 15)));
        // Pending entries must NOT get booking_id even when BookingIdSource is CamtEntryAcctSvcrRef
        assert_eq!(t1.booking_id, None);
    }

    #[test]
    fn preserves_all_multi_txdtls_batch_children_and_clears_colliding_booking_ids() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.02">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Ntry>
        <Amt>300.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts>BOOK</Sts>
        <BookgDt><Dt>2026-04-01</Dt></BookgDt>
        <AcctSvcrRef>COLLIDE-1</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <AmtDtls><TxAmt><Amt Ccy="EUR">100.00</Amt></TxAmt></AmtDtls>
            <Refs><EndToEndId>BATCH-A</EndToEndId><MndtId>M-A</MndtId></Refs>
            <RltdPties>
              <Cdtr>
                <Nm>Supplier A</Nm>
                <Id><PrvtId><Othr><Id>DE98ZZZ09999999999</Id></Othr></PrvtId></Id>
              </Cdtr>
            </RltdPties>
            <RmtInf><Ustrd>Invoice A</Ustrd></RmtInf>
          </TxDtls>
          <TxDtls>
            <AmtDtls><TxAmt><Amt Ccy="EUR">200.00</Amt></TxAmt></AmtDtls>
            <Refs><EndToEndId>BATCH-B</EndToEndId></Refs>
            <RltdPties><Cdtr><Nm>Supplier B</Nm></Cdtr></RltdPties>
            <RmtInf><Ustrd>Invoice B</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
      <Ntry>
        <Amt>5.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts>BOOK</Sts>
        <AcctSvcrRef>COLLIDE-1</AcctSvcrRef>
      </Ntry>
      <Ntry>
        <Amt>7.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts>WEIRD</Sts>
        <AcctSvcrRef>UNIQUE-REF</AcctSvcrRef>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

        let txns = parse_camt052(xml, false, BookingIdSource::CamtEntryAcctSvcrRef).unwrap();
        assert_eq!(txns.len(), 3);

        // No currency anywhere on Ntry or Rpt/Acct -> must stay None (never "EUR")
        assert_eq!(txns[0].currency, None);
        assert_eq!(txns[0].amount, Decimal::from_str("-300.00").unwrap());
        assert_eq!(txns[0].batch_details.len(), 2);
        assert_eq!(
            txns[0].batch_details[0].amount,
            Some(Decimal::from_str("-100.00").unwrap())
        );
        assert_eq!(
            txns[0].batch_details[0].creditor_id.as_deref(),
            Some("DE98ZZZ09999999999")
        );
        assert_eq!(
            txns[0].batch_details[1].amount,
            Some(Decimal::from_str("-200.00").unwrap())
        );
        assert_eq!(
            txns[0].batch_details[1].remittance.as_deref(),
            Some("Invoice B")
        );

        // Colliding booking IDs cleared on both Booked entries while bank_reference remains intact
        assert_eq!(txns[0].booking_id, None);
        assert_eq!(txns[1].booking_id, None);
        assert_eq!(txns[0].bank_reference.as_deref(), Some("COLLIDE-1"));
        assert_eq!(txns[1].bank_reference.as_deref(), Some("COLLIDE-1"));

        // Unknown status preserved verbatim and never assigned booking_id
        assert_eq!(txns[2].status, TransactionStatus::Unknown("WEIRD".into()));
        assert_eq!(txns[2].booking_id, None);
    }

    #[test]
    fn rejects_camt053_and_arbitrary_xml() {
        let camt053 = br#"<Document><BkToCstmrStmt><Stmt/></BkToCstmrStmt></Document>"#;
        assert!(matches!(
            parse_camt052(camt053, false, BookingIdSource::None),
            Err(FinTSError::Parse(_))
        ));

        let other = br#"<html/>"#;
        assert!(matches!(
            parse_camt052(other, false, BookingIdSource::None),
            Err(FinTSError::Parse(_))
        ));
    }
}
