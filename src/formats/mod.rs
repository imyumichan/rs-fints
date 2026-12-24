//! Exact-decimal financial statement parsers (`CAMT.052`, `MT940`/`MT942`, and DK SEPA `:86:`).
//!
//! All monetary amounts are parsed strictly into `rust_decimal::Decimal` with zero floating-point
//! conversion, missing currencies remain `None`, missing dates remain `None`, unknown statuses are
//! preserved as [`TransactionStatus::Unknown`], and multi-`<TxDtls>` batch CAMT entries preserve
//! every child detail in [`Transaction::batch_details`].

pub mod camt052;
pub mod mt940;
pub mod tag86;

use std::collections::HashMap;

use jiff::civil::Date;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::types::{Currency, Money};

/// Wire format of a raw statement document returned by the bank.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StatementFormat {
    /// ISO 20022 `camt.052.001.02`–`.08` XML account report (`HICAZ`).
    Camt052,
    /// Legacy SWIFT MT940 booked statement (`HIKAZ` DE 1).
    Mt940,
    /// Legacy SWIFT MT942 intraday/pending statement (`HIKAZ` DE 2).
    Mt942,
}

/// Verbatim raw statement payload returned by the bank alongside parsed transactions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawDocument {
    /// Format of the raw statement bytes.
    pub format: StatementFormat,
    /// `true` when the bank returned this payload in the pending/intraday slot.
    pub pending: bool,
    /// Raw bytes exactly as received from the FinTS segment.
    pub bytes: Vec<u8>,
}

/// Booking status of a parsed transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransactionStatus {
    /// Permanently booked entry (`BOOK` in CAMT, booked `HIKAZ` DE 1 in MT940).
    Booked,
    /// Intraday / pending / unbooked entry (`PDNG` in CAMT, `HIKAZ` DE 2 / MT942).
    Pending,
    /// Informational entry (`INFO` in CAMT).
    Info,
    /// Unrecognized or omitted status code preserved verbatim.
    Unknown(String),
}

/// Counterparty identification extracted from CAMT `<RltdPties>`/`<RltdAgts>` or MT940 `:86:`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counterparty {
    /// Counterparty display name.
    pub name: Option<String>,
    /// Counterparty IBAN.
    pub iban: Option<String>,
    /// Counterparty BIC / SWIFT code.
    pub bic: Option<String>,
    /// National account number (when no IBAN is present).
    pub account_number: Option<String>,
    /// German Bankleitzahl (when no BIC is present).
    pub blz: Option<String>,
}

impl Counterparty {
    /// Returns `true` when all counterparty fields are `None`.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.name.is_none()
            && self.iban.is_none()
            && self.bic.is_none()
            && self.account_number.is_none()
            && self.blz.is_none()
    }
}

/// Individual child transaction detail extracted from a CAMT `<TxDtls>` element.
///
/// Multi-`<TxDtls>` batch entries preserve every child detail in [`Transaction::batch_details`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxDetail {
    /// Signed child transaction amount, if reported on `<TxDtls>`.
    pub amount: Option<Decimal>,
    /// Child currency code, if reported.
    pub currency: Option<Currency>,
    /// Counterparty of this individual child transaction.
    pub counterparty: Option<Counterparty>,
    /// Remittance / purpose text (`<RmtInf><Ustrd>`).
    pub remittance: Option<String>,
    /// SEPA End-to-End ID (`<EndToEndId>`).
    pub end_to_end_id: Option<String>,
    /// SEPA Direct Debit Mandate ID (`<MndtId>`).
    pub mandate_id: Option<String>,
    /// SEPA Creditor Identifier (`<Cdtr><Id><PrvtId><Othr><Id>`).
    pub creditor_id: Option<String>,
    /// SEPA Debtor Identifier (`<Dbtr><Id><PrvtId><Othr><Id>`).
    pub debtor_id: Option<String>,
    /// ISO 20022 external purpose code (`<Purp><Cd>`).
    pub purpose_code: Option<String>,
    /// Bank-assigned reference (`<Refs><AcctSvcrRef>`).
    pub bank_reference: Option<String>,
}

/// Normalized bank account transaction parsed from CAMT.052 or MT940/MT942.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    /// Booking date (`Buchungstag`), if provided by the bank.
    pub booking_date: Option<Date>,
    /// Value date (`Wertstellung` / `Valuta`), if provided by the bank.
    pub value_date: Option<Date>,
    /// Report creation date fallback populated **only** when a pending entry lacked both
    /// `booking_date` and `value_date` and `<Rpt><CreDtTm>` was present.
    pub report_date_fallback: Option<Date>,
    /// Signed exact decimal amount (negative = debit, positive = credit; exact scale preserved).
    pub amount: Decimal,
    /// ISO 4217 currency code, or `None` if absent from the bank statement (never defaulted).
    pub currency: Option<Currency>,
    /// Booking status (`Booked`, `Pending`, `Info`, or `Unknown`).
    pub status: TransactionStatus,
    /// `true` for reversal / cancellation entries (`<RvslInd>true</RvslInd>`, `RC`/`RD`).
    pub reversal: bool,
    /// Counterparty information, if available at entry level (or promoted from a single `<TxDtls>`).
    pub counterparty: Option<Counterparty>,
    /// Human-readable remittance / payment purpose text.
    pub remittance: Option<String>,
    /// Bank posting text (`Buchungstext`, e.g. `:86:?00` or `<AddtlNtryInf>`).
    pub posting_text: Option<String>,
    /// Bank-assigned reference (`<AcctSvcrRef>` or `:61:` `//` reference).
    pub bank_reference: Option<String>,
    /// Booking ID populated only when the configured profile's [`crate::BookingIdSource`]
    /// enables it (off by default) and it is collision-free within the fetched statement;
    /// stability across fetches is not guaranteed.
    pub booking_id: Option<String>,
    /// SEPA End-to-End ID (`EREF+` / `<EndToEndId>`).
    pub end_to_end_id: Option<String>,
    /// SEPA Mandate ID (`MREF+` / `<MndtId>`).
    pub mandate_id: Option<String>,
    /// SEPA Creditor ID (`CRED+`).
    pub creditor_id: Option<String>,
    /// SEPA Debtor ID (`DEBT+`).
    pub debtor_id: Option<String>,
    /// ISO 20022 external purpose code (`PURP+` / `<Purp><Cd>`).
    pub purpose_code: Option<String>,
    /// German Geschäftsvorfallcode (3-digit GVC from MT940 `:86:`).
    pub gvc: Option<String>,
    /// German Prima-Nota reference (`:86:?10`).
    pub prima_nota: Option<String>,
    /// Original instructed foreign-currency amount (`OAMT+` / `<InstdAmt>`), if reported.
    pub original_amount: Option<Money>,
    /// Transaction fees / charges (`COAM+` / `<Chrgs>`), if reported.
    pub fees: Option<Money>,
    /// All `<TxDtls>` child entries from a CAMT `<Ntry>` (preserving every child in batch bookings).
    pub batch_details: Vec<TxDetail>,
}

/// Completeness indicator returned alongside fetched statements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FetchCompleteness {
    /// All requested pages were fetched without error and within the bank's history horizon.
    Complete,
    /// Requested `from` date extends earlier than the bank's advertised history retention.
    TruncatedByBankHistory {
        /// Maximum history retention in days advertised by the bank's BPD.
        days_stored: u32,
    },
    /// Pagination failed after at least one page succeeded; already-fetched pages are preserved.
    PartialFailure {
        /// Number of pages successfully fetched and parsed before the failure.
        pages_fetched: usize,
        /// Diagnostic error description for the failed page.
        error: String,
    },
}

/// Result of a statement fetch (`HKCAZ` or `HKKAZ`), pairing parsed transactions with raw payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementResult {
    /// Parsed normalized transactions across all fetched pages.
    pub transactions: Vec<Transaction>,
    /// Raw verbatim statement documents received from the bank.
    pub raw_documents: Vec<RawDocument>,
    /// Whether the fetch completed fully, hit the bank's history horizon, or failed mid-pagination.
    pub completeness: FetchCompleteness,
}

/// Trim whitespace and filter out standard FinTS/SEPA placeholder tokens
/// (`"NOTPROVIDED"`, `"NONREF"`, case-insensitive) or empty strings.
#[must_use]
pub fn filter_placeholder(s: Option<&str>) -> Option<String> {
    let trimmed = s?.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("NOTPROVIDED")
        || trimmed.eq_ignore_ascii_case("NONREF")
    {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Clear `booking_id` on every transaction whose `booking_id` collides with another entry
/// in the same statement, emitting a warning via `tracing::warn!`.
pub fn clear_colliding_booking_ids(txns: &mut [Transaction]) {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for tx in txns.iter() {
        if let Some(id) = &tx.booking_id {
            *counts.entry(id.clone()).or_insert(0) += 1;
        }
    }

    let colliding_count = counts.values().filter(|&&n| n > 1).count();
    if colliding_count == 0 {
        return;
    }

    tracing::warn!(
        colliding_ids = colliding_count,
        "clearing colliding booking_id values within statement"
    );

    for tx in txns.iter_mut() {
        if let Some(id) = &tx.booking_id
            && counts.get(id).copied().unwrap_or(0) > 1
        {
            tx.booking_id = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn filter_placeholder_strips_empty_and_known_sentinels() {
        assert_eq!(filter_placeholder(None), None);
        assert_eq!(filter_placeholder(Some("   ")), None);
        assert_eq!(filter_placeholder(Some("NOTPROVIDED")), None);
        assert_eq!(filter_placeholder(Some("  notprovided  ")), None);
        assert_eq!(filter_placeholder(Some("NONREF")), None);
        assert_eq!(filter_placeholder(Some("nonref")), None);
        assert_eq!(
            filter_placeholder(Some("  REF-123  ")),
            Some("REF-123".into())
        );
    }

    #[test]
    fn clear_colliding_booking_ids_clears_only_duplicates() {
        let make_tx = |id: Option<&str>| Transaction {
            booking_date: None,
            value_date: None,
            report_date_fallback: None,
            amount: Decimal::from_str("10.00").unwrap(),
            currency: None,
            status: TransactionStatus::Booked,
            reversal: false,
            counterparty: None,
            remittance: None,
            posting_text: None,
            bank_reference: None,
            booking_id: id.map(str::to_owned),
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
        };

        let mut txns = vec![
            make_tx(Some("DUP-1")),
            make_tx(Some("UNIQUE-1")),
            make_tx(Some("DUP-1")),
            make_tx(None),
        ];

        clear_colliding_booking_ids(&mut txns);

        assert_eq!(txns[0].booking_id, None);
        assert_eq!(txns[1].booking_id.as_deref(), Some("UNIQUE-1"));
        assert_eq!(txns[2].booking_id, None);
        assert_eq!(txns[3].booking_id, None);
    }
}
