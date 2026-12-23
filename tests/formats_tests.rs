//! Exact-decimal contract tests and proptest fuzz suites for CAMT.052, MT940/MT942,
//! and structured DK SEPA `:86:` statement parsers.

use std::str::FromStr;

use jiff::civil::Date;
use proptest::prelude::*;
use rs_fints::formats::camt052::parse_camt052;
use rs_fints::formats::mt940::parse_mt940;
use rs_fints::formats::tag86::parse_tag86;
use rs_fints::{BookingIdSource, Currency, FinTSError, Money, TransactionStatus};
use rust_decimal::Decimal;

#[test]
fn camt052_preserves_exact_decimal_precision_across_0_2_3_decimals_and_huge_amounts() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Ntry>
        <Amt Ccy="JPY">150000</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">1234.50</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
      </Ntry>
      <Ntry>
        <Amt Ccy="KWD">42.125</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
      </Ntry>
      <Ntry>
        <Amt Ccy="KWD">99999999999999999.123</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

    let txns = parse_camt052(xml, false, BookingIdSource::None).unwrap();
    assert_eq!(txns.len(), 4);

    // 0-decimal JPY
    assert_eq!(txns[0].amount, Decimal::from_str("150000").unwrap());
    assert_eq!(txns[0].amount.scale(), 0);
    assert_eq!(txns[0].currency.as_ref().map(Currency::as_str), Some("JPY"));

    // 2-decimal EUR (trailing zero preserved)
    assert_eq!(txns[1].amount, Decimal::from_str("-1234.50").unwrap());
    assert_eq!(txns[1].amount.scale(), 2);
    assert_eq!(txns[1].amount.to_string(), "-1234.50");
    assert_eq!(txns[1].currency.as_ref().map(Currency::as_str), Some("EUR"));

    // 3-decimal KWD
    assert_eq!(txns[2].amount, Decimal::from_str("42.125").unwrap());
    assert_eq!(txns[2].amount.scale(), 3);
    assert_eq!(txns[2].currency.as_ref().map(Currency::as_str), Some("KWD"));

    // Huge amount exceeding i64::MAX / 100 and f64 53-bit significand precision
    assert_eq!(
        txns[3].amount,
        Decimal::from_str("-99999999999999999.123").unwrap()
    );
    assert_eq!(txns[3].amount.scale(), 3);
    assert_eq!(txns[3].amount.to_string(), "-99999999999999999.123");
}

#[test]
fn camt052_handles_missing_currency_missing_dates_pending_fallback_unknown_status_and_reversals() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.02">
  <BkToCstmrAcctRpt>
    <Rpt>
      <CreDtTm>2026-04-10T09:30:00Z</CreDtTm>
      <Ntry>
        <Amt>75.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts>BOOK</Sts>
      </Ntry>
      <Ntry>
        <Amt>19.95</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <RvslInd>true</RvslInd>
        <Sts>PDNG</Sts>
      </Ntry>
      <Ntry>
        <Amt Ccy="CHF">5.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts>PDNG</Sts>
        <ValDt><Dt>2026-04-09</Dt></ValDt>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">1.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts>HOLD</Sts>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">0.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts>INFO</Sts>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

    let txns = parse_camt052(xml, false, BookingIdSource::None).unwrap();
    assert_eq!(txns.len(), 5);

    // 1. Missing currency remains None; booked entry with missing dates does NOT get report_date_fallback
    assert_eq!(txns[0].currency, None);
    assert_eq!(txns[0].booking_date, None);
    assert_eq!(txns[0].value_date, None);
    assert_eq!(txns[0].report_date_fallback, None);
    assert_eq!(txns[0].status, TransactionStatus::Booked);
    assert!(!txns[0].reversal);

    // 2. Pending entry without dates populates report_date_fallback, keeping booking_date None; RvslInd true
    assert_eq!(txns[1].currency, None);
    assert_eq!(txns[1].booking_date, None);
    assert_eq!(txns[1].value_date, None);
    assert_eq!(
        txns[1].report_date_fallback,
        Some(Date::constant(2026, 4, 10))
    );
    assert_eq!(txns[1].status, TransactionStatus::Pending);
    assert!(txns[1].reversal);

    // 3. Pending entry WITH value_date does NOT set report_date_fallback
    assert_eq!(txns[2].value_date, Some(Date::constant(2026, 4, 9)));
    assert_eq!(txns[2].report_date_fallback, None);

    // 4. Unknown status preserved verbatim
    assert_eq!(txns[3].status, TransactionStatus::Unknown("HOLD".into()));

    // 5. INFO status preserved, zero debit remains exact zero
    assert_eq!(txns[4].status, TransactionStatus::Info);
    assert!(txns[4].amount.is_zero());
}

#[test]
fn camt052_rejects_camt053_and_invalid_roots() {
    let camt053 = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08">
  <BkToCstmrStmt>
    <Stmt/>
  </BkToCstmrStmt>
</Document>"#;
    assert!(matches!(
        parse_camt052(camt053, false, BookingIdSource::None),
        Err(FinTSError::Parse(_))
    ));

    let wrong_root = b"<NotADocument><BkToCstmrAcctRpt/></NotADocument>";
    assert!(matches!(
        parse_camt052(wrong_root, false, BookingIdSource::None),
        Err(FinTSError::Parse(_))
    ));
}

#[test]
fn camt052_batch_preserves_all_three_txdtls_and_clears_colliding_booking_ids() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">300.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-20</Dt></BookgDt>
        <AcctSvcrRef>BATCH-UNIQ-1</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <Refs><EndToEndId>E2E-1</EndToEndId><AcctSvcrRef>CHILD-REF-1</AcctSvcrRef></Refs>
            <Amt Ccy="EUR">100.00</Amt>
            <RltdPties>
              <Cdtr><Pty><Nm>Supplier Alpha</Nm></Pty></Cdtr>
              <CdtrAcct><Id><IBAN>DE00100000000000000011</IBAN></Id></CdtrAcct>
            </RltdPties>
            <RmtInf><Ustrd>Invoice 1</Ustrd></RmtInf>
          </TxDtls>
          <TxDtls>
            <Refs><EndToEndId>E2E-2</EndToEndId><MndtId>MNDT-2</MndtId></Refs>
            <Amt Ccy="EUR">125.50</Amt>
            <RltdPties>
              <Cdtr><Pty><Nm>Supplier Beta</Nm></Pty></Cdtr>
              <CdtrAcct><Id><IBAN>DE00100000000000000022</IBAN></Id></CdtrAcct>
            </RltdPties>
            <Purp><Cd>SUPP</Cd></Purp>
            <RmtInf><Ustrd>Invoice 2</Ustrd></RmtInf>
          </TxDtls>
          <TxDtls>
            <Refs><EndToEndId>NOTPROVIDED</EndToEndId></Refs>
            <Amt Ccy="EUR">74.50</Amt>
            <CdtDbtInd>DBIT</CdtDbtInd>
            <RltdPties>
              <Cdtr><Pty><Nm>Supplier Gamma</Nm></Pty></Cdtr>
            </RltdPties>
            <RmtInf><Ustrd>Invoice 3</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">10.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <AcctSvcrRef>DUP-REF-99</AcctSvcrRef>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">20.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <AcctSvcrRef>DUP-REF-99</AcctSvcrRef>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

    let txns = parse_camt052(xml, false, BookingIdSource::CamtEntryAcctSvcrRef).unwrap();
    assert_eq!(txns.len(), 3);

    // Multi-<TxDtls> batch preserves all 3 child details individually without merging into parent
    let batch = &txns[0];
    assert_eq!(batch.amount, Decimal::from_str("-300.00").unwrap());
    assert_eq!(batch.booking_id.as_deref(), Some("BATCH-UNIQ-1"));
    assert_eq!(batch.counterparty, None);
    assert_eq!(batch.remittance, None);
    assert_eq!(batch.batch_details.len(), 3);

    assert_eq!(
        batch.batch_details[0].amount,
        Some(Decimal::from_str("-100.00").unwrap())
    );
    assert_eq!(
        batch.batch_details[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Supplier Alpha")
    );
    assert_eq!(
        batch.batch_details[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.iban.as_deref()),
        Some("DE00100000000000000011")
    );
    assert_eq!(
        batch.batch_details[0].remittance.as_deref(),
        Some("Invoice 1")
    );
    assert_eq!(
        batch.batch_details[0].end_to_end_id.as_deref(),
        Some("E2E-1")
    );
    assert_eq!(
        batch.batch_details[0].bank_reference.as_deref(),
        Some("CHILD-REF-1")
    );

    assert_eq!(
        batch.batch_details[1].amount,
        Some(Decimal::from_str("-125.50").unwrap())
    );
    assert_eq!(
        batch.batch_details[1]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Supplier Beta")
    );
    assert_eq!(batch.batch_details[1].mandate_id.as_deref(), Some("MNDT-2"));
    assert_eq!(batch.batch_details[1].purpose_code.as_deref(), Some("SUPP"));
    assert_eq!(
        batch.batch_details[1].remittance.as_deref(),
        Some("Invoice 2")
    );

    assert_eq!(
        batch.batch_details[2].amount,
        Some(Decimal::from_str("-74.50").unwrap())
    );
    assert_eq!(batch.batch_details[2].end_to_end_id, None); // NOTPROVIDED filtered
    assert_eq!(
        batch.batch_details[2]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Supplier Gamma")
    );
    assert_eq!(
        batch.batch_details[2].remittance.as_deref(),
        Some("Invoice 3")
    );

    // Colliding <AcctSvcrRef> clears booking_id on both duplicates while preserving bank_reference
    assert_eq!(txns[1].booking_id, None);
    assert_eq!(txns[1].bank_reference.as_deref(), Some("DUP-REF-99"));
    assert_eq!(txns[2].booking_id, None);
    assert_eq!(txns[2].bank_reference.as_deref(), Some("DUP-REF-99"));
}

#[test]
fn mt940_covers_year_rollover_both_directions_leap_days_marks_and_exact_decimals() {
    let raw = concat!(
        ":20:STARTUMS\r\n",
        ":25:10000000/0000000001\r\n",
        ":28C:00001/001\r\n",
        ":60F:C260101KWD1000,000\r\n",
        // Backward year rollover: value 2026-01-02, booking 12-31 -> 2025-12-31; mark C; huge 3-decimal amount
        ":61:2601021231C99999999999999999,123NMSCNONREF//NONREF\r\n",
        ":86:Unstructured free narrative line\r\n",
        // Forward year rollover: value 2025-12-31, booking 01-02 -> 2026-01-02; mark D
        ":61:2512310102D50,250NMSCCUST//BK-FWD\r\n",
        // Valid leap day 2024-02-29; mark RC (credit reversal)
        ":61:2402290229RC12,000NTRFCUST//BK-RC\r\n",
        // Mark RD (debit reversal), 0-decimal trailing comma
        ":61:2402290229RD75,NTRFCUST//BK-RD\r\n",
        ":62F:C260103KWD900,000\r\n",
        "-\r\n",
    );

    let txns = parse_mt940(raw.as_bytes(), false).unwrap();
    assert_eq!(txns.len(), 4);

    // 1. Backward rollover + huge 3-decimal exact amount + placeholder bank_ref filtered + unstructured :86:
    assert_eq!(txns[0].value_date, Some(Date::constant(2026, 1, 2)));
    assert_eq!(txns[0].booking_date, Some(Date::constant(2025, 12, 31)));
    assert_eq!(
        txns[0].amount,
        Decimal::from_str("99999999999999999.123").unwrap()
    );
    assert_eq!(txns[0].amount.scale(), 3);
    assert!(!txns[0].reversal);
    assert_eq!(txns[0].bank_reference, None); // NONREF filtered
    assert_eq!(txns[0].gvc, None);
    assert_eq!(
        txns[0].remittance.as_deref(),
        Some("Unstructured free narrative line")
    );

    // 2. Forward rollover + D mark
    assert_eq!(txns[1].value_date, Some(Date::constant(2025, 12, 31)));
    assert_eq!(txns[1].booking_date, Some(Date::constant(2026, 1, 2)));
    assert_eq!(txns[1].amount, Decimal::from_str("-50.250").unwrap());
    assert!(!txns[1].reversal);
    assert_eq!(txns[1].bank_reference.as_deref(), Some("BK-FWD"));

    // 3. Valid leap year 2024-02-29 + RC mark
    assert_eq!(txns[2].value_date, Some(Date::constant(2024, 2, 29)));
    assert_eq!(txns[2].booking_date, Some(Date::constant(2024, 2, 29)));
    assert_eq!(txns[2].amount, Decimal::from_str("12.000").unwrap());
    assert!(txns[2].reversal);

    // 4. RD mark (negative reversal) + 0-decimal trailing comma
    assert_eq!(txns[3].amount, Decimal::from_str("-75").unwrap());
    assert_eq!(txns[3].amount.scale(), 0);
    assert!(txns[3].reversal);

    // Invalid non-leap-year Feb 29 (230229) fails cleanly
    let bad_val_date = b":20:X\r\n:61:230229C10,00NMSCNONREF\r\n-\r\n";
    assert!(matches!(
        parse_mt940(bad_val_date, false),
        Err(FinTSError::Parse(_))
    ));
    let bad_booking_date = b":20:X\r\n:61:2303010229D10,00NMSCNONREF\r\n-\r\n";
    assert!(matches!(
        parse_mt940(bad_booking_date, false),
        Err(FinTSError::Parse(_))
    ));
}

#[test]
fn tag86_parses_full_sepa_catalog_placeholders_and_unstructured_fallback() {
    let structured = concat!(
        "166?00SEPA-LASTSCHRIFT?10931",
        "?20EREF+E2E-FULL-1?21KREF+CUST-REF-2?22MREF+MNDT-3",
        "?23CRED+DE00ZZZ00000000001?24DEBT+DEBTOR-4",
        "?25COAM+EUR1,75?26OAMT+USD120,50",
        "?27SVWZ+Miete Ap?28ril 2026",
        "?29ABWA+Alt Payer?60ABWE+Alt Payee?61PURP+RENT",
        "?30TESTDEFFXXX?31DE00100000000000000099?32Dummy Land?33lord GmbH?34997",
    );

    let parsed = parse_tag86(structured);
    assert_eq!(parsed.gvc.as_deref(), Some("166"));
    assert_eq!(parsed.posting_text.as_deref(), Some("SEPA-LASTSCHRIFT"));
    assert_eq!(parsed.prima_nota.as_deref(), Some("931"));
    assert_eq!(parsed.end_to_end_id.as_deref(), Some("E2E-FULL-1"));
    assert_eq!(parsed.customer_reference.as_deref(), Some("CUST-REF-2"));
    assert_eq!(parsed.mandate_id.as_deref(), Some("MNDT-3"));
    assert_eq!(parsed.creditor_id.as_deref(), Some("DE00ZZZ00000000001"));
    assert_eq!(parsed.debtor_id.as_deref(), Some("DEBTOR-4"));
    assert_eq!(
        parsed.fees,
        Some(Money::new(
            Decimal::from_str("1.75").unwrap(),
            Currency::new("EUR").unwrap(),
        ))
    );
    assert_eq!(
        parsed.original_amount,
        Some(Money::new(
            Decimal::from_str("120.50").unwrap(),
            Currency::new("USD").unwrap(),
        ))
    );
    assert_eq!(parsed.remittance.as_deref(), Some("Miete April 2026"));
    assert_eq!(parsed.deviating_payer.as_deref(), Some("Alt Payer"));
    assert_eq!(parsed.deviating_payee.as_deref(), Some("Alt Payee"));
    assert_eq!(parsed.purpose_code.as_deref(), Some("RENT"));
    assert_eq!(parsed.text_key_ext.as_deref(), Some("997"));
    let cp = parsed.counterparty.as_ref().unwrap();
    assert_eq!(cp.bic.as_deref(), Some("TESTDEFFXXX"));
    assert_eq!(cp.iban.as_deref(), Some("DE00100000000000000099"));
    assert_eq!(cp.name.as_deref(), Some("Dummy Landlord GmbH"));

    // Placeholders NOTPROVIDED and NONREF are filtered out
    let with_placeholders =
        "166?20EREF+NOTPROVIDED?21KREF+nonref?22MREF+  NotProvided  ?23SVWZ+Actual text?32NONREF";
    let p2 = parse_tag86(with_placeholders);
    assert_eq!(p2.end_to_end_id, None);
    assert_eq!(p2.customer_reference, None);
    assert_eq!(p2.mandate_id, None);
    assert_eq!(p2.remittance.as_deref(), Some("Actual text"));
    assert_eq!(p2.counterparty, None);

    // Unstructured :86:
    let unstruct = parse_tag86("Simple card payment\r\n  at Dummy Shop");
    assert_eq!(unstruct.gvc, None);
    assert_eq!(
        unstruct.remittance.as_deref(),
        Some("Simple card payment  at Dummy Shop")
    );
}

#[test]
fn utf8_boundary_regressions_in_mt940_and_camt052_do_not_panic() {
    // Regression: \x80 decodes to 3-byte UTF-8 '€' in Windows-1252; byte index 6 splits '€'.
    let mt940_res = parse_mt940(b":61:a\x80\x80\x80\x80", false);
    assert!(matches!(mt940_res, Err(FinTSError::Parse(_))));

    // Regression: multi-byte UTF-8 in :60F: currency slice must not panic either.
    let mt940_bal = parse_mt940(
        b":60F:C260301\x800,00\r\n:61:260314C10,00NMSCNONREF\r\n-\r\n",
        false,
    )
    .unwrap();
    assert_eq!(mt940_bal.len(), 1);
    assert_eq!(mt940_bal[0].currency, None);

    // Regression: "2026-03-1€" has len >= 10 with '-' at 4 and 7; byte index 10 splits '€'.
    let camt_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Ntry>
        <Amt Ccy="EUR">10.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-1€</Dt></BookgDt>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;
    let camt_res = parse_camt052(camt_xml.as_bytes(), false, BookingIdSource::None);
    assert!(matches!(camt_res, Err(FinTSError::Parse(_))));
}

#[test]
fn camt052_multi_txdtls_does_not_promote_child_original_amount_or_fees() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Ntry>
        <Amt Ccy="EUR">200.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <NtryDtls>
          <TxDtls>
            <Amt Ccy="EUR">120.00</Amt>
            <AmtDtls>
              <InstdAmt><Amt Ccy="USD">130.00</Amt></InstdAmt>
            </AmtDtls>
            <Chrgs>
              <TtlChrgsAndTaxAmt Ccy="EUR">1.50</TtlChrgsAndTaxAmt>
            </Chrgs>
          </TxDtls>
          <TxDtls>
            <Amt Ccy="EUR">80.00</Amt>
            <AmtDtls>
              <InstdAmt><Amt Ccy="GBP">70.00</Amt></InstdAmt>
            </AmtDtls>
            <Chrgs>
              <TtlChrgsAndTaxAmt Ccy="EUR">2.25</TtlChrgsAndTaxAmt>
            </Chrgs>
          </TxDtls>
        </NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">50.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <NtryDtls>
          <TxDtls>
            <Amt Ccy="EUR">50.00</Amt>
            <AmtDtls>
              <InstdAmt><Amt Ccy="USD">55.00</Amt></InstdAmt>
            </AmtDtls>
            <Chrgs>
              <TtlChrgsAndTaxAmt Ccy="EUR">0.75</TtlChrgsAndTaxAmt>
            </Chrgs>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

    let txns = parse_camt052(xml, false, BookingIdSource::None).unwrap();
    assert_eq!(txns.len(), 2);

    // Multi-<TxDtls> batch must NOT promote child original_amount or fees onto parent Transaction.
    let batch = &txns[0];
    assert_eq!(batch.batch_details.len(), 2);
    assert_eq!(batch.original_amount, None);
    assert_eq!(batch.fees, None);

    // Single-<TxDtls> entry continues to promote child original_amount and fees.
    let single = &txns[1];
    assert_eq!(single.batch_details.len(), 1);
    assert_eq!(
        single.original_amount,
        Some(Money::new(
            Decimal::from_str("55.00").unwrap(),
            Currency::new("USD").unwrap(),
        ))
    );
    assert_eq!(
        single.fees,
        Some(Money::new(
            Decimal::from_str("0.75").unwrap(),
            Currency::new("EUR").unwrap(),
        ))
    );
}

fn xml_escape_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\0' => {}
            c => out.push(c),
        }
    }
    out
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn fuzz_parse_camt052_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_camt052(&data, false, BookingIdSource::CamtEntryAcctSvcrRef);
        let _ = parse_camt052(&data, true, BookingIdSource::None);
    }

    #[test]
    fn fuzz_parse_mt940_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = parse_mt940(&data, false);
        let _ = parse_mt940(&data, true);
    }

    #[test]
    fn fuzz_parse_tag86_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let text = String::from_utf8_lossy(&data);
        let _ = parse_tag86(&text);
    }

    #[test]
    fn fuzz_mt940_structured_tag61_and_balance_never_panics(
        bal_payload in proptest::collection::vec(any::<u8>(), 0..64),
        tag61_payload in proptest::collection::vec(any::<u8>(), 0..128),
        tag61_utf8 in any::<String>(),
    ) {
        // Raw bytes (exercises Windows-1252 0x80..=0x9F multi-byte UTF-8 expansion)
        let mut msg = Vec::with_capacity(64 + bal_payload.len() + tag61_payload.len());
        msg.extend_from_slice(b":20:FUZZ\r\n:60F:");
        msg.extend_from_slice(&bal_payload);
        msg.extend_from_slice(b"\r\n:61:");
        msg.extend_from_slice(&tag61_payload);
        msg.extend_from_slice(b"\r\n-\r\n");
        let _ = parse_mt940(&msg, false);
        let _ = parse_mt940(&msg, true);

        // Arbitrary UTF-8 string bytes inside :61:
        let mut msg_utf8 = Vec::with_capacity(32 + tag61_utf8.len());
        msg_utf8.extend_from_slice(b":61:");
        msg_utf8.extend_from_slice(tag61_utf8.as_bytes());
        let _ = parse_mt940(&msg_utf8, false);
    }

    #[test]
    fn fuzz_camt052_structured_tags_never_panics(
        bookg_dt in any::<String>(),
        val_dt in any::<String>(),
        amt in any::<String>(),
        sts in any::<String>(),
    ) {
        let b_esc = xml_escape_text(&bookg_dt);
        let v_esc = xml_escape_text(&val_dt);
        let a_esc = xml_escape_text(&amt);
        let s_esc = xml_escape_text(&sts);

        let xml_v8 = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Ntry>
        <Amt Ccy="EUR">{a_esc}</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>{s_esc}</Cd></Sts>
        <BookgDt><Dt>{b_esc}</Dt></BookgDt>
        <ValDt><Dt>{v_esc}</Dt></ValDt>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
        );
        let _ = parse_camt052(xml_v8.as_bytes(), false, BookingIdSource::CamtEntryAcctSvcrRef);

        // Also exercise v02 flat <Sts> and unescaped UTF-8 payloads inside tags
        let xml_v2 = format!(
            r#"<Document><BkToCstmrAcctRpt><Rpt><Ntry><Amt Ccy="EUR">{amt}</Amt><CdtDbtInd>DBIT</CdtDbtInd><Sts>{sts}</Sts><BookgDt><Dt>{bookg_dt}</Dt></BookgDt><ValDt><Dt>{val_dt}</Dt></ValDt></Ntry></Rpt></BkToCstmrAcctRpt></Document>"#
        );
        let _ = parse_camt052(xml_v2.as_bytes(), true, BookingIdSource::None);
    }
}
