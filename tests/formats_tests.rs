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

fn build_camt052_body_bytes(nm: &[u8], ustrd: &[u8], cdata: &[u8], addtl: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(
        br#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Ntry>
        <Amt Ccy="EUR">42.50</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <AddtlNtryInf>"#,
    );
    body.extend_from_slice(addtl);
    body.extend_from_slice(
        br#"</AddtlNtryInf>
        <NtryDtls>
          <TxDtls>
            <RltdPties>
              <Cdtr><Pty><Nm>"#,
    );
    body.extend_from_slice(nm);
    body.extend_from_slice(
        br#"</Nm></Pty></Cdtr>
            </RltdPties>
            <RmtInf>
              <Ustrd>"#,
    );
    body.extend_from_slice(ustrd);
    body.extend_from_slice(b"</Ustrd>\n              <Ustrd><![CDATA[");
    body.extend_from_slice(cdata);
    body.extend_from_slice(
        br#"]]></Ustrd>
            </RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#,
    );
    body
}

fn encode_utf16_le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn encode_utf16_be(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

#[test]
fn camt052_decodes_windows1252_aliases_with_umlauts_euro_and_cdata() {
    // Windows-1252 / ISO-8859-1 (WHATWG) bytes:
    // ä=0xE4, ö=0xF6, ü=0xFC, Ä=0xC4, Ö=0xD6, Ü=0xDC, ß=0xDF, €=0x80
    let body = build_camt052_body_bytes(
        b"B\xE4ckerei M\xFCller &amp; S\xF6hne \xC4\xD6\xDC\xDF \x80",
        b"\xDCberweisung f\xFCr B\xFCroger\xE4te 42,50 \x80",
        b"CDATA Gr\xF6\xDFe \xC4rger \xD6l \xDCbung \xDF \x80",
        b"R\xFCck\xFCberweisung \xC4\xD6\xDC\xE4\xF6\xFC\xDF \x80",
    );

    let decls: &[&[u8]] = &[
        br#"<?xml version="1.0" encoding="ISO-8859-1"?>"#,
        br#"<?xml version='1.0' encoding='iso-8859-1'?>"#,
        br#"<?xml version="1.0" encoding="Latin1"?>"#,
        br#"<?xml version="1.0" encoding="Windows-1252"?>"#,
        br#"<?xml version="1.0" encoding="CP1252"?>"#,
    ];

    for decl in decls {
        let mut xml = Vec::with_capacity(decl.len() + 1 + body.len());
        xml.extend_from_slice(decl);
        xml.push(b'\n');
        xml.extend_from_slice(&body);

        let txns = parse_camt052(&xml, false, BookingIdSource::None)
            .unwrap_or_else(|e| panic!("failed for decl {}: {e}", String::from_utf8_lossy(decl)));
        assert_eq!(txns.len(), 1);
        let tx = &txns[0];
        assert_eq!(
            tx.counterparty.as_ref().and_then(|c| c.name.as_deref()),
            Some("Bäckerei Müller & Söhne ÄÖÜß €")
        );
        assert_eq!(
            tx.remittance.as_deref(),
            Some("Überweisung für Bürogeräte 42,50 € CDATA Größe Ärger Öl Übung ß €")
        );
        assert_eq!(
            tx.posting_text.as_deref(),
            Some("Rücküberweisung ÄÖÜäöüß €")
        );
    }
}

#[test]
fn camt052_decodes_iso8859_15_euro_sign_0xa4() {
    // In ISO-8859-15, 0xA4 is '€' (unlike Windows-1252 where 0xA4 is '¤').
    let body = build_camt052_body_bytes(
        b"K\xE4sehaus M\xFCller \xA4",
        b"Betrag 42,50 \xA4 f\xFCr \xD6l",
        b"CDATA \xC4\xD6\xDC\xDF \xA4",
        b"Gutschrift \xA4",
    );
    let mut xml = br#"<?xml version="1.0" encoding="ISO-8859-15"?>"#.to_vec();
    xml.push(b'\n');
    xml.extend_from_slice(&body);

    let txns = parse_camt052(&xml, false, BookingIdSource::None).unwrap();
    assert_eq!(txns.len(), 1);
    let tx = &txns[0];
    assert_eq!(
        tx.counterparty.as_ref().and_then(|c| c.name.as_deref()),
        Some("Käsehaus Müller €")
    );
    assert_eq!(
        tx.remittance.as_deref(),
        Some("Betrag 42,50 € für Öl CDATA ÄÖÜß €")
    );
    assert_eq!(tx.posting_text.as_deref(), Some("Gutschrift €"));
}

#[test]
fn camt052_handles_declaration_whitespace_standalone_and_non_decl_pi() {
    // Leading ASCII whitespace (\r\n  ), spaces around '=', and standalone="yes"
    let body_latin1 = build_camt052_body_bytes(
        b"M\xFCller GmbH",
        b"F\xFCr B\xFCro",
        b"CDATA \xDF",
        b"\xDCberweisung",
    );
    let mut xml_ws =
        b"\r\n  <?xml version = \"1.0\" encoding = \"ISO-8859-1\" standalone = \"yes\" ?>\n"
            .to_vec();
    xml_ws.extend_from_slice(&body_latin1);

    let txns = parse_camt052(&xml_ws, false, BookingIdSource::None).unwrap();
    assert_eq!(txns.len(), 1);
    assert_eq!(
        txns[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Müller GmbH")
    );
    assert_eq!(txns[0].posting_text.as_deref(), Some("Überweisung"));

    // Non-declaration PI (<?xml-stylesheet ...?>) is ignored; UTF-8 document parses cleanly
    let body_utf8 = build_camt052_body_bytes(
        "Bäckerei €".as_bytes(),
        "Überweisung".as_bytes(),
        "Größe".as_bytes(),
        "Gutschrift".as_bytes(),
    );
    let mut xml_pi_utf8 = br#"<?xml-stylesheet type="text/xsl" href="camt.xsl"?>"#.to_vec();
    xml_pi_utf8.push(b'\n');
    xml_pi_utf8.extend_from_slice(&body_utf8);

    let txns_pi = parse_camt052(&xml_pi_utf8, false, BookingIdSource::None).unwrap();
    assert_eq!(txns_pi.len(), 1);
    assert_eq!(
        txns_pi[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei €")
    );

    // Non-declaration PI carrying encoding="ISO-8859-1" must NOT override default UTF-8
    let mut xml_pi_latin1 = br#"<?xml-stylesheet type="text/xsl" encoding="ISO-8859-1"?>"#.to_vec();
    xml_pi_latin1.push(b'\n');
    xml_pi_latin1.extend_from_slice(&body_latin1);
    assert!(matches!(
        parse_camt052(&xml_pi_latin1, false, BookingIdSource::None),
        Err(FinTSError::Parse(_))
    ));
}

#[test]
fn camt052_handles_utf8_bom_and_rejects_empty_or_conflicting_declaration() {
    let body_utf8 = build_camt052_body_bytes(
        "Bäckerei Müller ÄÖÜß €".as_bytes(),
        "Überweisung".as_bytes(),
        "CDATA €".as_bytes(),
        "Gutschrift".as_bytes(),
    );

    // 1. UTF-8 BOM + <?xml version="1.0" encoding="UTF-8"?>
    let mut with_decl = b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n".to_vec();
    with_decl.extend_from_slice(&body_utf8);
    let txns1 = parse_camt052(&with_decl, false, BookingIdSource::None).unwrap();
    assert_eq!(
        txns1[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller ÄÖÜß €")
    );

    // 2. UTF-8 BOM without XML declaration
    let mut without_decl = b"\xEF\xBB\xBF".to_vec();
    without_decl.extend_from_slice(&body_utf8);
    let txns2 = parse_camt052(&without_decl, false, BookingIdSource::None).unwrap();
    assert_eq!(
        txns2[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller ÄÖÜß €")
    );

    // 3. BOM-only and BOM + whitespace rejected as empty
    assert!(matches!(
        parse_camt052(b"\xEF\xBB\xBF", false, BookingIdSource::None),
        Err(FinTSError::Parse(_))
    ));
    assert!(matches!(
        parse_camt052(b"\xEF\xBB\xBF \r\n\t", false, BookingIdSource::None),
        Err(FinTSError::Parse(_))
    ));

    // 4. UTF-8 BOM + encoding="ISO-8859-1" conflict rejected
    let ascii_body = build_camt052_body_bytes(b"Ascii", b"Pay", b"Data", b"Info");
    let mut conflict = b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n".to_vec();
    conflict.extend_from_slice(&ascii_body);
    let err = parse_camt052(&conflict, false, BookingIdSource::None).unwrap_err();
    assert!(
        matches!(err, FinTSError::Parse(ref msg) if msg.contains("conflicts")),
        "expected BOM conflict error, got: {err:?}"
    );

    // 5. UTF-8 BOM + unknown encoding and UTF-8 BOM + invalid UTF-8 bytes rejected
    let mut bom_unknown =
        b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"NO-SUCH-CHARSET\"?>\n".to_vec();
    bom_unknown.extend_from_slice(&ascii_body);
    assert!(matches!(
        parse_camt052(&bom_unknown, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("unsupported encoding")
    ));

    let mut bom_bad_utf8 = b"\xEF\xBB\xBF".to_vec();
    bom_bad_utf8.extend_from_slice(&build_camt052_body_bytes(
        b"M\xFCller",
        b"Pay",
        b"Data",
        b"Info",
    ));
    assert!(matches!(
        parse_camt052(&bom_bad_utf8, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("invalid UTF-8")
    ));
}

#[test]
fn camt052_handles_utf16_variants_and_rejects_conflicts_utf32_and_8bit_utf16() {
    let body_str = String::from_utf8(build_camt052_body_bytes(
        "Bäckerei Müller ÄÖÜß €".as_bytes(),
        "Überweisung 42,50 €".as_bytes(),
        "CDATA Größe".as_bytes(),
        "Rücküberweisung".as_bytes(),
    ))
    .unwrap();

    // 1. UTF-16LE with BOM (with and without XML declaration)
    let le_doc = format!("<?xml version=\"1.0\" encoding=\"UTF-16LE\"?>\n{body_str}");
    let mut utf16le_bom = vec![0xFF, 0xFE];
    utf16le_bom.extend_from_slice(&encode_utf16_le(&le_doc));
    let txns_le = parse_camt052(&utf16le_bom, false, BookingIdSource::None).unwrap();
    assert_eq!(txns_le.len(), 1);
    assert_eq!(
        txns_le[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller ÄÖÜß €")
    );
    assert_eq!(
        txns_le[0].remittance.as_deref(),
        Some("Überweisung 42,50 € CDATA Größe")
    );
    assert_eq!(txns_le[0].posting_text.as_deref(), Some("Rücküberweisung"));

    let mut utf16le_no_decl = vec![0xFF, 0xFE];
    utf16le_no_decl.extend_from_slice(&encode_utf16_le(&body_str));
    let txns_le_no_decl = parse_camt052(&utf16le_no_decl, false, BookingIdSource::None).unwrap();
    assert_eq!(
        txns_le_no_decl[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller ÄÖÜß €")
    );

    // 2. UTF-16BE with BOM and generic encoding="UTF-16"
    let be_generic_doc = format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n{body_str}");
    let mut utf16be_bom = vec![0xFE, 0xFF];
    utf16be_bom.extend_from_slice(&encode_utf16_be(&be_generic_doc));
    let txns_be = parse_camt052(&utf16be_bom, false, BookingIdSource::None).unwrap();
    assert_eq!(txns_be.len(), 1);
    assert_eq!(
        txns_be[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller ÄÖÜß €")
    );

    // 3. UTF-16BE BOM + conflicting encoding="UTF-16LE" rejected
    let mut utf16be_conflict = vec![0xFE, 0xFF];
    utf16be_conflict.extend_from_slice(&encode_utf16_be(&le_doc));
    assert!(matches!(
        parse_camt052(&utf16be_conflict, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("conflicts")
    ));

    // 4. BOM-less UTF-16LE (starts with 3C 00 3F 00)
    let bomless_le = encode_utf16_le(&le_doc);
    assert!(bomless_le.starts_with(b"\x3C\x00\x3F\x00"));
    let txns_bomless_le = parse_camt052(&bomless_le, false, BookingIdSource::None).unwrap();
    assert_eq!(
        txns_bomless_le[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller ÄÖÜß €")
    );

    // 5. BOM-less UTF-16BE (starts with 00 3C 00 3F)
    let bomless_be = encode_utf16_be(&be_generic_doc);
    assert!(bomless_be.starts_with(b"\x00\x3C\x00\x3F"));
    let txns_bomless_be = parse_camt052(&bomless_be, false, BookingIdSource::None).unwrap();
    assert_eq!(
        txns_bomless_be[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller ÄÖÜß €")
    );

    // 6. UTF-32LE BOM (FF FE 00 00) and UTF-32BE BOM (00 00 FE FF) rejected
    let mut utf32le = vec![0xFF, 0xFE, 0x00, 0x00];
    utf32le.extend(body_str.chars().flat_map(|c| (c as u32).to_le_bytes()));
    assert!(matches!(
        parse_camt052(&utf32le, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("UTF-32")
    ));

    let mut utf32be = vec![0x00, 0x00, 0xFE, 0xFF];
    utf32be.extend(body_str.chars().flat_map(|c| (c as u32).to_be_bytes()));
    assert!(matches!(
        parse_camt052(&utf32be, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("UTF-32")
    ));

    // 7. 8-bit ASCII declaration claiming encoding="UTF-16" / UTF-16LE / UTF-16BE rejected
    let ascii_body = build_camt052_body_bytes(b"Ascii", b"Pay", b"Data", b"Info");
    for label in ["UTF-16", "UTF-16LE", "UTF-16BE"] {
        let mut ascii_utf16 =
            format!("<?xml version=\"1.0\" encoding=\"{label}\"?>\n").into_bytes();
        ascii_utf16.extend_from_slice(&ascii_body);
        assert!(
            matches!(
                parse_camt052(&ascii_utf16, false, BookingIdSource::None),
                Err(FinTSError::Parse(ref msg)) if msg.contains("8-bit")
            ),
            "8-bit ASCII declaration with encoding='{label}' must fail"
        );
    }

    // 8. Invalid UTF-16LE byte sequence (unpaired surrogate) rejected
    let invalid_utf16le = b"\xFF\xFE\x00\xD8";
    assert!(matches!(
        parse_camt052(invalid_utf16le, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("UTF-16LE")
    ));
}

#[test]
fn camt052_fails_closed_on_invalid_utf8_unknown_replacement_malformed_decl_and_unmappable_bytes() {
    let latin1_body = build_camt052_body_bytes(b"M\xFCller", b"Pay", b"Data", b"Info");
    let ascii_body = build_camt052_body_bytes(b"Mueller", b"Pay", b"Data", b"Info");

    // 1. Invalid UTF-8 when encoding="UTF-8"
    let mut bad_utf8_declared = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n".to_vec();
    bad_utf8_declared.extend_from_slice(&latin1_body);
    assert!(matches!(
        parse_camt052(&bad_utf8_declared, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("invalid UTF-8")
    ));

    // 2. Invalid UTF-8 when no XML declaration or no encoding attribute
    assert!(matches!(
        parse_camt052(&latin1_body, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("invalid UTF-8")
    ));
    let mut bad_utf8_no_enc = b"<?xml version=\"1.0\"?>\n".to_vec();
    bad_utf8_no_enc.extend_from_slice(&latin1_body);
    assert!(matches!(
        parse_camt052(&bad_utf8_no_enc, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("invalid UTF-8")
    ));

    // 3. Unknown encoding (NO-SUCH-CHARSET)
    let mut unknown_enc = b"<?xml version=\"1.0\" encoding=\"NO-SUCH-CHARSET\"?>\n".to_vec();
    unknown_enc.extend_from_slice(&ascii_body);
    assert!(matches!(
        parse_camt052(&unknown_enc, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("unsupported encoding")
    ));

    // 4. WHATWG replacement encoding (ISO-2022-KR)
    let mut replacement_enc = b"<?xml version=\"1.0\" encoding=\"ISO-2022-KR\"?>\n".to_vec();
    replacement_enc.extend_from_slice(&ascii_body);
    assert!(matches!(
        parse_camt052(&replacement_enc, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("unsupported encoding")
    ));

    // 5. Unclosed <?xml declarations
    for unclosed in [
        &b"<?xml"[..],
        &b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\""[..],
    ] {
        assert!(matches!(
            parse_camt052(unclosed, false, BookingIdSource::None),
            Err(FinTSError::Parse(ref msg)) if msg.contains("unclosed XML declaration")
        ));
    }

    // 6. Malformed and duplicate encoding attributes in XML declaration
    let malformed_decls: &[&[u8]] = &[
        b"<?xml?>\n",
        b"<?xml version=\"1.0\" encoding=ISO-8859-1?>\n",
        b"<?xml encoding=\"ISO-8859-1\"?>\n",
        b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\" foo=\"bar\"?>\n",
        b"<?xml version=\"1.0\" encoding=\"UTF-8\" encoding=\"ISO-8859-1\"?>\n",
        b"<?xml version=\"1.0\" < encoding=\"UTF-8\"?>\n",
    ];
    for decl in malformed_decls {
        let mut xml = decl.to_vec();
        xml.extend_from_slice(&ascii_body);
        assert!(
            matches!(
                parse_camt052(&xml, false, BookingIdSource::None),
                Err(FinTSError::Parse(ref msg)) if msg.contains("XML declaration")
            ),
            "malformed decl must fail during XML declaration parsing: {}",
            String::from_utf8_lossy(decl)
        );
    }

    // 7. Non-ASCII bytes inside XML declaration
    let mut non_ascii_decl = b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\" \xE4?>\n".to_vec();
    non_ascii_decl.extend_from_slice(&ascii_body);
    assert!(matches!(
        parse_camt052(&non_ascii_decl, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("non-ASCII")
    ));

    // 8. Unmappable byte 0xAE in ISO-8859-7
    let unmappable_body = build_camt052_body_bytes(b"Greek \xAE Name", b"Pay", b"Data", b"Info");
    let mut iso_8859_7 = b"<?xml version=\"1.0\" encoding=\"ISO-8859-7\"?>\n".to_vec();
    iso_8859_7.extend_from_slice(&unmappable_body);
    assert!(matches!(
        parse_camt052(&iso_8859_7, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("unmappable")
    ));

    // 9. UTF-16LE/BE with unsupported declared encoding fails closed
    let utf16_unsup_doc = format!(
        "<?xml version=\"1.0\" encoding=\"NO-SUCH-CHARSET\"?>\n{}",
        String::from_utf8(ascii_body).unwrap()
    );
    let mut utf16le_unsup = vec![0xFF, 0xFE];
    utf16le_unsup.extend_from_slice(&encode_utf16_le(&utf16_unsup_doc));
    assert!(matches!(
        parse_camt052(&utf16le_unsup, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("unsupported encoding")
    ));
    let mut utf16be_unsup = vec![0xFE, 0xFF];
    utf16be_unsup.extend_from_slice(&encode_utf16_be(&utf16_unsup_doc));
    assert!(matches!(
        parse_camt052(&utf16be_unsup, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref msg)) if msg.contains("unsupported encoding")
    ));
}

#[test]
fn camt052_covers_counterparty_fallbacks_entry_fees_non_iban_accounts_and_missing_status() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <CreDtTm>2026-13-45</CreDtTm>
      <Acct><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">100.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <Chrgs>
          <TtlChrgsAndTaxAmt Ccy="EUR">1.50</TtlChrgsAndTaxAmt>
        </Chrgs>
        <NtryDtls>
          <TxDtls>
            <RltdPties>
              <Cdtr><Pty><Nm>Only Creditor On Credit</Nm></Pty></Cdtr>
              <CdtrAcct><Id><Othr><Id>9988776655</Id></Othr></Id></CdtrAcct>
            </RltdPties>
            <RmtInf><Ustrd>   </Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">45.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <NtryDtls>
          <TxDtls>
            <RltdPties>
              <Dbtr>
                <Pty>
                  <Nm>Only Debtor On Debit</Nm>
                  <Id><PrvtId><Othr><Id>DEBT-PRVT-77</Id></Othr></PrvtId></Id>
                </Pty>
              </Dbtr>
              <DbtrAcct><Id><Othr><Id>0011223344</Id></Othr></Id></DbtrAcct>
            </RltdPties>
          </TxDtls>
        </NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">12.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

    // Parse with default_pending = false -> missing <Sts> becomes Unknown("")
    let txns_booked = parse_camt052(xml, false, BookingIdSource::None).unwrap();
    assert_eq!(txns_booked.len(), 3);

    // 1. CRDT with only Cdtr falls back to Cdtr, entry-level fees parsed, whitespace <Ustrd> -> None
    let t0 = &txns_booked[0];
    assert_eq!(
        t0.fees,
        Some(Money::new(
            Decimal::from_str("1.50").unwrap(),
            Currency::new("EUR").unwrap(),
        ))
    );
    assert_eq!(t0.remittance, None);
    let cp0 = t0.counterparty.as_ref().unwrap();
    assert_eq!(cp0.name.as_deref(), Some("Only Creditor On Credit"));
    assert_eq!(cp0.iban, None);
    assert_eq!(cp0.account_number.as_deref(), Some("9988776655"));

    // 2. DBIT with only Dbtr falls back to Dbtr, non-IBAN DbtrAcct -> account_number, PrvtId -> debtor_id
    let t1 = &txns_booked[1];
    let cp1 = t1.counterparty.as_ref().unwrap();
    assert_eq!(cp1.name.as_deref(), Some("Only Debtor On Debit"));
    assert_eq!(cp1.iban, None);
    assert_eq!(cp1.account_number.as_deref(), Some("0011223344"));
    assert_eq!(t1.debtor_id.as_deref(), Some("DEBT-PRVT-77"));

    // 3. Missing <Sts> with default_pending=false -> Unknown(""); invalid CreDtTm ignored
    assert_eq!(
        txns_booked[2].status,
        TransactionStatus::Unknown(String::new())
    );
    assert_eq!(txns_booked[2].report_date_fallback, None);

    // Parse with default_pending = true -> missing <Sts> becomes Pending
    let txns_pending = parse_camt052(xml, true, BookingIdSource::None).unwrap();
    assert_eq!(txns_pending[2].status, TransactionStatus::Pending);
    assert_eq!(txns_pending[2].report_date_fallback, None);
}

#[test]
fn camt052_rejects_invalid_cdt_dbt_missing_required_fields_and_invalid_currencies() {
    let wrap = |rpt_inner: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt><Rpt>{rpt_inner}</Rpt></BkToCstmrAcctRpt>
</Document>"#
        )
        .into_bytes()
    };

    // Invalid CdtDbtInd on Ntry and on TxDtls
    let bad_dir_ntry = wrap("<Ntry><Amt Ccy=\"EUR\">10.00</Amt><CdtDbtInd>XXXX</CdtDbtInd></Ntry>");
    assert!(matches!(
        parse_camt052(&bad_dir_ntry, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref m)) if m.contains("CdtDbtInd")
    ));
    let bad_dir_detail = wrap(
        "<Ntry><Amt Ccy=\"EUR\">10.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>\
         <NtryDtls><TxDtls><CdtDbtInd>XXXX</CdtDbtInd></TxDtls></NtryDtls></Ntry>",
    );
    assert!(matches!(
        parse_camt052(&bad_dir_detail, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref m)) if m.contains("CdtDbtInd")
    ));

    // Missing <Amt> on <Ntry>
    let missing_amt = wrap("<Ntry><CdtDbtInd>CRDT</CdtDbtInd></Ntry>");
    assert!(matches!(
        parse_camt052(&missing_amt, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref m)) if m.contains("<Amt>")
    ));

    // Missing <CdtDbtInd> on <Ntry>
    let missing_dir = wrap("<Ntry><Amt Ccy=\"EUR\">10.00</Amt></Ntry>");
    assert!(matches!(
        parse_camt052(&missing_dir, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref m)) if m.contains("<CdtDbtInd>")
    ));

    // Invalid report Acct/Ccy
    let bad_rpt_ccy = wrap(
        "<Acct><Ccy>EU</Ccy></Acct><Ntry><Amt Ccy=\"EUR\">10.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Ntry>",
    );
    assert!(matches!(
        parse_camt052(&bad_rpt_ccy, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref m)) if m.contains("Acct/Ccy")
    ));

    // Invalid Ntry/Amt Ccy
    let bad_ntry_ccy = wrap("<Ntry><Amt Ccy=\"123\">10.00</Amt><CdtDbtInd>CRDT</CdtDbtInd></Ntry>");
    assert!(matches!(
        parse_camt052(&bad_ntry_ccy, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref m)) if m.contains("Ntry/Amt Ccy")
    ));

    // Invalid TxDtls/Amt Ccy
    let bad_tx_ccy = wrap(
        "<Ntry><Amt Ccy=\"EUR\">10.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>\
         <NtryDtls><TxDtls><Amt Ccy=\"BAD1\">10.00</Amt></TxDtls></NtryDtls></Ntry>",
    );
    assert!(matches!(
        parse_camt052(&bad_tx_ccy, false, BookingIdSource::None),
        Err(FinTSError::Parse(ref m)) if m.contains("TxDtls/Amt Ccy")
    ));

    // Invalid ISO dates in BookgDt (strict -> FinTSError::Parse) and CreDtTm (fallback -> None)
    for bad_iso in [
        "2026-03",
        "not-a-date",
        "2026/03/14",
        "2026-ab-01",
        "2026-13-45",
    ] {
        let bad_bookg = wrap(&format!(
            "<Ntry><Amt Ccy=\"EUR\">10.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>\
             <BookgDt><Dt>{bad_iso}</Dt></BookgDt></Ntry>"
        ));
        assert!(
            matches!(
                parse_camt052(&bad_bookg, false, BookingIdSource::None),
                Err(FinTSError::Parse(ref m)) if m.contains("BookgDt")
            ),
            "expected BookgDt error for '{bad_iso}'"
        );

        let bad_cre = wrap(&format!(
            "<CreDtTm>{bad_iso}</CreDtTm>\
             <Ntry><Amt Ccy=\"EUR\">10.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>\
             <NtryDtls><TxDtls><RmtInf><Ustrd>   </Ustrd><Ustrd>&#x9;&#xA;</Ustrd></RmtInf></TxDtls></NtryDtls></Ntry>"
        ));
        let txns = parse_camt052(&bad_cre, false, BookingIdSource::None).unwrap();
        assert_eq!(txns.len(), 1);
        assert_eq!(txns[0].report_date_fallback, None);
        assert_eq!(txns[0].booking_date, None);
        assert_eq!(txns[0].remittance, None);
        assert_eq!(txns[0].counterparty, None);
    }

    // Valid ISO date in BookgDt parses cleanly
    let valid_date = wrap(
        "<Ntry><Amt Ccy=\"EUR\">10.00</Amt><CdtDbtInd>CRDT</CdtDbtInd>\
         <BookgDt><Dt>2026-03-14</Dt></BookgDt></Ntry>",
    );
    let txns = parse_camt052(&valid_date, false, BookingIdSource::None).unwrap();
    assert_eq!(txns[0].booking_date, Some(Date::constant(2026, 3, 14)));
}

#[test]
fn mt940_backfills_currency_from_62f_62m_handles_non_tag_lines_and_rejects_malformed_61() {
    // 1. Block 1 has no :60F: and backfills from :62F:; Block 2 has no :60F: and backfills from :62M:
    //    while continuation lines resembling malformed tags stay inside :86:, and 19xx/20xx dates parse.
    let raw = concat!(
        ":20:BLK1\r\n",
        ":61:991231C10,00NMSCNONREF\r\n",
        ":86:First line\r\n",
        ":61x:body\r\n",
        ":61AB:body\r\n",
        ":61A\r\n",
        ":ab:body\r\n",
        "plain line\r\n",
        ":61:260314D5,50NMSCNONREF\r\n",
        ":62F:C260314EUR100,00\r\n",
        "-\r\n",
        ":20:BLK2\r\n",
        ":61:260312C20,00NMSCNONREF\r\n",
        ":62M:D260312CHF50,00\r\n",
        "-\r\n",
    );
    let txns = parse_mt940(raw.as_bytes(), false).unwrap();
    assert_eq!(txns.len(), 3);
    assert_eq!(txns[0].value_date, Some(Date::constant(1999, 12, 31)));
    assert_eq!(txns[1].value_date, Some(Date::constant(2026, 3, 14)));
    assert_eq!(txns[0].currency.as_ref().map(Currency::as_str), Some("EUR"));
    assert_eq!(txns[1].currency.as_ref().map(Currency::as_str), Some("EUR"));
    assert_eq!(txns[2].currency.as_ref().map(Currency::as_str), Some("CHF"));
    assert_eq!(
        txns[0].remittance.as_deref(),
        Some("First line:61x:body:61AB:body:61A:ab:bodyplain line")
    );

    // 2. Malformed :61: missing C/D/RC/RD mark
    let missing_mark = b":20:X\r\n:61:2603140314X10,00NMSCNONREF\r\n-\r\n";
    assert!(matches!(
        parse_mt940(missing_mark, false),
        Err(FinTSError::Parse(ref m)) if m.contains("missing C/D/RC/RD")
    ));

    // 3. Malformed :61: missing amount
    let missing_amt = b":20:X\r\n:61:260314CNMSCNONREF\r\n-\r\n";
    assert!(matches!(
        parse_mt940(missing_amt, false),
        Err(FinTSError::Parse(ref m)) if m.contains("missing amount")
    ));

    // 4. Malformed :61: comma-only / unparseable decimal amounts
    let comma_only = b":20:X\r\n:61:260314C,NMSCNONREF\r\n-\r\n";
    assert!(matches!(
        parse_mt940(comma_only, false),
        Err(FinTSError::Parse(ref m)) if m.contains("invalid amount")
    ));
    let multi_comma = b":20:X\r\n:61:260314C1,2,3NMSCNONREF\r\n-\r\n";
    assert!(matches!(
        parse_mt940(multi_comma, false),
        Err(FinTSError::Parse(ref m)) if m.contains("invalid decimal")
    ));

    // 5. Malformed :61: invalid value dates (wrong length, non-numeric, invalid calendar)
    for bad_val in [
        ":61:2603\r\n",
        ":61:2603140C10,00NMSCNONREF\r\n",
        ":61:26ab14C10,00NMSCNONREF\r\n",
        ":61:261345C10,00NMSCNONREF\r\n",
    ] {
        let msg = format!(":20:X\r\n{bad_val}-\r\n");
        assert!(
            matches!(
                parse_mt940(msg.as_bytes(), false),
                Err(FinTSError::Parse(_))
            ),
            "expected Parse error for '{bad_val}'"
        );
    }

    // 6. Malformed :61: invalid MMDD booking dates (wrong length, non-numeric, invalid calendar)
    for bad_book in ["03", "03140", "03ab", "1345"] {
        let msg = format!(":20:X\r\n:61:260314{bad_book}C10,00NMSCNONREF\r\n-\r\n");
        assert!(
            matches!(
                parse_mt940(msg.as_bytes(), false),
                Err(FinTSError::Parse(_))
            ),
            "expected Parse error for booking date '{bad_book}'"
        );
    }
}

#[test]
fn tag86_covers_empty_input_blz_variants_unknown_subfields_and_suffix_sepa_money() {
    // 1. Empty and whitespace-only :86: input returns default
    assert_eq!(parse_tag86(""), Default::default());
    assert_eq!(parse_tag86("  \r\n\t "), Default::default());

    // 2. Numeric 8-digit BLZ and non-8-digit bank code fallback in ?30, plus unknown ?99 preserved literally
    let blz8 = parse_tag86("166?20SVWZ+Hello?99World?3012030000?32Payer");
    assert_eq!(blz8.remittance.as_deref(), Some("Hello?99World"));
    assert_eq!(
        blz8.counterparty.as_ref().and_then(|c| c.blz.as_deref()),
        Some("12030000")
    );
    assert_eq!(
        blz8.counterparty.as_ref().and_then(|c| c.bic.as_deref()),
        None
    );

    let short_blz = parse_tag86("166?20Simple?30120300?32Payer");
    assert_eq!(
        short_blz
            .counterparty
            .as_ref()
            .and_then(|c| c.blz.as_deref()),
        Some("120300")
    );

    // 3. SEPA money with suffix-currency format (OAMT+12,34EUR, COAM+1,50 USD) and trailing subtag
    let suffix_money = parse_tag86(
        "166?20OAMT+12,34EUR?21COAM+1,50 USD?22SVWZ+Überweisung € OCMT+99,00EUR?23EREF+",
    );
    assert_eq!(
        suffix_money.original_amount,
        Some(Money::new(
            Decimal::from_str("12.34").unwrap(),
            Currency::new("EUR").unwrap(),
        ))
    );
    assert_eq!(
        suffix_money.fees,
        Some(Money::new(
            Decimal::from_str("1.50").unwrap(),
            Currency::new("USD").unwrap(),
        ))
    );
    assert_eq!(
        suffix_money.remittance.as_deref(),
        Some("Überweisung € OCMT+99,00EUR")
    );
    assert_eq!(suffix_money.end_to_end_id, None);

    // 4. Invalid / empty SEPA money amounts yield None across all parse_sepa_money/parse_decimal_comma edges
    let invalid_money = parse_tag86("166?20OAMT+EUR?21COAM+12,34?22SVWZ+Fallback");
    assert_eq!(invalid_money.original_amount, None);
    assert_eq!(invalid_money.fees, None);
    assert_eq!(invalid_money.remittance.as_deref(), Some("Fallback"));

    for bad_token in [
        "EUR",
        "",
        "12,34",
        "EUR,",
        ",EUR",
        "abcEUR",
        "12xEUR",
        "EURnot-a-num",
        "USDabc",
    ] {
        let raw = format!("166?20OAMT+{bad_token}?21COAM+{bad_token}");
        let parsed = parse_tag86(&raw);
        assert_eq!(
            parsed.original_amount, None,
            "OAMT+{bad_token} should yield None"
        );
        assert_eq!(parsed.fees, None, "COAM+{bad_token} should yield None");
    }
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

    #[test]
    fn fuzz_camt052_xml_decl_prefixes_and_arbitrary_tails_never_panic(
        prefix in prop_oneof![
            Just(b"<?xml".to_vec()),
            Just(b"<?xml ".to_vec()),
            Just(b"<?xml version=\"1.0\" encoding=\"".to_vec()),
            Just(b"\r\n  <?xml ".to_vec()),
            Just(b"\xEF\xBB\xBF<?xml ".to_vec()),
            Just(b"\xFF\xFE".to_vec()),
            Just(b"\xFE\xFF".to_vec()),
            Just(b"\x3C\x00\x3F\x00".to_vec()),
            Just(b"\x00\x3C\x00\x3F".to_vec()),
            Just(b"\xFF\xFE\x00\x00".to_vec()),
            Just(b"\x00\x00\xFE\xFF".to_vec()),
        ],
        tail in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let mut input = Vec::with_capacity(prefix.len() + tail.len());
        input.extend_from_slice(&prefix);
        input.extend_from_slice(&tail);
        let _ = parse_camt052(&input, false, BookingIdSource::CamtEntryAcctSvcrRef);
        let _ = parse_camt052(&input, true, BookingIdSource::None);
    }
}
