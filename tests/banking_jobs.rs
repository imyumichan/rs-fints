//! End-to-end integration tests for Wave 3 (M3): `HKSPA` account enrichment, `HKSAL`
//! balances with `9075` learning, `HKCAZ` CAMT.052 pagination/mid-TAN/partial-failure/cycle/cap,
//! and `HKKAZ` MT940 fallback + mid-tag chunk concatenation.

use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use jiff::Timestamp;
use jiff::civil::Date;
use rs_fints::{
    BankClient, BankConfig, Blz, Clock, Credentials, DateRange, Dialog, FetchCompleteness,
    FetchOptions, FinTSError, PausedDialog, PendingResume, Pin, ProductId, ProductVersion,
    SecurityFunction, SessionState, StatementFormat, Step, Tan, TransactionStatus, UserId, open,
    synchronise,
};
use rust_decimal::Decimal;
use testbank::{
    LoginScaMode, TestBank, TestBankConfig, TestCamtPage, TestMt940Page, TestSepaAccountFixture,
};

struct FakeClock(AtomicI64);

impl FakeClock {
    fn new(epoch_secs: i64) -> Self {
        Self(AtomicI64::new(epoch_secs))
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_second(self.0.load(Ordering::SeqCst)).unwrap()
    }
}

fn make_client(bank: Arc<TestBank>, clock: Arc<FakeClock>) -> BankClient {
    let cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://testbank.invalid/fints",
    )
    .unwrap();
    BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        cfg,
    )
    .with_transport(bank)
    .with_clock(clock)
    .build()
    .unwrap()
}

async fn open_ready_dialog(
    client: &BankClient,
    creds: &Credentials,
    sec_func: &str,
) -> (Dialog, SessionState) {
    let initial = SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());
    let mut state = synchronise(client, creds, &initial).await.unwrap().value;
    state.tan_method = Some(SecurityFunction::new(sec_func).unwrap());
    state.tan_medium = Some("iPhone-Push".into());
    let (dialog, step) = open(client, creds, &state).await.unwrap();
    let Step::Done(done) = step else {
        panic!("expected Step::Done on exempt login");
    };
    (dialog, done.value.session_state)
}

fn sample_camt_xml(ref_id: &str, amount: &str, cdt_dbt: &str, counterparty: &str) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <CreDtTm>2026-03-15T10:00:00Z</CreDtTm>
      <Acct><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">{amount}</Amt>
        <CdtDbtInd>{cdt_dbt}</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <ValDt><Dt>2026-03-14</Dt></ValDt>
        <AcctSvcrRef>{ref_id}</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <RltdPties>
              <Dbtr><Pty><Nm>{counterparty}</Nm></Pty></Dbtr>
              <Cdtr><Pty><Nm>{counterparty}</Nm></Pty></Cdtr>
            </RltdPties>
            <RmtInf><Ustrd>Payment {ref_id}</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
    )
    .into_bytes()
}

#[tokio::test]
async fn hkspa_enriches_and_appends_accounts_and_hksal_learns_9075() {
    let cfg = TestBankConfig::default()
        .with_sepa_accounts(vec![
            TestSepaAccountFixture {
                sepa_usable: true,
                iban: Some("DE89370400440532013000".into()),
                bic: Some("BYLADEM1001".into()),
                account_number: Some("0012345678".into()),
                subaccount: Some("00".into()),
                blz: Some("12030000".into()),
            },
            TestSepaAccountFixture {
                sepa_usable: true,
                iban: Some("DE02120300000000202051".into()),
                bic: Some("BYLADEM1001".into()),
                account_number: Some("0000202051".into()),
                subaccount: None,
                blz: Some("12030000".into()),
            },
        ])
        .with_hksal_9075(true);

    let bank = Arc::new(TestBank::new(cfg));
    // 2026-03-15T12:00:00Z
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    assert_eq!(dialog.accounts().len(), 1);
    assert!(dialog.accounts()[0].bic.is_none());

    // Enrich via HKSPA
    let Step::Done(sepa_done) = dialog.fetch_sepa_accounts().await.unwrap() else {
        panic!("expected Step::Done from HKSPA");
    };
    assert_eq!(sepa_done.value.len(), 2);
    assert_eq!(
        dialog.accounts()[0].bic.as_ref().map(|b| b.as_str()),
        Some("BYLADEM1001")
    );
    assert_eq!(
        dialog.accounts()[1].iban.as_ref().map(|i| i.as_str()),
        Some("DE02120300000000202051")
    );

    // First HKSAL: HIPINS says HKSAL:N -> bank sends 9075 -> Dialog retries ONCE with HKTAN and learns HKSAL!
    let acct = dialog.accounts()[0].clone();
    let Step::Done(bal1) = dialog.balance(&acct).await.unwrap() else {
        panic!("expected Step::Done after 9075 retry");
    };
    assert_eq!(
        bal1.value.booked.money.amount,
        Decimal::from_str("1500.25").unwrap()
    );
    assert_eq!(
        bal1.value.pending.as_ref().unwrap().money.amount,
        Decimal::from_str("-49.95").unwrap()
    );
    assert_eq!(
        bal1.value.credit_line.as_ref().unwrap().amount,
        Decimal::from_str("500.00").unwrap()
    );
    assert_eq!(
        bal1.value.available.as_ref().unwrap().amount,
        Decimal::from_str("1950.30").unwrap()
    );
    assert!(
        dialog
            .session_state()
            .tan_required_learned
            .contains(&"HKSAL".to_owned())
    );

    let reqs_before = bank.recorded_requests().len();
    // Second HKSAL immediately attaches HKTAN (no extra 9075 round-trip!)
    let Step::Done(_) = dialog.balance(&acct).await.unwrap() else {
        panic!("expected Step::Done on second balance call");
    };
    let reqs_after = bank.recorded_requests();
    assert_eq!(reqs_after.len(), reqs_before + 1);
    assert_eq!(
        reqs_after.last().unwrap().business_segments,
        vec!["HKSAL", "HKTAN"]
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_multipage_mid_tan_freeze_thaw_and_history_truncation() {
    let pending_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <CreDtTm>2026-03-15T11:00:00Z</CreDtTm>
      <Acct><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">19.99</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>PDNG</Cd></Sts>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
        .to_vec();

    let cfg = TestBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("REF-P1", "100.00", "CRDT", "Payer 1")],
            pending_xml: None,
            next_touchdown: Some("TD-PAGE-2".into()),
            require_tan: None,
            fail_with_code: None,
            require_9075_if_no_hktan: false,
        },
        TestCamtPage {
            expected_touchdown: Some("TD-PAGE-2".into()),
            booked_xmls: vec![sample_camt_xml("REF-P2", "55.50", "DBIT", "Merchant 2")],
            pending_xml: None,
            next_touchdown: Some("TD-PAGE-3".into()),
            require_tan: Some(LoginScaMode::ManualTan {
                expected_tan: "445566".into(),
                challenge_text: "Approve page 2".into(),
                hhduc: None,
                max_wrong_attempts: 3,
            }),
            fail_with_code: None,
            require_9075_if_no_hktan: false,
        },
        TestCamtPage {
            expected_touchdown: Some("TD-PAGE-3".into()),
            booked_xmls: vec![sample_camt_xml("REF-P3", "10.00", "CRDT", "Payer 3")],
            pending_xml: Some(pending_xml),
            next_touchdown: None,
            require_tan: None,
            fail_with_code: None,
            require_9075_if_no_hktan: false,
        },
    ]);

    let bank = Arc::new(TestBank::new(cfg));
    // 2026-03-15T12:00:00Z
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "922").await;
    let acct = dialog.accounts()[0].clone();

    // Ask for range starting > 90 days ago to trigger TruncatedByBankHistory { days_stored: 90 }
    let range = DateRange::new(
        Some(Date::constant(2025, 10, 1)),
        Some(Date::constant(2026, 3, 15)),
    )
    .unwrap();

    let step = dialog
        .transactions(&acct, range, FetchOptions::default())
        .await
        .unwrap();
    let Step::NeedTan { challenge, .. } = step else {
        panic!("expected mid-pagination Step::NeedTan on page 2");
    };
    assert_eq!(challenge.challenge_text.as_deref(), Some("Approve page 2"));

    // Freeze mid-pagination, JSON round-trip, and thaw!
    let paused = dialog.freeze().unwrap();
    let json = paused.to_json().unwrap();
    let restored = PausedDialog::from_json(&json).unwrap();
    let (mut thawed, pending_resume) = Dialog::thaw(restored, &client, &creds).unwrap();
    let Some(PendingResume::Transactions(resume)) = pending_resume else {
        panic!("expected PendingResume::Transactions after thaw");
    };

    // Submit TAN -> completes page 2 AND automatically fetches page 3!
    let Step::Done(done) = thawed
        .submit_tan(resume, &Tan::new("445566").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done after completing mid-pagination TAN");
    };

    assert_eq!(done.value.raw_documents.len(), 4);
    assert_eq!(done.value.transactions.len(), 4);
    assert_eq!(
        done.value.transactions[0].amount,
        Decimal::from_str("100.00").unwrap()
    );
    // DKB profile populates booking_id on Booked CAMT entries
    assert_eq!(
        done.value.transactions[0].booking_id.as_deref(),
        Some("REF-P1")
    );
    assert_eq!(
        done.value.transactions[1].amount,
        Decimal::from_str("-55.50").unwrap()
    );
    assert_eq!(
        done.value.transactions[2].amount,
        Decimal::from_str("10.00").unwrap()
    );
    assert_eq!(done.value.transactions[3].status, TransactionStatus::Pending);
    assert_eq!(
        done.value.transactions[3].report_date_fallback,
        Some(Date::constant(2026, 3, 15))
    );
    assert_eq!(done.value.transactions[3].booking_date, None);
    assert_eq!(
        done.value.completeness,
        FetchCompleteness::TruncatedByBankHistory { days_stored: 90 }
    );

    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_preserves_prior_pages_on_mid_error_cycle_and_max_pages_cap() {
    // 1. Mid-pagination bank error on page 2
    let cfg_err = TestBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("OK-1", "12.34", "CRDT", "Alice")],
            next_touchdown: Some("TD-2".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-2".into()),
            fail_with_code: Some(("9010".into(), "Backend timeout".into())),
            ..TestCamtPage::default()
        },
    ]);
    let bank = Arc::new(TestBank::new(cfg_err));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure");
    };
    assert_eq!(done.value.transactions.len(), 1);
    assert!(matches!(
        done.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ..
        }
    ));
    dialog.end().await.unwrap();

    // 2. Pagination cycle detection (TD-1 repeats on page 2)
    let cfg_cycle = TestBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("CYC-1", "1.00", "CRDT", "A")],
            next_touchdown: Some("TD-LOOP".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-LOOP".into()),
            booked_xmls: vec![sample_camt_xml("CYC-2", "2.00", "CRDT", "B")],
            next_touchdown: Some("TD-LOOP".into()),
            ..TestCamtPage::default()
        },
    ]);
    let bank2 = Arc::new(TestBank::new(cfg_cycle));
    let clock2 = Arc::new(FakeClock::new(1_773_576_000));
    let client2 = make_client(Arc::clone(&bank2), clock2);
    let (mut dialog2, _) = open_ready_dialog(&client2, &creds, "921").await;
    let acct2 = dialog2.accounts()[0].clone();

    let Step::Done(done2) = dialog2
        .transactions(&acct2, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done on cycle");
    };
    assert_eq!(done2.value.transactions.len(), 2);
    assert!(matches!(
        done2.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 2,
            ref error,
        } if error.contains("cycle")
    ));

    // 3. max_pages == 0 fails immediately with PaginationLimitExceeded
    let err0 = dialog2
        .transactions(
            &acct2,
            DateRange::unbounded(),
            FetchOptions {
                max_pages: 0,
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err0,
        FinTSError::PaginationLimitExceeded { max_pages: 0 }
    ));

    // 4. max_pages == 1 stops after page 1 and preserves page 1 in PartialFailure
    let Step::Done(done_cap) = dialog2
        .transactions(
            &acct2,
            DateRange::unbounded(),
            FetchOptions {
                max_pages: 1,
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Step::Done on page cap");
    };
    assert_eq!(done_cap.value.transactions.len(), 1);
    assert!(matches!(
        done_cap.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("limit exceeded")
    ));
    dialog2.end().await.unwrap();
}

#[tokio::test]
async fn hkkaz_fallback_concatenates_mt940_split_mid_tag_across_3040_pages() {
    // Split mid-:86: across two 3040 pages!
    let full_mt940 = b"\r\n:20:STARTUMS\r\n:25:12030000/0012345678\r\n:28C:00001/001\r\n\
        :60F:C260301EUR500,00\r\n\
        :61:2603100310D88,40NMSCCUST1//BK1\r\n\
        :86:166?00LASTSCHRIFT?20EREF+SPLIT-E2E?21SVWZ+Halbierter Verwen?22dungszweck?32Test Empf\xE4nger\r\n\
        :62F:C260310EUR411,60\r\n-\r\n";

    let split_at = full_mt940
        .windows(4)
        .position(|w| w == b"Verw")
        .unwrap()
        + 4;
    let chunk1 = full_mt940[..split_at].to_vec();
    let chunk2 = full_mt940[split_at..].to_vec();

    // Disable HICAZS so Dialog automatically falls back to HKKAZ:7!
    let cfg = TestBankConfig::default()
        .with_advertise_hicazs(false)
        .with_mt940_pages(vec![
            TestMt940Page {
                expected_touchdown: None,
                booked_mt940: Some(chunk1),
                next_touchdown: Some("MT-TD-2".into()),
                ..TestMt940Page::default()
            },
            TestMt940Page {
                expected_touchdown: Some("MT-TD-2".into()),
                booked_mt940: Some(chunk2),
                next_touchdown: None,
                ..TestMt940Page::default()
            },
        ]);

    let bank = Arc::new(TestBank::new(cfg));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done for MT940 fallback");
    };

    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    // Per-page RawDocuments preserved separately
    assert_eq!(done.value.raw_documents.len(), 2);
    assert_eq!(done.value.raw_documents[0].format, StatementFormat::Mt940);
    assert_eq!(done.value.raw_documents[1].format, StatementFormat::Mt940);

    // Concatenated MT940 parsed cleanly across the mid-word split!
    assert_eq!(done.value.transactions.len(), 1);
    let tx = &done.value.transactions[0];
    assert_eq!(tx.amount, Decimal::from_str("-88.40").unwrap());
    assert_eq!(tx.end_to_end_id.as_deref(), Some("SPLIT-E2E"));
    assert_eq!(tx.remittance.as_deref(), Some("Halbierter Verwendungszweck"));
    assert_eq!(
        tx.counterparty.as_ref().and_then(|c| c.name.as_deref()),
        Some("Test Empfänger")
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}
