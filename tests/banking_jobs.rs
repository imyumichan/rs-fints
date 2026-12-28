//! End-to-end integration tests for Wave 3 (M3): `HKSPA` account enrichment, `HKSAL`
//! balances with `9075` learning, `HKCAZ` CAMT.052 pagination/mid-TAN/partial-failure/cycle/cap,
//! and `HKKAZ` MT940 fallback + mid-tag chunk concatenation.
#![cfg(feature = "tooling")]

use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use dummybank::{
    DummyBank, DummyBankConfig, LoginScaMode, RecordedRequest, TestCamtPage, TestMt940Page,
    TestSepaAccountFixture, build_matrix_hhduc,
};
use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{
    BankClient, BankConfig, Blz, BoxFuture, Clock, Credentials, DateRange, Dialog, ErrorCategory,
    FetchCompleteness, FetchOptions, FinTSError, PausedDialog, PendingJobState, PendingResume, Pin,
    ProductId, ProductVersion, ProfileMaturity, SecurityFunction, SessionState, StatementFormat,
    Step, Tan, TanMedia, TransactionStatus, Transport, TransportError, TransportErrorKind, UserId,
    open, synchronise,
};
use rust_decimal::Decimal;

struct TransformTransport<F> {
    inner: Arc<DummyBank>,
    transform: F,
}

impl<F> Transport for TransformTransport<F>
where
    F: Fn(&[u8], Vec<u8>) -> Vec<u8> + Send + Sync,
{
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let req = fints_message.to_vec();
        Box::pin(async move {
            let resp = self.inner.exchange(url, &req).await?;
            Ok((self.transform)(&req, resp))
        })
    }
}

fn rewrite_response_inner_segments(raw: &[u8], f: impl FnOnce(&mut Vec<RawSegment>)) -> Vec<u8> {
    let mut outer = tokenize(raw).unwrap();
    let mut last_inner_num = 2u16;
    if let Some(hnvsd) = outer.iter_mut().find(|s| s.code == "HNVSD")
        && let Some(Element::Binary(inner_bytes)) = hnvsd.elements.get_mut(0)
    {
        let mut inner = tokenize(inner_bytes).unwrap();
        f(&mut inner);
        last_inner_num = inner.last().map_or(2, |s| s.number);
        *inner_bytes = serialize(&inner).unwrap();
    }
    if let Some(hnhbk) = outer.first_mut()
        && hnhbk.code == "HNHBK"
        && let Some(len_elem) = hnhbk.elements.get_mut(0)
    {
        *len_elem = Element::text("000000000000");
    }
    if let Some(hnhbs) = outer.last_mut()
        && hnhbs.code == "HNHBS"
    {
        hnhbs.number = last_inner_num + 1;
    }
    let mut out = serialize(&outer).unwrap();
    let len_str = format!("{:012}", out.len());
    out[10..22].copy_from_slice(len_str.as_bytes());
    out
}

fn make_client_with_transport(transport: Arc<dyn Transport>, clock: Arc<FakeClock>) -> BankClient {
    let cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
    )
    .unwrap();
    BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        cfg,
    )
    .with_transport(transport)
    .with_clock(clock)
    .build()
    .unwrap()
}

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

fn make_client(bank: Arc<DummyBank>, clock: Arc<FakeClock>) -> BankClient {
    let cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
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
    let cfg = DummyBankConfig::default()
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

    let bank = Arc::new(DummyBank::new(cfg));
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

    let cfg = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("REF-P1", "100.00", "CRDT", "Payer 1")],
            pending_xml: None,
            next_touchdown: Some("TD-PAGE-2".into()),
            require_tan: None,
            fail_with_code: None,
            require_9075_if_no_hktan: false,
            ..TestCamtPage::default()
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
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-PAGE-3".into()),
            booked_xmls: vec![sample_camt_xml("REF-P3", "10.00", "CRDT", "Payer 3")],
            pending_xml: Some(pending_xml),
            next_touchdown: None,
            require_tan: None,
            fail_with_code: None,
            require_9075_if_no_hktan: false,
            ..TestCamtPage::default()
        },
    ]);

    let bank = Arc::new(DummyBank::new(cfg));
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
    // The default profile never populates booking_id; <AcctSvcrRef> stays in bank_reference
    assert_eq!(done.value.transactions[0].booking_id, None);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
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
    assert_eq!(
        done.value.transactions[3].status,
        TransactionStatus::Pending
    );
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
    let cfg_err = DummyBankConfig::default().with_camt_pages(vec![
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
    let bank = Arc::new(DummyBank::new(cfg_err));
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
    let cfg_cycle = DummyBankConfig::default().with_camt_pages(vec![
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
    let bank2 = Arc::new(DummyBank::new(cfg_cycle));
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

    let split_at = full_mt940.windows(4).position(|w| w == b"Verw").unwrap() + 4;
    let chunk1 = full_mt940[..split_at].to_vec();
    let chunk2 = full_mt940[split_at..].to_vec();

    // Disable HICAZS so Dialog automatically falls back to HKKAZ:7!
    let cfg = DummyBankConfig::default()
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

    let bank = Arc::new(DummyBank::new(cfg));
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
    assert_eq!(
        tx.remittance.as_deref(),
        Some("Halbierter Verwendungszweck")
    );
    assert_eq!(
        tx.counterparty.as_ref().and_then(|c| c.name.as_deref()),
        Some("Test Empfänger")
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn freeze_thaw_retains_hkspa_enriched_and_sepa_only_accounts() {
    let cfg = DummyBankConfig::default().with_sepa_accounts(vec![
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
    ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    assert_eq!(dialog.accounts().len(), 1);
    assert!(dialog.accounts()[0].bic.is_none());

    let Step::Done(_) = dialog.fetch_sepa_accounts().await.unwrap() else {
        panic!("expected Step::Done from HKSPA");
    };
    assert_eq!(dialog.accounts().len(), 2);

    let paused = dialog.freeze().unwrap();
    let json = paused.to_json().unwrap();
    let restored = PausedDialog::from_json(&json).unwrap();
    let (thawed, pending) = Dialog::thaw(restored, &client, &creds).unwrap();
    assert!(pending.is_none());

    assert_eq!(thawed.accounts().len(), 2);
    assert_eq!(
        thawed.accounts()[0].bic.as_ref().map(|b| b.as_str()),
        Some("BYLADEM1001")
    );
    assert_eq!(
        thawed.accounts()[1].iban.as_ref().map(|i| i.as_str()),
        Some("DE02120300000000202051")
    );
    assert_eq!(
        thawed.accounts()[1].bic.as_ref().map(|b| b.as_str()),
        Some("BYLADEM1001")
    );

    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn freeze_thaw_retains_upd_v0_accounts_without_persisting_upd_wire_and_redacts_debug() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_upd_version(0),
    ));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    assert!(dialog.session_state().upd_wire.is_none());
    assert_eq!(dialog.accounts().len(), 1);

    let paused = dialog.freeze().unwrap();
    assert!(paused.session_state.upd_wire.is_none());

    // PausedDialog Debug output must redact account PII and only expose accounts_count.
    let debug_output = format!("{paused:?}");
    assert!(debug_output.contains("accounts_count: 1"));
    assert!(!debug_output.contains("DE89370400440532013000"));
    assert!(!debug_output.contains("0012345678"));
    assert!(!debug_output.contains("Test Owner"));

    let json = paused.to_json().unwrap();
    let restored = PausedDialog::from_json(&json).unwrap();
    let (thawed, pending) = Dialog::thaw(restored, &client, &creds).unwrap();
    assert!(pending.is_none());
    assert!(thawed.session_state().upd_wire.is_none());
    assert_eq!(thawed.accounts().len(), 1);
    assert_eq!(
        thawed.accounts()[0].iban.as_ref().map(|i| i.as_str()),
        Some("DE89370400440532013000")
    );

    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hksal_9075_with_9800_abort_learns_tan_requirement_for_next_dialog() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_hksal_9075(true),
    ));
    let transport = Arc::new(TransformTransport {
        inner: Arc::clone(&bank),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                let has_9075 = inner.iter().any(|seg| {
                    seg.code == "HIRMS"
                        && seg.elements.iter().any(|e| {
                            e.as_group()
                                .and_then(|g| g.first())
                                .and_then(Element::as_text)
                                == Some("9075")
                        })
                });
                if has_9075 && let Some(hirmg) = inner.iter_mut().find(|s| s.code == "HIRMG") {
                    hirmg.elements.push(Element::group(vec![
                        Element::text("9800"),
                        Element::Empty,
                        Element::text("Dialog abgebrochen."),
                    ]));
                }
            })
        },
    });
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client_with_transport(transport, clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog1, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog1.accounts()[0].clone();

    let err = dialog1.balance(&acct).await.unwrap_err();
    assert!(matches!(err, FinTSError::Bank(_)));
    assert!(dialog1.is_ended());
    assert!(
        dialog1
            .session_state()
            .tan_required_learned
            .contains(&"HKSAL".to_owned()),
        "9075 must still be learned when paired with 9800 dialog abort"
    );
    // Must not attempt a retry on the aborted dialog.
    let hksal_count_after_abort = bank
        .recorded_requests()
        .iter()
        .filter(|r| r.business_segments.iter().any(|s| s == "HKSAL"))
        .count();
    assert_eq!(hksal_count_after_abort, 1);

    // Next dialog opened with the updated SessionState attaches HKTAN immediately.
    let learned_state = dialog1.session_state().clone();
    let (mut dialog2, step2) = open(&client, &creds, &learned_state).await.unwrap();
    let Step::Done(_) = step2 else {
        panic!("expected Step::Done on second dialog open");
    };
    let reqs_before = bank.recorded_requests().len();
    let Step::Done(bal) = dialog2.balance(&acct).await.unwrap() else {
        panic!("expected Step::Done on learned HKSAL");
    };
    assert_eq!(
        bal.value.booked.money.amount,
        Decimal::from_str("1500.25").unwrap()
    );
    let reqs_after = bank.recorded_requests();
    assert_eq!(reqs_after.len(), reqs_before + 1);
    assert_eq!(
        reqs_after.last().unwrap().business_segments,
        vec!["HKSAL", "HKTAN"]
    );

    dialog2.end().await.unwrap();
}

#[tokio::test]
async fn decoupled_max_polls_clears_pending_job_so_dialog_is_not_wedged() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_decoupled_max_polls(1)
            .with_hksal_9075(true)
            .with_hksal_tan(LoginScaMode::DecoupledPushTan {
                pending_polls: 5,
                challenge_text: "Approve balance in app".into(),
            }),
    ));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::NeedTan { resume: r0, .. } = dialog.balance(&acct).await.unwrap() else {
        panic!("expected Step::NeedTan for decoupled HKSAL");
    };
    let Step::NeedTan {
        challenge: c1,
        resume: r1,
    } = dialog.poll(r0).await.unwrap()
    else {
        panic!("expected 3956 pending on poll 1");
    };
    assert_eq!(c1.polls_remaining, Some(0));

    let err = dialog.poll(r1).await.unwrap_err();
    assert!(matches!(
        err,
        FinTSError::DecoupledMaxPolls { max_polls: 1 }
    ));

    // Dialog must NOT remain wedged with a stale pending_job: new orders succeed.
    let Step::Done(sepa) = dialog.fetch_sepa_accounts().await.unwrap() else {
        panic!("expected Step::Done for follow-up order after DecoupledMaxPolls");
    };
    assert_eq!(sepa.value.len(), 1);

    let paused = dialog.freeze().unwrap();
    assert!(paused.pending_job.is_none());
    let (thawed, pending) = Dialog::thaw(paused, &client, &creds).unwrap();
    assert!(pending.is_none());
    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn submit_tan_minimal_9941_hitan_preserves_original_challenge_text_and_media() {
    let png_bytes = b"\x89PNG\r\n\x1a\nMINIMAL9941".to_vec();
    let hhduc = build_matrix_hhduc("image/png", &png_bytes);

    let bank = Arc::new(DummyBank::new(DummyBankConfig::default().with_login_sca(
        LoginScaMode::ManualTan {
            expected_tan: "654321".into(),
            challenge_text: "Bitte photoTAN scannen".into(),
            hhduc: Some(hhduc.clone()),
            max_wrong_attempts: 3,
        },
    )));
    let last_task_ref: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let ref_capture = Arc::clone(&last_task_ref);

    let transport = Arc::new(TransformTransport {
        inner: Arc::clone(&bank),
        transform: move |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                // Capture task_reference from initial 0030 HITAN.
                if let Some(hitan) = inner.iter().find(|s| s.code == "HITAN")
                    && let Some(task_ref) = hitan.element(2).and_then(Element::as_text)
                {
                    *ref_capture.lock().unwrap() = Some(task_ref.to_owned());
                }

                // On 9941, append a minimal HITAN carrying only task_reference (no challenge_text or HHD_UC).
                let has_9941 = inner.iter().any(|seg| {
                    seg.code == "HIRMS"
                        && seg.elements.iter().any(|e| {
                            e.as_group()
                                .and_then(|g| g.first())
                                .and_then(Element::as_text)
                                == Some("9941")
                        })
                });
                if has_9941 && let Some(task_ref) = ref_capture.lock().unwrap().clone() {
                    let next_num = inner.last().map_or(2, |s| s.number) + 1;
                    inner.push(
                        RawSegment::new(
                            "HITAN",
                            next_num,
                            7,
                            vec![Element::text("2"), Element::Empty, Element::text(task_ref)],
                        )
                        .with_reference(3),
                    );
                }
            })
        },
    });

    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client_with_transport(transport, clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());
    let mut state = synchronise(&client, &creds, &initial).await.unwrap().value;
    state.tan_method = Some(SecurityFunction::new("922").unwrap());

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { challenge, resume } = step else {
        panic!("expected Step::NeedTan");
    };
    let expected_valid_until = Some(DateTime::constant(2026, 12, 23, 23, 59, 59, 0));
    assert_eq!(
        challenge.challenge_text.as_deref(),
        Some("Bitte photoTAN scannen")
    );
    assert_eq!(
        challenge.media,
        Some(TanMedia::Image {
            mime_type: "image/png".into(),
            data: png_bytes.clone(),
        })
    );
    assert_eq!(challenge.valid_until, expected_valid_until);

    // Wrong TAN -> 9941 with minimal HITAN must preserve original challenge_text, media, raw_hhduc, and valid_until.
    let Step::NeedTan {
        challenge: retry_challenge,
        resume: retry_resume,
    } = dialog
        .submit_tan(resume, &Tan::new("000000").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected retryable Step::NeedTan on 9941");
    };
    assert_eq!(
        retry_challenge.rejected.as_ref().map(|r| r.code.as_str()),
        Some("9941")
    );
    assert_eq!(
        retry_challenge.challenge_text.as_deref(),
        Some("Bitte photoTAN scannen")
    );
    assert_eq!(
        retry_challenge.media,
        Some(TanMedia::Image {
            mime_type: "image/png".into(),
            data: png_bytes,
        })
    );
    assert_eq!(retry_challenge.raw_hhduc, Some(hhduc));
    assert_eq!(retry_challenge.valid_until, expected_valid_until);

    // Submitting the valid TAN completes the dialog cleanly.
    let Step::Done(opened) = dialog
        .submit_tan(retry_resume, &Tan::new("654321").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done after valid TAN");
    };
    assert_eq!(opened.value.accounts.len(), 1);
    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn dkb_preset_populates_booking_id_for_unique_booked_camt_entries_only() {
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
        <AcctSvcrRef>PEND-REF</AcctSvcrRef>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
        .to_vec();

    let cfg = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![
            sample_camt_xml("UNIQUE-REF", "100.00", "CRDT", "Payer 1"),
            sample_camt_xml("DUP-REF", "25.00", "DBIT", "Merchant A"),
            sample_camt_xml("DUP-REF", "30.00", "DBIT", "Merchant B"),
        ],
        pending_xml: Some(pending_xml),
        next_touchdown: None,
        ..TestCamtPage::default()
    }]);

    let bank = Arc::new(DummyBank::new(cfg));
    let bank_transport = Arc::clone(&bank);
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let bank_cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
    )
    .unwrap()
    .with_profile(rs_fints::banks::dkb());
    let client = BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        bank_cfg,
    )
    .with_transport(bank_transport)
    .with_clock(clock)
    .build()
    .unwrap();

    assert_eq!(client.profile().maturity, ProfileMaturity::Provisional);

    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done from HKCAZ");
    };

    assert_eq!(done.value.transactions.len(), 4);

    // Unique booked entry: booking_id populated and bank_reference preserved
    let unique = &done.value.transactions[0];
    assert_eq!(unique.status, TransactionStatus::Booked);
    assert_eq!(unique.booking_id.as_deref(), Some("UNIQUE-REF"));
    assert_eq!(unique.bank_reference.as_deref(), Some("UNIQUE-REF"));

    // Same-statement colliding booked entries: booking_id cleared, bank_reference preserved
    for colliding in &done.value.transactions[1..=2] {
        assert_eq!(colliding.status, TransactionStatus::Booked);
        assert_eq!(colliding.booking_id, None);
        assert_eq!(colliding.bank_reference.as_deref(), Some("DUP-REF"));
    }

    // Pending entry: booking_id left None even when <AcctSvcrRef> is present
    let pending = &done.value.transactions[3];
    assert_eq!(pending.status, TransactionStatus::Pending);
    assert_eq!(pending.booking_id, None);
    assert_eq!(pending.bank_reference.as_deref(), Some("PEND-REF"));

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_decodes_iso8859_1_umlauts_while_preserving_verbatim_raw_documents() {
    let mut iso8859_1_xml = Vec::new();
    iso8859_1_xml.extend_from_slice(
        br#"<?xml version="1.0" encoding="ISO-8859-1"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <CreDtTm>2026-03-15T10:00:00Z</CreDtTm>
      <Acct><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">42.50</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <ValDt><Dt>2026-03-14</Dt></ValDt>
        <AcctSvcrRef>ISO-REF-001</AcctSvcrRef>
        <AddtlNtryInf>R"#,
    );
    iso8859_1_xml.extend_from_slice(b"\xFCck\xFCberweisung \xC4\xD6\xDC\xDF");
    iso8859_1_xml.extend_from_slice(
        br#"</AddtlNtryInf>
        <NtryDtls>
          <TxDtls>
            <RltdPties>
              <Cdtr><Pty><Nm>B"#,
    );
    iso8859_1_xml.extend_from_slice(b"\xE4ckerei M\xFCller &amp; S\xF6hne");
    iso8859_1_xml.extend_from_slice(
        br#"</Nm></Pty></Cdtr>
            </RltdPties>
            <RmtInf><Ustrd>"#,
    );
    iso8859_1_xml.extend_from_slice(b"\xDCberweisung f\xFCr B\xFCroger\xE4te 42,50 \x80");
    iso8859_1_xml.extend_from_slice(
        br#"</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#,
    );

    let cfg = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![iso8859_1_xml.clone()],
        pending_xml: None,
        next_touchdown: None,
        ..TestCamtPage::default()
    }]);

    let bank = Arc::new(DummyBank::new(cfg));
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
        panic!("expected Step::Done for ISO-8859-1 CAMT.052 fetch");
    };

    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.transactions.len(), 1);
    let tx = &done.value.transactions[0];
    assert_eq!(tx.amount, Decimal::from_str("-42.50").unwrap());
    assert_eq!(
        tx.counterparty.as_ref().and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller & Söhne")
    );
    assert_eq!(
        tx.remittance.as_deref(),
        Some("Überweisung für Bürogeräte 42,50 €")
    );
    assert_eq!(tx.posting_text.as_deref(), Some("Rücküberweisung ÄÖÜß"));

    // RawDocument preserves the exact original ISO-8859-1 bytes verbatim (not transcoded to UTF-8).
    assert_eq!(done.value.raw_documents.len(), 1);
    assert_eq!(done.value.raw_documents[0].format, StatementFormat::Camt052);
    assert!(!done.value.raw_documents[0].pending);
    assert_eq!(done.value.raw_documents[0].bytes, iso8859_1_xml);
    assert!(std::str::from_utf8(&done.value.raw_documents[0].bytes).is_err());

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

fn sample_mt940_statement(ref_id: &str, amount_comma: &str, debit_or_credit: &str) -> Vec<u8> {
    format!(
        "\r\n:20:STARTUMS\r\n:25:12030000/0012345678\r\n:28C:00001/001\r\n\
         :60F:C260301EUR500,00\r\n\
         :61:2603100310{debit_or_credit}{amount_comma}NMSC{ref_id}//BK-{ref_id}\r\n\
         :86:166?00SEPA?20EREF+{ref_id}?21SVWZ+Payment {ref_id}?32Counterparty {ref_id}\r\n\
         :62F:C260310EUR500,00\r\n-\r\n"
    )
    .into_bytes()
}

fn assert_strict_3040_page_requests(
    page_reqs: &[&RecordedRequest],
    order_code: &str,
    expected_medium: &str,
) {
    assert_eq!(page_reqs.len(), 3, "expected exactly 3 paginated requests");
    let expected_touchdowns = [None, Some("TD-1"), Some("TD-2")];
    for (idx, (req, expected_td)) in page_reqs.iter().zip(expected_touchdowns).enumerate() {
        assert_eq!(
            req.business_segments,
            vec![order_code.to_owned(), "HKTAN".to_owned()],
            "page {} must attach HKTAN alongside {order_code}",
            idx + 1
        );
        assert_eq!(req.hktan_process.as_deref(), Some("4"));
        assert_eq!(req.hktan_order_code.as_deref(), Some(order_code));
        assert_eq!(req.hktan_medium.as_deref(), Some(expected_medium));
        assert_eq!(req.touchdown.as_deref(), expected_td);
        if idx > 0 {
            assert_eq!(
                req.message_number,
                page_reqs[idx - 1].message_number + 1,
                "message_number must strictly increment across 3040 continuations"
            );
        }
    }
}

#[tokio::test]
async fn sparkasse_strict_3040_hkcaz_attaches_hktan4_on_every_page_with_3076_exemption() {
    let cfg = DummyBankConfig::default()
        .with_hipins_tan_required("HKCAZ", true)
        .with_camt_pages(vec![
            TestCamtPage {
                expected_touchdown: None,
                booked_xmls: vec![sample_camt_xml("SPK-C1", "10.00", "CRDT", "Payer 1")],
                next_touchdown: Some("TD-1".into()),
                reject_missing_hktan_with_9370: true,
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-1".into()),
                booked_xmls: vec![sample_camt_xml("SPK-C2", "20.00", "DBIT", "Merchant 2")],
                next_touchdown: Some("TD-2".into()),
                reject_missing_hktan_with_9370: true,
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-2".into()),
                booked_xmls: vec![sample_camt_xml("SPK-C3", "30.00", "CRDT", "Payer 3")],
                next_touchdown: None,
                reject_missing_hktan_with_9370: true,
                ..TestCamtPage::default()
            },
        ]);

    let bank = Arc::new(DummyBank::new(cfg));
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
        panic!("expected Step::Done for 3076-exempt 3-page HKCAZ");
    };

    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.raw_documents.len(), 3);
    assert_eq!(done.value.transactions.len(), 3);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("SPK-C1")
    );
    assert_eq!(
        done.value.transactions[1].bank_reference.as_deref(),
        Some("SPK-C2")
    );
    assert_eq!(
        done.value.transactions[2].bank_reference.as_deref(),
        Some("SPK-C3")
    );
    assert!(
        !done
            .notices
            .iter()
            .any(|n| n.code == "3040" || n.code == "3076"),
        "3040 and 3076 must be consumed internally and excluded from notices"
    );

    let recorded = bank.recorded_requests();
    let hkcaz_reqs: Vec<&RecordedRequest> = recorded
        .iter()
        .filter(|r| r.business_segments.iter().any(|s| s == "HKCAZ"))
        .collect();
    assert_strict_3040_page_requests(&hkcaz_reqs, "HKCAZ", "iPhone-Push");

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn sparkasse_strict_3040_hkkaz_attaches_hktan4_on_every_page_with_3076_exemption() {
    let cfg = DummyBankConfig::default()
        .with_hipins_tan_required("HKKAZ", true)
        .with_mt940_pages(vec![
            TestMt940Page {
                expected_touchdown: None,
                booked_mt940: Some(sample_mt940_statement("SPK-M1", "11,00", "C")),
                next_touchdown: Some("TD-1".into()),
                reject_missing_hktan_with_9370: true,
                ..TestMt940Page::default()
            },
            TestMt940Page {
                expected_touchdown: Some("TD-1".into()),
                booked_mt940: Some(sample_mt940_statement("SPK-M2", "22,00", "D")),
                next_touchdown: Some("TD-2".into()),
                reject_missing_hktan_with_9370: true,
                ..TestMt940Page::default()
            },
            TestMt940Page {
                expected_touchdown: Some("TD-2".into()),
                booked_mt940: Some(sample_mt940_statement("SPK-M3", "33,00", "C")),
                next_touchdown: None,
                reject_missing_hktan_with_9370: true,
                ..TestMt940Page::default()
            },
        ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(
            &acct,
            DateRange::unbounded(),
            FetchOptions {
                prefer_format: Some(StatementFormat::Mt940),
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Step::Done for 3076-exempt 3-page HKKAZ");
    };

    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.raw_documents.len(), 3);
    assert!(
        done.value
            .raw_documents
            .iter()
            .all(|d| d.format == StatementFormat::Mt940)
    );
    assert_eq!(done.value.transactions.len(), 3);
    assert_eq!(
        done.value.transactions[0].amount,
        Decimal::from_str("11.00").unwrap()
    );
    assert_eq!(
        done.value.transactions[1].amount,
        Decimal::from_str("-22.00").unwrap()
    );
    assert_eq!(
        done.value.transactions[2].amount,
        Decimal::from_str("33.00").unwrap()
    );
    assert!(
        !done
            .notices
            .iter()
            .any(|n| n.code == "3040" || n.code == "3076"),
        "3040 and 3076 must be consumed internally and excluded from notices"
    );

    let recorded = bank.recorded_requests();
    let hkkaz_reqs: Vec<&RecordedRequest> = recorded
        .iter()
        .filter(|r| r.business_segments.iter().any(|s| s == "HKKAZ"))
        .collect();
    assert_strict_3040_page_requests(&hkkaz_reqs, "HKKAZ", "iPhone-Push");

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_page2_9075_retries_learns_survives_freeze_thaw_and_attaches_hktan4_on_page3() {
    let cfg = DummyBankConfig::default()
        .with_hipins_tan_required("HKCAZ", false)
        .with_camt_pages(vec![
            TestCamtPage {
                expected_touchdown: None,
                booked_xmls: vec![sample_camt_xml("L9075-P1", "10.00", "CRDT", "Payer 1")],
                next_touchdown: Some("TD-2".into()),
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-2".into()),
                booked_xmls: vec![sample_camt_xml("L9075-P2", "20.00", "DBIT", "Merchant 2")],
                next_touchdown: Some("TD-3".into()),
                require_9075_if_no_hktan: true,
                require_tan: Some(LoginScaMode::ManualTan {
                    expected_tan: "334455".into(),
                    challenge_text: "Approve page 2 after 9075".into(),
                    hhduc: None,
                    max_wrong_attempts: 3,
                }),
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-3".into()),
                booked_xmls: vec![sample_camt_xml("L9075-P3", "30.00", "CRDT", "Payer 3")],
                next_touchdown: None,
                reject_missing_hktan_with_9370: true,
                ..TestCamtPage::default()
            },
        ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "922").await;
    let acct = dialog.accounts()[0].clone();

    let Step::NeedTan { challenge, .. } = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::NeedTan on page 2 after 9075 retry");
    };
    assert_eq!(
        challenge.challenge_text.as_deref(),
        Some("Approve page 2 after 9075")
    );
    assert!(
        dialog
            .session_state()
            .tan_required_learned
            .contains(&"HKCAZ".to_owned())
    );

    // Freeze -> JSON -> thaw and verify tan_required_learned survives serialization.
    let paused = dialog.freeze().unwrap();
    let json = paused.to_json().unwrap();
    let restored = PausedDialog::from_json(&json).unwrap();
    let (mut thawed, pending_resume) = Dialog::thaw(restored, &client, &creds).unwrap();
    assert!(
        thawed
            .session_state()
            .tan_required_learned
            .contains(&"HKCAZ".to_owned()),
        "tan_required_learned must survive freeze/thaw"
    );
    let Some(PendingResume::Transactions(resume)) = pending_resume else {
        panic!("expected PendingResume::Transactions after thaw");
    };

    let Step::Done(done) = thawed
        .submit_tan(resume, &Tan::new("334455").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done after submitting page 2 TAN");
    };

    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.transactions.len(), 3);

    // Exactly 4 HKCAZ requests: P1 (no HKTAN), P2 (no HKTAN -> 9075), P2 retry (HKTAN:4, same TD-2),
    // and P3 immediately with HKTAN:4 (TD-3, no second 9075).
    let recorded = bank.recorded_requests();
    let hkcaz_reqs: Vec<&RecordedRequest> = recorded
        .iter()
        .filter(|r| r.business_segments.iter().any(|s| s == "HKCAZ"))
        .collect();
    assert_eq!(hkcaz_reqs.len(), 4);

    assert_eq!(hkcaz_reqs[0].business_segments, vec!["HKCAZ"]);
    assert_eq!(hkcaz_reqs[0].hktan_process, None);
    assert_eq!(hkcaz_reqs[0].touchdown, None);

    assert_eq!(hkcaz_reqs[1].business_segments, vec!["HKCAZ"]);
    assert_eq!(hkcaz_reqs[1].hktan_process, None);
    assert_eq!(hkcaz_reqs[1].touchdown.as_deref(), Some("TD-2"));

    assert_eq!(hkcaz_reqs[2].business_segments, vec!["HKCAZ", "HKTAN"]);
    assert_eq!(hkcaz_reqs[2].hktan_process.as_deref(), Some("4"));
    assert_eq!(hkcaz_reqs[2].hktan_order_code.as_deref(), Some("HKCAZ"));
    assert_eq!(hkcaz_reqs[2].touchdown.as_deref(), Some("TD-2"));

    assert_eq!(hkcaz_reqs[3].business_segments, vec!["HKCAZ", "HKTAN"]);
    assert_eq!(hkcaz_reqs[3].hktan_process.as_deref(), Some("4"));
    assert_eq!(hkcaz_reqs[3].hktan_order_code.as_deref(), Some("HKCAZ"));
    assert_eq!(hkcaz_reqs[3].touchdown.as_deref(), Some("TD-3"));

    let final_state = thawed.end().await.unwrap();
    assert!(
        final_state
            .tan_required_learned
            .contains(&"HKCAZ".to_owned())
    );
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_page2_9075_with_9800_abort_learns_skips_retry_and_preserves_page1() {
    let cfg = DummyBankConfig::default()
        .with_hipins_tan_required("HKCAZ", false)
        .with_camt_pages(vec![
            TestCamtPage {
                expected_touchdown: None,
                booked_xmls: vec![sample_camt_xml("ABORT-P1", "42.00", "CRDT", "Payer 1")],
                next_touchdown: Some("TD-2".into()),
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-2".into()),
                require_9075_if_no_hktan: true,
                ..TestCamtPage::default()
            },
        ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(TransformTransport {
        inner: Arc::clone(&bank),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                let has_9075 = inner.iter().any(|seg| {
                    seg.code == "HIRMS"
                        && seg.elements.iter().any(|e| {
                            e.as_group()
                                .and_then(|g| g.first())
                                .and_then(Element::as_text)
                                == Some("9075")
                        })
                });
                if has_9075 && let Some(hirmg) = inner.iter_mut().find(|s| s.code == "HIRMG") {
                    hirmg.elements.push(Element::group(vec![
                        Element::text("9800"),
                        Element::Empty,
                        Element::text("Dialog abgebrochen."),
                    ]));
                }
            })
        },
    });
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client_with_transport(transport, clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure after page 2 9075+9800");
    };

    assert!(dialog.is_ended());
    assert!(
        dialog
            .session_state()
            .tan_required_learned
            .contains(&"HKCAZ".to_owned()),
        "9075 must be recorded in tan_required_learned even when paired with 9800 abort"
    );
    assert_eq!(done.value.transactions.len(), 1);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("ABORT-P1")
    );
    assert!(matches!(
        done.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("9075")
    ));

    // Only P1 and the single aborted P2 attempt: no retry on the ended dialog.
    let hkcaz_count = bank
        .recorded_requests()
        .iter()
        .filter(|r| r.business_segments.iter().any(|s| s == "HKCAZ"))
        .count();
    assert_eq!(hkcaz_count, 2);
}

#[tokio::test]
async fn hkcaz_page1_9370_returns_unsupported_bank_error_without_retry_or_learning() {
    let cfg = DummyBankConfig::default()
        .with_hipins_tan_required("HKCAZ", false)
        .with_camt_pages(vec![TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("R9370-P1", "10.00", "CRDT", "Payer 1")],
            reject_missing_hktan_with_9370: true,
            ..TestCamtPage::default()
        }]);

    let bank = Arc::new(DummyBank::new(cfg));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let err = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap_err();
    match err {
        FinTSError::Bank(bank_err) => {
            assert_eq!(bank_err.primary.code, "9370");
            assert_eq!(bank_err.category, ErrorCategory::Unsupported);
        }
        other => panic!("expected FinTSError::Bank(9370), got {other:?}"),
    }

    let hkcaz_count = bank
        .recorded_requests()
        .iter()
        .filter(|r| r.business_segments.iter().any(|s| s == "HKCAZ"))
        .count();
    assert_eq!(hkcaz_count, 1, "9370 must not trigger automatic retry");
    assert!(dialog.session_state().tan_required_learned.is_empty());

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_page2_9370_preserves_page1_as_partial_failure_without_retry_or_learning() {
    let cfg = DummyBankConfig::default()
        .with_hipins_tan_required("HKCAZ", false)
        .with_camt_pages(vec![
            TestCamtPage {
                expected_touchdown: None,
                booked_xmls: vec![sample_camt_xml("R9370-OK1", "15.00", "CRDT", "Payer 1")],
                next_touchdown: Some("TD-2".into()),
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-2".into()),
                booked_xmls: vec![sample_camt_xml("R9370-P2", "25.00", "CRDT", "Payer 2")],
                reject_missing_hktan_with_9370: true,
                ..TestCamtPage::default()
            },
        ]);

    let bank = Arc::new(DummyBank::new(cfg));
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
        panic!("expected Step::Done with PartialFailure on page 2 9370");
    };

    assert_eq!(done.value.transactions.len(), 1);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("R9370-OK1")
    );
    assert!(matches!(
        done.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("9370")
    ));

    let hkcaz_count = bank
        .recorded_requests()
        .iter()
        .filter(|r| r.business_segments.iter().any(|s| s == "HKCAZ"))
        .count();
    assert_eq!(
        hkcaz_count, 2,
        "page 2 9370 must not trigger automatic retry"
    );
    assert!(dialog.session_state().tan_required_learned.is_empty());

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_mid_pagination_decoupled_pushtan_preserves_polls_and_state_across_freeze_thaw() {
    let cfg = DummyBankConfig::default()
        .with_decoupled_max_polls(5)
        .with_camt_pages(vec![
            TestCamtPage {
                expected_touchdown: None,
                booked_xmls: vec![sample_camt_xml("DEC-P1", "10.00", "CRDT", "Payer 1")],
                next_touchdown: Some("TD-2".into()),
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-2".into()),
                booked_xmls: vec![sample_camt_xml("DEC-P2", "20.00", "DBIT", "Merchant 2")],
                next_touchdown: Some("TD-3".into()),
                require_tan: Some(LoginScaMode::DecoupledPushTan {
                    pending_polls: 2,
                    challenge_text: "Approve page 2 in banking app".into(),
                }),
                ..TestCamtPage::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-3".into()),
                booked_xmls: vec![sample_camt_xml("DEC-P3", "30.00", "CRDT", "Payer 3")],
                next_touchdown: None,
                reject_missing_hktan_with_9370: true,
                ..TestCamtPage::default()
            },
        ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::NeedTan {
        challenge: c0,
        resume: r0,
    } = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected decoupled Step::NeedTan on page 2");
    };
    assert!(c0.decoupled);
    assert_eq!(
        c0.challenge_text.as_deref(),
        Some("Approve page 2 in banking app")
    );
    assert_eq!(c0.polls_remaining, Some(5));

    // Poll #1 before freeze -> 3956 pending, polls_used == 1.
    let Step::NeedTan { challenge: c1, .. } = dialog.poll(r0).await.unwrap() else {
        panic!("expected 3956 pending on poll 1");
    };
    assert_eq!(c1.polls_remaining, Some(4));

    // Freeze -> JSON -> thaw and verify polls_used and PendingTransactionsState survived.
    let paused = dialog.freeze().unwrap();
    let json = paused.to_json().unwrap();
    let restored = PausedDialog::from_json(&json).unwrap();
    match restored.pending_job.as_ref() {
        Some(PendingJobState::Transactions { tan, state }) => {
            assert_eq!(tan.polls_used, 1);
            assert_eq!(state.pages_fetched, 1);
            assert_eq!(state.current_touchdown.as_deref(), Some("TD-2"));
            assert_eq!(state.raw_documents.len(), 1);
        }
        other => {
            panic!("expected PendingJobState::Transactions in restored snapshot, got {other:?}")
        }
    }

    let (mut thawed, pending_resume) = Dialog::thaw(restored, &client, &creds).unwrap();
    let Some(PendingResume::Transactions(r_thawed)) = pending_resume else {
        panic!("expected PendingResume::Transactions after thaw");
    };

    // Poll #2 after thaw -> 3956 pending, polls_used == 2 (polls_remaining == 3).
    let Step::NeedTan {
        challenge: c2,
        resume: r2,
    } = thawed.poll(r_thawed).await.unwrap()
    else {
        panic!("expected 3956 pending on poll 2");
    };
    assert_eq!(c2.polls_remaining, Some(3));

    // Poll #3 -> 0020 completes page 2 and automatically fetches page 3 with HKTAN:4.
    let Step::Done(done) = thawed.poll(r2).await.unwrap() else {
        panic!("expected Step::Done after decoupled approval on poll 3");
    };

    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.transactions.len(), 3);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("DEC-P1")
    );
    assert_eq!(
        done.value.transactions[1].bank_reference.as_deref(),
        Some("DEC-P2")
    );
    assert_eq!(
        done.value.transactions[2].bank_reference.as_deref(),
        Some("DEC-P3")
    );

    let recorded = bank.recorded_requests();
    let poll_reqs: Vec<&RecordedRequest> = recorded
        .iter()
        .filter(|r| r.business_segments == vec!["HKTAN"])
        .collect();
    assert_eq!(poll_reqs.len(), 3);
    assert!(
        poll_reqs
            .iter()
            .all(|r| r.hktan_process.as_deref() == Some("S"))
    );

    let page3_req = recorded
        .iter()
        .find(|r| {
            r.business_segments.iter().any(|s| s == "HKCAZ")
                && r.touchdown.as_deref() == Some("TD-3")
        })
        .expect("expected page 3 HKCAZ request");
    assert_eq!(page3_req.business_segments, vec!["HKCAZ", "HKTAN"]);
    assert_eq!(page3_req.hktan_process.as_deref(), Some("4"));
    assert_eq!(page3_req.hktan_order_code.as_deref(), Some("HKCAZ"));
    assert_eq!(page3_req.hktan_medium.as_deref(), Some("iPhone-Push"));

    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_3040_missing_or_empty_touchdown_returns_partial_failure_never_complete() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    // Case A: 3040 with missing touchdown parameter (only 3 DEG components) on page 1.
    let cfg_missing = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![sample_camt_xml("M3040-P1", "12.00", "CRDT", "Payer 1")],
        next_touchdown: Some("TD-DROP".into()),
        ..TestCamtPage::default()
    }]);
    let bank_a = Arc::new(DummyBank::new(cfg_missing));
    let transport_a = Arc::new(TransformTransport {
        inner: Arc::clone(&bank_a),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                for seg in inner.iter_mut().filter(|s| s.code == "HIRMS") {
                    for elem in &mut seg.elements {
                        if let Element::Group(items) = elem
                            && items.first().and_then(Element::as_text) == Some("3040")
                        {
                            items.truncate(3);
                        }
                    }
                }
            })
        },
    });
    let client_a = make_client_with_transport(transport_a, Arc::new(FakeClock::new(1_773_576_000)));
    let (mut dialog_a, _) = open_ready_dialog(&client_a, &creds, "921").await;
    let acct_a = dialog_a.accounts()[0].clone();

    let Step::Done(done_a) = dialog_a
        .transactions(&acct_a, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure on 3040 missing touchdown");
    };
    assert_eq!(done_a.value.transactions.len(), 1);
    assert_eq!(
        done_a.value.transactions[0].bank_reference.as_deref(),
        Some("M3040-P1")
    );
    assert!(matches!(
        done_a.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("3040")
    ));
    dialog_a.end().await.unwrap();
    assert!(bank_a.all_dialogs_ended());

    // Case B: Page 1 succeeds normally, page 2 returns 3040 with an empty touchdown parameter.
    let cfg_empty = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("E3040-P1", "10.00", "CRDT", "Payer 1")],
            next_touchdown: Some("TD-2".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-2".into()),
            booked_xmls: vec![sample_camt_xml("E3040-P2", "20.00", "CRDT", "Payer 2")],
            next_touchdown: Some("TD-EMPTY".into()),
            ..TestCamtPage::default()
        },
    ]);
    let bank_b = Arc::new(DummyBank::new(cfg_empty));
    let transport_b = Arc::new(TransformTransport {
        inner: Arc::clone(&bank_b),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                for seg in inner.iter_mut().filter(|s| s.code == "HIRMS") {
                    for elem in &mut seg.elements {
                        if let Element::Group(items) = elem
                            && items.first().and_then(Element::as_text) == Some("3040")
                            && items.get(3).and_then(Element::as_text) == Some("TD-EMPTY")
                        {
                            items[3] = Element::Empty;
                        }
                    }
                }
            })
        },
    });
    let client_b = make_client_with_transport(transport_b, Arc::new(FakeClock::new(1_773_576_000)));
    let (mut dialog_b, _) = open_ready_dialog(&client_b, &creds, "921").await;
    let acct_b = dialog_b.accounts()[0].clone();

    let Step::Done(done_b) = dialog_b
        .transactions(&acct_b, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure on 3040 empty touchdown");
    };
    assert_eq!(done_b.value.transactions.len(), 2);
    assert!(matches!(
        done_b.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 2,
            ref error,
        } if error.contains("3040")
    ));
    dialog_b.end().await.unwrap();
    assert!(bank_b.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_page2_0030_without_hitan_preserves_page1_as_partial_failure() {
    let cfg = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("NOHITAN-P1", "50.00", "CRDT", "Payer 1")],
            next_touchdown: Some("TD-2".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-2".into()),
            booked_xmls: vec![sample_camt_xml("NOHITAN-P2", "60.00", "CRDT", "Payer 2")],
            require_tan: Some(LoginScaMode::ManualTan {
                expected_tan: "123456".into(),
                challenge_text: "Approve page 2".into(),
                hhduc: None,
                max_wrong_attempts: 3,
            }),
            ..TestCamtPage::default()
        },
    ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(TransformTransport {
        inner: Arc::clone(&bank),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                let has_0030 = inner.iter().any(|seg| {
                    seg.code == "HIRMS"
                        && seg.elements.iter().any(|e| {
                            e.as_group()
                                .and_then(|g| g.first())
                                .and_then(Element::as_text)
                                == Some("0030")
                        })
                });
                if has_0030 {
                    inner.retain(|s| s.code != "HITAN");
                }
            })
        },
    });
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client_with_transport(transport, clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "922").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure when page 2 0030 omits HITAN");
    };

    assert_eq!(done.value.transactions.len(), 1);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("NOHITAN-P1")
    );
    assert!(matches!(
        done.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("HITAN")
    ));

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn hkcaz_page2_malformed_bpd_segment_preserves_page1_as_partial_failure() {
    let cfg = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("BADBPD-P1", "70.00", "CRDT", "Payer 1")],
            next_touchdown: Some("TD-2".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-2".into()),
            booked_xmls: vec![sample_camt_xml("BADBPD-P2", "80.00", "CRDT", "Payer 2")],
            next_touchdown: None,
            ..TestCamtPage::default()
        },
    ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(TransformTransport {
        inner: Arc::clone(&bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            let is_page2 = req.windows(4).any(|w| w == b"TD-2");
            if !is_page2 {
                return resp;
            }
            rewrite_response_inner_segments(&resp, |inner| {
                let next_num = inner.last().map_or(2, |s| s.number) + 1;
                inner.push(RawSegment::new(
                    "HIBPA",
                    next_num,
                    3,
                    vec![Element::text("INVALID-VERSION")],
                ));
            })
        },
    });
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client_with_transport(transport, clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure on malformed page 2 BPD");
    };

    assert_eq!(done.value.transactions.len(), 1);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("BADBPD-P1")
    );
    assert!(matches!(
        done.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("HIBPA")
    ));

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

struct CorruptHnhbsTransport {
    inner: Arc<DummyBank>,
}

impl Transport for CorruptHnhbsTransport {
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let mut outer = tokenize(fints_message).unwrap();
        if let Some(hnhbk) = outer.first_mut()
            && hnhbk.code == "HNHBK"
            && let Some(len_elem) = hnhbk.elements.get_mut(0)
        {
            *len_elem = Element::text("000000000000");
        }
        if let Some(hnhbs) = outer.last_mut()
            && hnhbs.code == "HNHBS"
            && let Some(msg_num_elem) = hnhbs.elements.get_mut(0)
        {
            *msg_num_elem = Element::text("99");
        }
        let mut tampered = serialize(&outer).unwrap();
        let len_str = format!("{:012}", tampered.len());
        tampered[10..22].copy_from_slice(len_str.as_bytes());
        Box::pin(async move { self.inner.exchange(url, &tampered).await })
    }
}

#[tokio::test]
async fn dummybank_rejects_hnhbs_message_number_mismatch_with_transport_error() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let transport = Arc::new(CorruptHnhbsTransport { inner: bank });
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client_with_transport(transport, clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());

    let err = synchronise(&client, &creds, &initial).await.unwrap_err();
    match err {
        FinTSError::Transport(te) => {
            assert_eq!(te.kind, TransportErrorKind::Other);
            assert!(
                te.message.contains("HNHBS message_number"),
                "unexpected error message: {}",
                te.message
            );
        }
        other => panic!("expected FinTSError::Transport for HNHBS mismatch, got {other:?}"),
    }
}

struct FailOnMatchTransport {
    inner: Arc<DummyBank>,
    needle: Vec<u8>,
    error_message: String,
}

impl Transport for FailOnMatchTransport {
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let should_fail = fints_message
            .windows(self.needle.len())
            .any(|w| w == self.needle.as_slice());
        let msg = self.error_message.clone();
        let req = fints_message.to_vec();
        Box::pin(async move {
            if should_fail {
                return Err(TransportError::new(TransportErrorKind::Timeout, msg));
            }
            self.inner.exchange(url, &req).await
        })
    }
}

#[tokio::test]
async fn transactions_rejects_direct_mt942_prefer_format_with_invalid_config() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_773_576_000));
    let client = make_client(Arc::clone(&bank), clock);
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let err = dialog
        .transactions(
            &acct,
            DateRange::unbounded(),
            FetchOptions {
                prefer_format: Some(StatementFormat::Mt942),
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, FinTSError::InvalidConfig(ref msg) if msg.contains("Mt942")),
        "expected InvalidConfig for direct Mt942 request, got {err:?}"
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn transactions_explicit_camt052_preference_succeeds_or_fails_on_unsupported_descriptors() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    // Case A: Explicit StatementFormat::Camt052 succeeds when BPD advertises a supported descriptor.
    let cfg_ok = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![sample_camt_xml("EXPLICIT-C1", "75.00", "CRDT", "Payer")],
        next_touchdown: None,
        ..TestCamtPage::default()
    }]);
    let bank_ok = Arc::new(DummyBank::new(cfg_ok));
    let client_ok = make_client(
        Arc::clone(&bank_ok),
        Arc::new(FakeClock::new(1_773_576_000)),
    );
    let (mut dialog_ok, _) = open_ready_dialog(&client_ok, &creds, "921").await;
    let acct_ok = dialog_ok.accounts()[0].clone();

    let Step::Done(done) = dialog_ok
        .transactions(
            &acct_ok,
            DateRange::unbounded(),
            FetchOptions {
                prefer_format: Some(StatementFormat::Camt052),
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Step::Done for explicit Camt052 preference");
    };
    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.raw_documents.len(), 1);
    assert_eq!(done.value.raw_documents[0].format, StatementFormat::Camt052);
    assert_eq!(done.value.transactions.len(), 1);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("EXPLICIT-C1")
    );
    dialog_ok.end().await.unwrap();
    assert!(bank_ok.all_dialogs_ended());

    // Case B: HICAZS advertises only unsupported camt.052 descriptors (.01 and .99).
    let cfg_unsup = DummyBankConfig {
        camt_descriptors: vec![
            "urn:iso:std:iso:20022:tech:xsd:camt.052.001.01".into(),
            "urn:iso:std:iso:20022:tech:xsd:camt.052.001.99".into(),
        ],
        ..DummyBankConfig::default()
    };
    let bank_unsup = Arc::new(DummyBank::new(cfg_unsup));
    let client_unsup = make_client(
        Arc::clone(&bank_unsup),
        Arc::new(FakeClock::new(1_773_576_000)),
    );
    let (mut dialog_unsup, _) = open_ready_dialog(&client_unsup, &creds, "921").await;
    let acct_unsup = dialog_unsup.accounts()[0].clone();

    let err_unsup = dialog_unsup
        .transactions(
            &acct_unsup,
            DateRange::unbounded(),
            FetchOptions {
                prefer_format: Some(StatementFormat::Camt052),
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_unsup, FinTSError::UnsupportedOperation(ref msg) if msg.contains("camt.052")),
        "expected UnsupportedOperation for unsupported camt.052 descriptors, got {err_unsup:?}"
    );
    dialog_unsup.end().await.unwrap();
    assert!(bank_unsup.all_dialogs_ended());

    // Case C: HICAZS advertises no camt.052 descriptors at all.
    let cfg_empty = DummyBankConfig {
        camt_descriptors: Vec::new(),
        ..DummyBankConfig::default()
    };
    let bank_empty = Arc::new(DummyBank::new(cfg_empty));
    let client_empty = make_client(
        Arc::clone(&bank_empty),
        Arc::new(FakeClock::new(1_773_576_000)),
    );
    let (mut dialog_empty, _) = open_ready_dialog(&client_empty, &creds, "921").await;
    let acct_empty = dialog_empty.accounts()[0].clone();

    let err_empty = dialog_empty
        .transactions(
            &acct_empty,
            DateRange::unbounded(),
            FetchOptions {
                prefer_format: Some(StatementFormat::Camt052),
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err_empty, FinTSError::UnsupportedOperation(ref msg) if msg.contains("camt.052")),
        "expected UnsupportedOperation for empty camt.052 descriptors, got {err_empty:?}"
    );
    dialog_empty.end().await.unwrap();
    assert!(bank_empty.all_dialogs_ended());
}

#[tokio::test]
async fn transactions_page2_transport_error_preserves_page1_as_partial_failure() {
    let cfg = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("IOERR-P1", "44.00", "CRDT", "Payer 1")],
            next_touchdown: Some("TD-IOERR-2".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-IOERR-2".into()),
            booked_xmls: vec![sample_camt_xml("IOERR-P2", "55.00", "CRDT", "Payer 2")],
            next_touchdown: None,
            ..TestCamtPage::default()
        },
    ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(FailOnMatchTransport {
        inner: Arc::clone(&bank),
        needle: b"TD-IOERR-2".to_vec(),
        error_message: "page 2 socket timeout".into(),
    });
    let client = make_client_with_transport(transport, Arc::new(FakeClock::new(1_773_576_000)));
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure on page 2 transport error");
    };

    assert_eq!(done.value.raw_documents.len(), 1);
    assert_eq!(done.value.transactions.len(), 1);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("IOERR-P1")
    );
    assert!(matches!(
        done.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("page 2 socket timeout")
    ));
}

#[tokio::test]
async fn transactions_malformed_hicaz_and_hikaz_returns_err_on_page1_and_partial_failure_on_page2()
{
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    // Case A: Malformed HICAZ on page 1 returns Err.
    let cfg_p1 = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![sample_camt_xml("BAD-P1", "10.00", "CRDT", "Payer 1")],
        next_touchdown: None,
        ..TestCamtPage::default()
    }]);
    let bank_p1 = Arc::new(DummyBank::new(cfg_p1));
    let transport_p1 = Arc::new(TransformTransport {
        inner: Arc::clone(&bank_p1),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                for seg in inner.iter_mut().filter(|s| s.code == "HICAZ") {
                    if let Some(de3) = seg.elements.get_mut(2) {
                        *de3 = Element::text("not-binary");
                    }
                }
            })
        },
    });
    let client_p1 =
        make_client_with_transport(transport_p1, Arc::new(FakeClock::new(1_773_576_000)));
    let (mut dialog_p1, _) = open_ready_dialog(&client_p1, &creds, "921").await;
    let acct_p1 = dialog_p1.accounts()[0].clone();

    let err_p1 = dialog_p1
        .transactions(&acct_p1, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err_p1, FinTSError::Codec(_)),
        "expected Codec error for malformed page 1 HICAZ, got {err_p1:?}"
    );
    dialog_p1.end().await.unwrap();
    assert!(bank_p1.all_dialogs_ended());

    // Case B: Malformed HICAZ on page 2 preserves page 1 in PartialFailure.
    let cfg_p2 = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("GOOD-P1", "21.00", "CRDT", "Payer 1")],
            next_touchdown: Some("TD-BAD-HICAZ".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-BAD-HICAZ".into()),
            booked_xmls: vec![sample_camt_xml("BAD-P2", "22.00", "CRDT", "Payer 2")],
            next_touchdown: None,
            ..TestCamtPage::default()
        },
    ]);
    let bank_p2 = Arc::new(DummyBank::new(cfg_p2));
    let transport_p2 = Arc::new(TransformTransport {
        inner: Arc::clone(&bank_p2),
        transform: |req: &[u8], resp: Vec<u8>| {
            if !req.windows(12).any(|w| w == b"TD-BAD-HICAZ") {
                return resp;
            }
            rewrite_response_inner_segments(&resp, |inner| {
                for seg in inner.iter_mut().filter(|s| s.code == "HICAZ") {
                    if let Some(de3) = seg.elements.get_mut(2) {
                        *de3 = Element::text("not-binary");
                    }
                }
            })
        },
    });
    let client_p2 =
        make_client_with_transport(transport_p2, Arc::new(FakeClock::new(1_773_576_000)));
    let (mut dialog_p2, _) = open_ready_dialog(&client_p2, &creds, "921").await;
    let acct_p2 = dialog_p2.accounts()[0].clone();

    let Step::Done(done_p2) = dialog_p2
        .transactions(&acct_p2, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure for malformed page 2 HICAZ");
    };
    assert_eq!(done_p2.value.transactions.len(), 1);
    assert_eq!(
        done_p2.value.transactions[0].bank_reference.as_deref(),
        Some("GOOD-P1")
    );
    assert!(matches!(
        done_p2.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("HICAZ")
    ));
    dialog_p2.end().await.unwrap();
    assert!(bank_p2.all_dialogs_ended());

    // Case C: Malformed HIKAZ on page 2 preserves page 1 MT940 in PartialFailure.
    let cfg_mt = DummyBankConfig::default().with_mt940_pages(vec![
        TestMt940Page {
            expected_touchdown: None,
            booked_mt940: Some(sample_mt940_statement("MT-OK-1", "15,00", "C")),
            next_touchdown: Some("TD-BAD-HIKAZ".into()),
            ..TestMt940Page::default()
        },
        TestMt940Page {
            expected_touchdown: Some("TD-BAD-HIKAZ".into()),
            booked_mt940: Some(sample_mt940_statement("MT-BAD-2", "25,00", "C")),
            next_touchdown: None,
            ..TestMt940Page::default()
        },
    ]);
    let bank_mt = Arc::new(DummyBank::new(cfg_mt));
    let transport_mt = Arc::new(TransformTransport {
        inner: Arc::clone(&bank_mt),
        transform: |req: &[u8], resp: Vec<u8>| {
            if !req.windows(12).any(|w| w == b"TD-BAD-HIKAZ") {
                return resp;
            }
            rewrite_response_inner_segments(&resp, |inner| {
                for seg in inner.iter_mut().filter(|s| s.code == "HIKAZ") {
                    if let Some(de1) = seg.elements.get_mut(0) {
                        *de1 = Element::text("not-binary");
                    }
                }
            })
        },
    });
    let client_mt =
        make_client_with_transport(transport_mt, Arc::new(FakeClock::new(1_773_576_000)));
    let (mut dialog_mt, _) = open_ready_dialog(&client_mt, &creds, "921").await;
    let acct_mt = dialog_mt.accounts()[0].clone();

    let Step::Done(done_mt) = dialog_mt
        .transactions(
            &acct_mt,
            DateRange::unbounded(),
            FetchOptions {
                prefer_format: Some(StatementFormat::Mt940),
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure for malformed page 2 HIKAZ");
    };
    assert_eq!(done_mt.value.transactions.len(), 1);
    assert_eq!(
        done_mt.value.transactions[0].amount,
        Decimal::from_str("15.00").unwrap()
    );
    assert!(matches!(
        done_mt.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ref error,
        } if error.contains("HIKAZ")
    ));
    dialog_mt.end().await.unwrap();
    assert!(bank_mt.all_dialogs_ended());
}

#[tokio::test]
async fn transactions_page1_0030_without_hitan_returns_invalid_response() {
    let cfg = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![sample_camt_xml("NOHITAN-P1", "50.00", "CRDT", "Payer 1")],
        require_tan: Some(LoginScaMode::ManualTan {
            expected_tan: "123456".into(),
            challenge_text: "Approve page 1".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        }),
        ..TestCamtPage::default()
    }]);

    let bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(TransformTransport {
        inner: Arc::clone(&bank),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                let has_0030 = inner.iter().any(|seg| {
                    seg.code == "HIRMS"
                        && seg.elements.iter().any(|e| {
                            e.as_group()
                                .and_then(|g| g.first())
                                .and_then(Element::as_text)
                                == Some("0030")
                        })
                });
                if has_0030 {
                    inner.retain(|s| s.code != "HITAN");
                }
            })
        },
    });
    let client = make_client_with_transport(transport, Arc::new(FakeClock::new(1_773_576_000)));
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "922").await;
    let acct = dialog.accounts()[0].clone();

    let err = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap_err();
    assert!(
        matches!(err, FinTSError::InvalidResponse(ref msg) if msg.contains("HITAN")),
        "expected InvalidResponse when page 1 0030 omits HITAN, got {err:?}"
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn resume_transactions_after_tan_handles_direct_done_and_partial_failure() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    // Case A: Final page requires TAN and completes directly (PageOutcome::Done).
    let cfg_done = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![sample_camt_xml("TAN-LAST", "99.00", "CRDT", "Payer")],
        next_touchdown: None,
        require_tan: Some(LoginScaMode::ManualTan {
            expected_tan: "778899".into(),
            challenge_text: "Approve single-page fetch".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        }),
        ..TestCamtPage::default()
    }]);
    let bank_done = Arc::new(DummyBank::new(cfg_done));
    let client_done = make_client(
        Arc::clone(&bank_done),
        Arc::new(FakeClock::new(1_773_576_000)),
    );
    let (mut dialog_done, _) = open_ready_dialog(&client_done, &creds, "922").await;
    let acct_done = dialog_done.accounts()[0].clone();

    let Step::NeedTan { resume, .. } = dialog_done
        .transactions(&acct_done, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::NeedTan on TAN-gated last page");
    };
    let Step::Done(done) = dialog_done
        .submit_tan(resume, &Tan::new("778899").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done directly after TAN");
    };
    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.transactions.len(), 1);
    assert_eq!(
        done.value.transactions[0].bank_reference.as_deref(),
        Some("TAN-LAST")
    );
    dialog_done.end().await.unwrap();
    assert!(bank_done.all_dialogs_ended());

    // Case B: Page 2 requires TAN and its post-TAN response triggers a pagination cycle
    // (PageOutcome::PartialFailure inside resume_transactions_after_tan).
    let cfg_partial = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![sample_camt_xml("TAN-PF-1", "10.00", "CRDT", "Payer 1")],
            next_touchdown: Some("TD-REPEAT".into()),
            ..TestCamtPage::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-REPEAT".into()),
            booked_xmls: vec![sample_camt_xml("TAN-PF-2", "20.00", "CRDT", "Payer 2")],
            next_touchdown: Some("TD-REPEAT".into()),
            require_tan: Some(LoginScaMode::ManualTan {
                expected_tan: "112233".into(),
                challenge_text: "Approve page 2 with cycle".into(),
                hhduc: None,
                max_wrong_attempts: 3,
            }),
            ..TestCamtPage::default()
        },
    ]);
    let bank_partial = Arc::new(DummyBank::new(cfg_partial));
    let client_partial = make_client(
        Arc::clone(&bank_partial),
        Arc::new(FakeClock::new(1_773_576_000)),
    );
    let (mut dialog_partial, _) = open_ready_dialog(&client_partial, &creds, "922").await;
    let acct_partial = dialog_partial.accounts()[0].clone();

    let Step::NeedTan { resume: r_pf, .. } = dialog_partial
        .transactions(
            &acct_partial,
            DateRange::unbounded(),
            FetchOptions::default(),
        )
        .await
        .unwrap()
    else {
        panic!("expected Step::NeedTan on page 2");
    };
    let Step::Done(done_pf) = dialog_partial
        .submit_tan(r_pf, &Tan::new("112233").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with PartialFailure after TAN cycle");
    };
    assert_eq!(done_pf.value.transactions.len(), 2);
    assert!(matches!(
        done_pf.value.completeness,
        FetchCompleteness::PartialFailure {
            pages_fetched: 2,
            ref error,
        } if error.contains("cycle")
    ));
    dialog_partial.end().await.unwrap();
    assert!(bank_partial.all_dialogs_ended());
}

#[tokio::test]
async fn hkkaz_parses_pending_mt942_entries_alongside_booked_mt940() {
    let booked = sample_mt940_statement("BOOKED-1", "125,50", "C");
    let full_mt942 = b"\r\n:20:VMK\r\n:25:12030000/0012345678\r\n:28C:0\r\n\
        :34F:EUR0,00\r\n\
        :61:2603150315D37,25NMSCPEND-1//BK-PEND-1\r\n\
        :86:166?00VORMERKPOSTEN?20EREF+PEND-E2E?21SVWZ+Pending Card Payment?32Coffee Shop\r\n\
        -\r\n";
    let split_at = full_mt942.windows(7).position(|w| w == b"Pending").unwrap() + 7;
    let mt942_chunk1 = full_mt942[..split_at].to_vec();
    let mt942_chunk2 = full_mt942[split_at..].to_vec();

    let cfg = DummyBankConfig::default().with_mt940_pages(vec![
        TestMt940Page {
            expected_touchdown: None,
            booked_mt940: Some(booked),
            pending_mt942: Some(mt942_chunk1),
            next_touchdown: Some("MT942-TD-2".into()),
            ..TestMt940Page::default()
        },
        TestMt940Page {
            expected_touchdown: Some("MT942-TD-2".into()),
            booked_mt940: None,
            pending_mt942: Some(mt942_chunk2),
            next_touchdown: None,
            ..TestMt940Page::default()
        },
    ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let client = make_client(Arc::clone(&bank), Arc::new(FakeClock::new(1_773_576_000)));
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let Step::Done(done) = dialog
        .transactions(
            &acct,
            DateRange::unbounded(),
            FetchOptions {
                prefer_format: Some(StatementFormat::Mt940),
                ..FetchOptions::default()
            },
        )
        .await
        .unwrap()
    else {
        panic!("expected Step::Done for HKKAZ with booked MT940 and pending MT942");
    };

    assert_eq!(done.value.completeness, FetchCompleteness::Complete);
    assert_eq!(done.value.raw_documents.len(), 3);
    assert_eq!(done.value.raw_documents[0].format, StatementFormat::Mt940);
    assert!(!done.value.raw_documents[0].pending);
    assert_eq!(done.value.raw_documents[1].format, StatementFormat::Mt942);
    assert!(done.value.raw_documents[1].pending);
    assert_eq!(done.value.raw_documents[2].format, StatementFormat::Mt942);
    assert!(done.value.raw_documents[2].pending);

    assert_eq!(done.value.transactions.len(), 2);
    let booked_tx = &done.value.transactions[0];
    assert_eq!(booked_tx.status, TransactionStatus::Booked);
    assert_eq!(booked_tx.amount, Decimal::from_str("125.50").unwrap());
    assert_eq!(booked_tx.end_to_end_id.as_deref(), Some("BOOKED-1"));

    let pending_tx = &done.value.transactions[1];
    assert_eq!(pending_tx.status, TransactionStatus::Pending);
    assert_eq!(pending_tx.amount, Decimal::from_str("-37.25").unwrap());
    assert_eq!(pending_tx.currency, None);
    assert_eq!(pending_tx.end_to_end_id.as_deref(), Some("PEND-E2E"));
    assert_eq!(
        pending_tx.remittance.as_deref(),
        Some("Pending Card Payment")
    );
    assert_eq!(
        pending_tx
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Coffee Shop")
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn balance_missing_hisal_segment_returns_invalid_response() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let transport = Arc::new(TransformTransport {
        inner: Arc::clone(&bank),
        transform: |_req: &[u8], resp: Vec<u8>| {
            rewrite_response_inner_segments(&resp, |inner| {
                inner.retain(|s| s.code != "HISAL");
            })
        },
    });
    let client = make_client_with_transport(transport, Arc::new(FakeClock::new(1_773_576_000)));
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    let (mut dialog, _) = open_ready_dialog(&client, &creds, "921").await;
    let acct = dialog.accounts()[0].clone();

    let err = dialog.balance(&acct).await.unwrap_err();
    assert!(
        matches!(err, FinTSError::InvalidResponse(ref msg) if msg.contains("HISAL")),
        "expected InvalidResponse when HISAL is missing, got {err:?}"
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}
