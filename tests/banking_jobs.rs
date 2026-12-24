//! End-to-end integration tests for Wave 3 (M3): `HKSPA` account enrichment, `HKSAL`
//! balances with `9075` learning, `HKCAZ` CAMT.052 pagination/mid-TAN/partial-failure/cycle/cap,
//! and `HKKAZ` MT940 fallback + mid-tag chunk concatenation.

use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use dummybank::{
    DummyBank, DummyBankConfig, LoginScaMode, TestCamtPage, TestMt940Page, TestSepaAccountFixture,
    build_matrix_hhduc,
};
use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{
    BankClient, BankConfig, BankProfile, Blz, BookingIdSource, BoxFuture, Clock, Credentials,
    DateRange, Dialog, FetchCompleteness, FetchOptions, FinTSError, PausedDialog, PendingResume,
    Pin, ProductId, ProductVersion, ProfileMaturity, SecurityFunction, SessionState,
    StatementFormat, Step, Tan, TanMedia, TransactionStatus, Transport, TransportError, UserId,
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
    // Provisional DKB profile defaults to BookingIdSource::None while preserving <AcctSvcrRef> in bank_reference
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
async fn explicit_booking_id_opt_in_populates_unique_booked_camt_entries_only() {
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
    .with_profile(BankProfile {
        booking_id_source: BookingIdSource::CamtEntryAcctSvcrRef,
        ..rs_fints::banks::dkb()
    });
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
