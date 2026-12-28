//! End-to-end dummy-account HTTP loopback protocol tests, HTTP security & error
//! classification tests, and secret/PII redaction verification across Debug, Display,
//! JSON persistence, errors, and captured `tracing` logs.

use std::fmt;
use std::sync::{Arc, Mutex};

use dummybank::{DummyBank, DummyBankConfig, LoginScaMode, TestAccountFixture, TestCamtPage};
use rs_fints::{
    BankClient, BankConfig, Blz, Credentials, DateRange, Dialog, ErrorCategory, FetchOptions,
    FinTSError, PausedDialog, PendingResume, Pin, ProductId, ProductVersion, SecurityFunction,
    SessionState, Step, Tan, Transport, UserId, open, synchronise,
};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// Minimal zero-dependency `tracing::Subscriber` that captures every emitted event
/// and all of its field values for secret-leakage verification.
#[derive(Clone, Default)]
struct LogCaptureSubscriber {
    events: Arc<Mutex<Vec<String>>>,
}

impl LogCaptureSubscriber {
    fn captured(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }
}

struct FieldRecorder(String);

impl Visit for FieldRecorder {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.0.push_str(&format!(" {}={value}", field.name()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.0.push_str(&format!(" {}={value:?}", field.name()));
    }
}

impl Subscriber for LogCaptureSubscriber {
    fn enabled(&self, _metadata: &Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut rec = FieldRecorder(format!(
            "[{} {}]",
            event.metadata().level(),
            event.metadata().target()
        ));
        event.record(&mut rec);
        self.events.lock().unwrap().push(rec.0);
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

#[tokio::test]
async fn redacts_canary_pin_tan_and_pii_across_debug_display_json_errors_and_tracing_logs() {
    let canary_pin = "CANARY_PIN_7391";
    let canary_tan = "CANARY_TAN_8426";
    let canary_iban = "DE00100000000000099988";
    let canary_owner = "Canary Owner Person";
    let canary_remittance = "Canary Remittance Secret Payroll";

    let camt_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Id><IBAN>{canary_iban}</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">420.00</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <AcctSvcrRef>CANARY-REF-1</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <RltdPties>
              <Dbtr><Pty><Nm>{canary_owner}</Nm></Pty></Dbtr>
            </RltdPties>
            <RmtInf><Ustrd>{canary_remittance}</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
    )
    .into_bytes();

    let bank_cfg = DummyBankConfig {
        blz: "10000000".into(),
        expected_pin: canary_pin.into(),
        accounts: vec![TestAccountFixture {
            account_number: "0000099988".into(),
            subaccount: Some("00".into()),
            blz: "10000000".into(),
            iban: canary_iban.into(),
            currency: "EUR".into(),
            owner_name: canary_owner.into(),
            product_name: "Dummy Giro".into(),
            allowed_orders: vec!["HKSAL".into(), "HKCAZ".into()],
        }],
        login_sca: LoginScaMode::ManualTan {
            expected_tan: canary_tan.into(),
            challenge_text: "Dummy TAN prompt".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        },
        camt_pages: vec![TestCamtPage {
            booked_xmls: vec![camt_xml],
            ..Default::default()
        }],
        ..Default::default()
    };

    let capture = LogCaptureSubscriber::default();
    let _guard = tracing::subscriber::set_default(capture.clone());

    let bank = Arc::new(DummyBank::new(bank_cfg));
    let client = BankClient::builder(
        ProductId::new("DUMMYPROD123").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        BankConfig::new(
            Blz::new("10000000").unwrap(),
            "https://dummy-bank.invalid/fints",
        )
        .unwrap(),
    )
    .with_transport(Arc::clone(&bank) as Arc<dyn Transport>)
    .build()
    .unwrap();

    let uid = UserId::new("dummy_user_redaction").unwrap();
    let pin = Pin::new(canary_pin).unwrap();
    let tan = Tan::new(canary_tan).unwrap();
    let creds = Credentials::new(uid.clone(), pin.clone());
    let initial = SessionState::new(Blz::new("10000000").unwrap(), uid.clone());

    // 1. Wrong-PIN failure -> inspect FinTSError Display & Debug
    let wrong_creds = Credentials::new(uid.clone(), Pin::new("WRONG_CANARY_PIN_0000").unwrap());
    let wrong_pin_err = synchronise(&client, &wrong_creds, &initial)
        .await
        .unwrap_err();
    assert!(matches!(
        &wrong_pin_err,
        FinTSError::Bank(b) if b.category == ErrorCategory::WrongPin
    ));
    let err_display = format!("{wrong_pin_err}");
    let err_debug = format!("{wrong_pin_err:?}");

    // 2. Full success flow: synchronise -> open -> freeze -> thaw -> submit_tan -> balance -> transactions -> end
    let mut state = synchronise(&client, &creds, &initial).await.unwrap().value;
    state.tan_method = Some(SecurityFunction::new("922").unwrap());
    let session_json = state.to_json().unwrap();
    let session_debug = format!("{state:?}");

    let (dialog, open_step) = open(&client, &creds, &state).await.unwrap();
    assert!(matches!(open_step, Step::NeedTan { .. }));

    let paused = dialog.freeze().unwrap();
    let paused_json = paused.to_json().unwrap();
    let paused_debug = format!("{paused:?}");

    let (mut thawed, pending) = Dialog::thaw(
        PausedDialog::from_json(&paused_json).unwrap(),
        &client,
        &creds,
    )
    .unwrap();
    let Some(PendingResume::Open(resume)) = pending else {
        panic!("expected PendingResume::Open");
    };
    let Step::Done(_) = thawed.submit_tan(resume, &tan).await.unwrap() else {
        panic!("expected Step::Done after submitting canary TAN");
    };

    let acct = thawed.accounts()[0].clone();
    let Step::Done(_) = thawed.balance(&acct).await.unwrap() else {
        panic!("expected Step::Done from balance");
    };
    let Step::Done(tx_done) = thawed
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done from transactions");
    };
    assert_eq!(tx_done.value.transactions.len(), 1);
    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());

    // 3. Collect all inspected surfaces
    let pin_tan_surfaces = [
        ("Pin Display", format!("{pin}")),
        ("Pin Debug", format!("{pin:?}")),
        ("Tan Display", format!("{tan}")),
        ("Tan Debug", format!("{tan:?}")),
        ("Credentials Debug", format!("{creds:?}")),
        ("FinTSError Display", err_display),
        ("FinTSError Debug", err_debug),
        ("SessionState JSON", session_json),
        ("SessionState Debug", session_debug),
        ("PausedDialog JSON", paused_json),
        ("PausedDialog Debug", paused_debug),
    ];

    for (label, text) in &pin_tan_surfaces {
        assert!(
            !text.contains(canary_pin),
            "canary PIN leaked into {label}: {text}"
        );
        assert!(
            !text.contains("WRONG_CANARY_PIN_0000"),
            "wrong canary PIN leaked into {label}: {text}"
        );
        assert!(
            !text.contains(canary_tan),
            "canary TAN leaked into {label}: {text}"
        );
    }

    // 4. Verify tracing subscriber actually captured library events and ZERO secrets/PII leaked
    let logs = capture.captured();
    assert!(
        !logs.is_empty(),
        "expected rs-fints to emit tracing events during exchanges"
    );
    let all_logs = logs.join("\n");
    for forbidden in [
        canary_pin,
        "WRONG_CANARY_PIN_0000",
        canary_tan,
        canary_iban,
        canary_owner,
        canary_remittance,
    ] {
        assert!(
            !all_logs.contains(forbidden),
            "sensitive canary '{forbidden}' leaked into tracing logs:\n{all_logs}"
        );
    }
}

#[cfg(feature = "http")]
mod http_e2e {
    use std::str::FromStr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use dummybank::{
        DummyBank, DummyBankConfig, LoginScaMode, TestAccountFixture, TestBalanceFixture,
        TestCamtPage, TestSepaAccountFixture, TestTanMediumFixture,
    };
    use jiff::Timestamp;
    use rs_fints::{
        BankClient, BankConfig, Blz, Clock, Credentials, DateRange, Dialog, FetchCompleteness,
        FetchOptions, HttpTransport, PausedDialog, PendingResume, Pin, ProductId, ProductVersion,
        SecurityFunction, SessionState, Step, Transport, TransportErrorKind, UserId,
        fetch_tan_media, open, synchronise,
    };
    use rust_decimal::Decimal;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    struct FakeClock(AtomicI64);

    impl FakeClock {
        fn new(epoch_secs: i64) -> Self {
            Self(AtomicI64::new(epoch_secs))
        }

        fn advance(&self, secs: i64) {
            self.0.fetch_add(secs, Ordering::SeqCst);
        }
    }

    impl Clock for FakeClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_second(self.0.load(Ordering::SeqCst)).unwrap()
        }
    }

    /// Read a complete HTTP/1.1 request (headers + full `Content-Length` body) from a TCP stream.
    async fn read_http_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::with_capacity(4096);
        let mut chunk = [0u8; 2048];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP request headers");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };

        let headers = String::from_utf8_lossy(&buf[..header_end]);
        let content_length: usize = headers
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);

        while buf.len() < header_end + content_length {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF while reading HTTP request body");
            buf.extend_from_slice(&chunk[..n]);
        }

        buf[header_end..header_end + content_length].to_vec()
    }

    /// Spawn a real HTTP/1.1 loopback server bridging Base64 FinTS POST bodies to `DummyBank`.
    async fn spawn_http_dummybank(
        bank: Arc<DummyBank>,
        bind_addr: &str,
    ) -> std::io::Result<(String, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let url = match local_addr {
            std::net::SocketAddr::V4(v4) => format!("http://{v4}/fints"),
            std::net::SocketAddr::V6(v6) => format!("http://[{}]:{}/fints", v6.ip(), v6.port()),
        };
        let url_clone = url.clone();

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let bank_ref = Arc::clone(&bank);
                let endpoint = url_clone.clone();
                tokio::spawn(async move {
                    let body_b64 = read_http_request(&mut stream).await;
                    let cleaned: Vec<u8> = body_b64
                        .into_iter()
                        .filter(|b| !b.is_ascii_whitespace())
                        .collect();
                    let wire_req = STANDARD.decode(&cleaned).unwrap();
                    let wire_resp = bank_ref.exchange(&endpoint, &wire_req).await.unwrap();
                    let resp_b64 = STANDARD.encode(&wire_resp);
                    let http_resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_b64.len(),
                        resp_b64
                    );
                    let _ = stream.write_all(http_resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        Ok((url, handle))
    }

    fn make_http_client(url: &str, clock: Arc<FakeClock>) -> BankClient {
        let transport = Arc::new(
            HttpTransport::new()
                .unwrap()
                .allow_insecure_loopback_for_tests(true),
        );
        let bank_cfg = BankConfig::new(Blz::new("10000000").unwrap(), url).unwrap();
        BankClient::builder(
            ProductId::new("DUMMYPROD123").unwrap(),
            ProductVersion::new("0.1").unwrap(),
            bank_cfg,
        )
        .with_transport(transport)
        .with_clock(clock)
        .build()
        .unwrap()
    }

    #[tokio::test]
    async fn full_dummy_account_banking_session_over_real_http_loopback() {
        let camt_page_1 = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Id><IBAN>DE00100000000000000042</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">2500.75</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-10</Dt></BookgDt>
        <ValDt><Dt>2026-03-10</Dt></ValDt>
        <AcctSvcrRef>DUMMY-P1-1</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <RltdPties><Dbtr><Pty><Nm>Dummy Employer GmbH</Nm></Pty></Dbtr></RltdPties>
            <RmtInf><Ustrd>Dummy Payroll</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
            .to_vec();

        let camt_page_2_batch = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Id><IBAN>DE00100000000000000042</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">150.00</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-12</Dt></BookgDt>
        <ValDt><Dt>2026-03-12</Dt></ValDt>
        <AcctSvcrRef>DUMMY-P2-BATCH</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <Amt Ccy="EUR">90.00</Amt>
            <RltdPties><Cdtr><Pty><Nm>Dummy Vendor A</Nm></Pty></Cdtr></RltdPties>
            <RmtInf><Ustrd>Batch Item A</Ustrd></RmtInf>
          </TxDtls>
          <TxDtls>
            <Amt Ccy="EUR">60.00</Amt>
            <RltdPties><Cdtr><Pty><Nm>Dummy Vendor B</Nm></Pty></Cdtr></RltdPties>
            <RmtInf><Ustrd>Batch Item B</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
            .to_vec();

        let cfg = DummyBankConfig {
            blz: "10000000".into(),
            bank_name: "Dummy Loopback Bank".into(),
            expected_pin: "98765".into(),
            assigned_system_id: "DUMMY-HTTP-SYS-01".into(),
            accounts: vec![TestAccountFixture {
                account_number: "0000000042".into(),
                subaccount: Some("00".into()),
                blz: "10000000".into(),
                iban: "DE00100000000000000042".into(),
                currency: "EUR".into(),
                owner_name: "Dummy User 42".into(),
                product_name: "Dummy Giro".into(),
                allowed_orders: vec!["HKSAL".into(), "HKCAZ".into(), "HKKAZ".into()],
            }],
            tan_media: vec![TestTanMediumFixture {
                class: "M".into(),
                status: 1,
                security_function: Some("921".into()),
                name: "Dummy-Push-App".into(),
                mobile_masked: Some("+49****042".into()),
            }],
            login_sca: LoginScaMode::DecoupledPushTan {
                pending_polls: 1,
                challenge_text: "Approve dummy login in pushTAN app".into(),
            },
            sepa_accounts: vec![TestSepaAccountFixture {
                sepa_usable: true,
                iban: Some("DE00100000000000000042".into()),
                bic: Some("TESTDEFFXXX".into()),
                account_number: Some("0000000042".into()),
                subaccount: Some("00".into()),
                blz: Some("10000000".into()),
            }],
            balance: TestBalanceFixture {
                booked_amount: "4321,89".into(),
                ..Default::default()
            },
            hksal_require_9075_if_no_hktan: true,
            camt_pages: vec![
                TestCamtPage {
                    expected_touchdown: None,
                    booked_xmls: vec![camt_page_1],
                    next_touchdown: Some("DUMMY-TD-2".into()),
                    ..Default::default()
                },
                TestCamtPage {
                    expected_touchdown: Some("DUMMY-TD-2".into()),
                    booked_xmls: vec![camt_page_2_batch],
                    next_touchdown: None,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };

        let bank = Arc::new(DummyBank::new(cfg));
        let (url, server_handle) = spawn_http_dummybank(Arc::clone(&bank), "127.0.0.1:0")
            .await
            .unwrap();

        let clock = Arc::new(FakeClock::new(1_773_576_000));
        let uid = UserId::new("dummy_user_42").unwrap();
        let creds = Credentials::new(uid.clone(), Pin::new("98765").unwrap());

        // 1. synchronise() -> persist SessionState JSON -> reload in a fresh BankClient
        let client1 = make_http_client(&url, Arc::clone(&clock));
        let initial = SessionState::new(Blz::new("10000000").unwrap(), uid);
        let sync_done = synchronise(&client1, &creds, &initial).await.unwrap();
        let state_json = sync_done.value.to_json().unwrap();
        assert!(!state_json.contains("98765"));

        let mut reloaded_state = SessionState::from_json(&state_json).unwrap();
        assert!(reloaded_state.can_skip_sync());

        // 2. fetch_tan_media() (HKTAB -> HITAB) using fresh BankClient
        let client2 = make_http_client(&url, Arc::clone(&clock));
        let sf = SecurityFunction::new("921").unwrap();
        let media_done = fetch_tan_media(&client2, &creds, &reloaded_state, &sf)
            .await
            .unwrap();
        let (media, next_state) = media_done.value;
        assert_eq!(media.len(), 1);
        assert_eq!(media[0].name, "Dummy-Push-App");
        reloaded_state = next_state;
        reloaded_state.tan_method = Some(sf);
        reloaded_state.tan_medium = Some(media[0].name.clone());

        // 3. open() -> 3955 decoupled -> freeze() JSON -> thaw() in fresh BankClient -> poll() (3956 -> 0020)
        let (dialog_a, open_step) = open(&client2, &creds, &reloaded_state).await.unwrap();
        let Step::NeedTan { challenge, .. } = open_step else {
            panic!("expected decoupled 3955 challenge over HTTP");
        };
        assert!(challenge.decoupled);
        let paused_json = dialog_a.freeze().unwrap().to_json().unwrap();
        assert!(!paused_json.contains("98765"));

        let client3 = make_http_client(&url, Arc::clone(&clock));
        let (mut dialog_b, pending) = Dialog::thaw(
            PausedDialog::from_json(&paused_json).unwrap(),
            &client3,
            &creds,
        )
        .unwrap();
        let Some(PendingResume::Open(resume_1)) = pending else {
            panic!("expected PendingResume::Open after HTTP thaw");
        };

        clock.advance(5);
        let Step::NeedTan {
            resume: resume_2, ..
        } = dialog_b.poll(resume_1).await.unwrap()
        else {
            panic!("expected 3956 pending on first decoupled poll");
        };
        clock.advance(2);
        let Step::Done(_) = dialog_b.poll(resume_2).await.unwrap() else {
            panic!("expected 0020 approval on second decoupled poll");
        };

        // 4. fetch_sepa_accounts() (HKSPA enriching IBAN/BIC)
        assert!(dialog_b.accounts()[0].bic.is_none());
        let Step::Done(sepa_done) = dialog_b.fetch_sepa_accounts().await.unwrap() else {
            panic!("expected Step::Done from HKSPA");
        };
        assert_eq!(sepa_done.value.len(), 1);
        assert_eq!(
            dialog_b.accounts()[0].bic.as_ref().map(|b| b.as_str()),
            Some("TESTDEFFXXX")
        );

        // 5. balance() (HKSAL with 9075 retry + learning)
        let acct = dialog_b.accounts()[0].clone();
        let Step::Done(bal_done) = dialog_b.balance(&acct).await.unwrap() else {
            panic!("expected Step::Done from HKSAL after 9075 retry");
        };
        assert_eq!(
            bal_done.value.booked.money.amount,
            Decimal::from_str("4321.89").unwrap()
        );
        assert!(
            dialog_b
                .session_state()
                .tan_required_learned
                .contains(&"HKSAL".to_owned())
        );

        // 6. transactions() (HKCAZ multi-page 3040 CAMT.052)
        let Step::Done(tx_done) = dialog_b
            .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
            .await
            .unwrap()
        else {
            panic!("expected Step::Done from multi-page HKCAZ");
        };
        assert_eq!(tx_done.value.completeness, FetchCompleteness::Complete);
        assert_eq!(tx_done.value.raw_documents.len(), 2);
        assert_eq!(tx_done.value.transactions.len(), 2);
        assert_eq!(
            tx_done.value.transactions[0].amount,
            Decimal::from_str("2500.75").unwrap()
        );
        assert_eq!(
            tx_done.value.transactions[1].amount,
            Decimal::from_str("-150.00").unwrap()
        );
        assert_eq!(tx_done.value.transactions[1].batch_details.len(), 2);
        assert_eq!(
            tx_done.value.transactions[1].batch_details[0].amount,
            Some(Decimal::from_str("-90.00").unwrap())
        );
        assert_eq!(
            tx_done.value.transactions[1].batch_details[1].amount,
            Some(Decimal::from_str("-60.00").unwrap())
        );

        // 7. end() (HKEND) -> persist final SessionState
        let final_state = dialog_b.end().await.unwrap();
        let final_json = final_state.to_json().unwrap();
        let restored_final = SessionState::from_json(&final_json).unwrap();
        assert!(
            restored_final
                .tan_required_learned
                .contains(&"HKSAL".to_owned())
        );
        assert!(bank.all_dialogs_ended());

        server_handle.abort();
    }

    #[tokio::test]
    async fn http_blocks_301_307_308_redirects_without_replaying_pin() {
        let transport = HttpTransport::new()
            .unwrap()
            .allow_insecure_loopback_for_tests(true);

        for (code, reason) in [
            (301u16, "Moved Permanently"),
            (307u16, "Temporary Redirect"),
            (308u16, "Permanent Redirect"),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_clone = Arc::clone(&hits);

            let server = tokio::spawn(async move {
                while let Ok((mut stream, _)) = listener.accept().await {
                    hits_clone.fetch_add(1, Ordering::SeqCst);
                    let _ = read_http_request(&mut stream).await;
                    let resp = format!(
                        "HTTP/1.1 {code} {reason}\r\nLocation: http://{addr}/redirected\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });

            let err = transport
                .exchange(&format!("http://{addr}/fints"), b"HNHBK:1:3+DUMMY_PIN'")
                .await
                .unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::RedirectBlocked(code));
            assert_eq!(
                hits.load(Ordering::SeqCst),
                1,
                "redirect {code} must NEVER trigger a second HTTP request"
            );
            assert!(!err.message.contains("DUMMY_PIN"));

            server.abort();
        }
    }

    #[tokio::test]
    async fn http_rejects_external_plaintext_url_and_classifies_connect_refused() {
        let transport = HttpTransport::new()
            .unwrap()
            .allow_insecure_loopback_for_tests(true);

        // External plaintext HTTP rejected even with loopback override enabled
        let err_insecure = transport
            .exchange("http://example.com/fints", b"HNHBK:1:3'")
            .await
            .unwrap_err();
        assert_eq!(err_insecure.kind, TransportErrorKind::InsecureUrl);

        // Connection refused classified as TransportErrorKind::Connect
        let ephemeral = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = ephemeral.local_addr().unwrap();
        drop(ephemeral);

        let err_connect = transport
            .exchange(&format!("http://{closed_addr}/fints"), b"HNHBK:1:3'")
            .await
            .unwrap_err();
        assert_eq!(err_connect.kind, TransportErrorKind::Connect);
    }

    #[tokio::test]
    async fn http_supports_ipv6_loopback_when_host_provides_ipv6() {
        let bank = Arc::new(DummyBank::new(
            DummyBankConfig::default().with_blz("10000000"),
        ));
        let Ok((url, server_handle)) = spawn_http_dummybank(Arc::clone(&bank), "[::1]:0").await
        else {
            // Host environment does not have IPv6 loopback enabled; skip gracefully.
            return;
        };

        let clock = Arc::new(FakeClock::new(1_773_576_000));
        let client = make_http_client(&url, clock);
        let uid = UserId::new("dummy_v6_user").unwrap();
        let creds = Credentials::new(uid.clone(), Pin::new("12345").unwrap());
        let initial = SessionState::new(Blz::new("10000000").unwrap(), uid);

        let synced = synchronise(&client, &creds, &initial).await.unwrap();
        assert!(synced.value.can_skip_sync());
        assert!(bank.all_dialogs_ended());

        server_handle.abort();
    }

    #[tokio::test]
    async fn http_accepts_https_url_and_classifies_tls_handshake_failure_offline() {
        // Bind a local TCP listener that responds with a TLS 1.2 Fatal HandshakeFailure
        // alert so a strict default HttpTransport (no insecure loopback flag) validates
        // https:// and hits TransportErrorKind::Tls deterministically offline.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await;
                // TLS 1.2 Fatal Alert: HandshakeFailure (0x28)
                let _ = stream
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28])
                    .await;
                let _ = stream.shutdown().await;
            }
        });

        let transport = HttpTransport::new().unwrap();
        let err = transport
            .exchange(&format!("https://{addr}/fints"), b"HNHBK:1:3'")
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::Tls);

        server.abort();
    }
}
