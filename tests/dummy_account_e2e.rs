//! End-to-end dummy-account HTTP loopback protocol tests, HTTP security & error
//! classification tests, and secret/PII redaction verification across Debug, Display,
//! JSON persistence, errors, and captured `tracing` logs.

use std::fmt;
use std::sync::{Arc, Mutex};

use dummybank::{DummyBank, DummyBankConfig, LoginScaMode, TestAccountFixture, TestCamtPage};
use rs_fints::formats::mt940::parse_mt940;
use rs_fints::{
    BankClient, BankConfig, BankError, Blz, Credentials, DateRange, Dialog, ErrorCategory,
    FetchOptions, FinTSError, Notice, PausedDialog, PendingResume, Pin, ProductId, ProductVersion,
    ReturnCode, ReturnCodeScope, SecurityFunction, SessionState, Step, Tan, Transport, UserId,
    open, synchronise,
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
    let canary_wrong_pin = "WRONG_CANARY_PIN_0000";
    let canary_tan = "CANARY_TAN_8426";
    let canary_user_id = "CANARY_USER_4815";
    let canary_customer_id = "CANARY_CUST_1623";
    let canary_account_number = "9988776655";
    let canary_system_id = "CANARY_SYS_ID_9042";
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
        assigned_system_id: canary_system_id.into(),
        accounts: vec![TestAccountFixture {
            account_number: canary_account_number.into(),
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

    let uid = UserId::new(canary_user_id).unwrap();
    let cust_id = UserId::new(canary_customer_id).unwrap();
    let pin = Pin::new(canary_pin).unwrap();
    let tan = Tan::new(canary_tan).unwrap();
    let creds = Credentials::new(uid.clone(), pin.clone()).with_customer_id(cust_id.clone());
    let initial = SessionState::new(Blz::new("10000000").unwrap(), uid.clone());

    // 1. Wrong-PIN failure -> inspect FinTSError Display & Debug
    let wrong_creds = Credentials::new(uid.clone(), Pin::new(canary_wrong_pin).unwrap())
        .with_customer_id(cust_id);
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
    assert_eq!(state.system_id.as_str(), canary_system_id);
    state.tan_method = Some(SecurityFunction::new("922").unwrap());
    let session_json = state.to_json().unwrap();
    let session_debug = format!("{state:?}");

    let (dialog, open_step) = open(&client, &creds, &state).await.unwrap();
    assert!(matches!(open_step, Step::NeedTan { .. }));

    let paused = dialog.freeze().unwrap();
    let paused_dialog_id = paused.dialog_id.clone();
    let paused_json = paused.to_json().unwrap();
    let paused_debug = format!("{paused:?}");

    let (mut thawed, pending) = Dialog::thaw(
        PausedDialog::from_json(&paused_json).unwrap(),
        &client,
        &creds,
    )
    .unwrap();
    let dialog_debug = format!("{thawed:?}");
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

    // 3. Verify PIN/TAN never leak across Display, Debug, Errors, or persisted JSON
    let pin_tan_surfaces = [
        ("Pin Display", format!("{pin}")),
        ("Pin Debug", format!("{pin:?}")),
        ("Tan Display", format!("{tan}")),
        ("Tan Debug", format!("{tan:?}")),
        ("Credentials Debug", format!("{creds:?}")),
        ("FinTSError Display", err_display.clone()),
        ("FinTSError Debug", err_debug.clone()),
        ("SessionState JSON", session_json),
        ("SessionState Debug", session_debug.clone()),
        ("PausedDialog JSON", paused_json),
        ("PausedDialog Debug", paused_debug.clone()),
        ("Dialog Debug", dialog_debug.clone()),
    ];

    for (label, text) in &pin_tan_surfaces {
        for secret in [canary_pin, canary_wrong_pin, canary_tan] {
            assert!(
                !text.contains(secret),
                "canary secret '{secret}' leaked into {label}: {text}"
            );
        }
    }

    // 4. Verify Credentials/SessionState/PausedDialog/Dialog Debug also redact identifiers & PII
    let creds_debug = format!("{creds:?}");
    for forbidden in [canary_pin, canary_tan, canary_user_id, canary_customer_id] {
        assert!(
            !creds_debug.contains(forbidden),
            "sensitive canary '{forbidden}' leaked into Credentials Debug: {creds_debug}"
        );
    }

    for (label, text) in [
        ("SessionState Debug", &session_debug),
        ("PausedDialog Debug", &paused_debug),
        ("Dialog Debug", &dialog_debug),
        ("FinTSError Display", &err_display),
        ("FinTSError Debug", &err_debug),
    ] {
        for forbidden in [
            canary_pin,
            canary_wrong_pin,
            canary_tan,
            canary_user_id,
            canary_customer_id,
            canary_account_number,
            canary_system_id,
            paused_dialog_id.as_str(),
            canary_iban,
            canary_owner,
            canary_remittance,
        ] {
            assert!(
                !text.contains(forbidden),
                "sensitive canary '{forbidden}' leaked into {label}: {text}"
            );
        }
    }

    // 5. Verify tracing subscriber actually captured library events and ZERO secrets/PII leaked
    let logs = capture.captured();
    assert!(
        !logs.is_empty(),
        "expected rs-fints to emit tracing events during exchanges"
    );
    let all_logs = logs.join("\n");
    for forbidden in [
        canary_pin,
        canary_wrong_pin,
        canary_tan,
        canary_user_id,
        canary_customer_id,
        canary_account_number,
        canary_system_id,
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

#[tokio::test]
async fn redacts_canaries_across_error_paths_and_warnings() {
    // 1. Malformed HIUPD IBAN triggers Upd::from_segments tracing::warn! without leaking canary
    let canary_bad_iban = "INVALID_CANARY_IBAN_5519";
    let bank_cfg = DummyBankConfig {
        blz: "10000000".into(),
        expected_pin: "12345".into(),
        accounts: vec![TestAccountFixture {
            account_number: "0000012345".into(),
            subaccount: Some("00".into()),
            blz: "10000000".into(),
            iban: canary_bad_iban.into(),
            currency: "EUR".into(),
            owner_name: "Malformed Iban Owner".into(),
            product_name: "Dummy Giro".into(),
            allowed_orders: vec!["HKSAL".into()],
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

    let uid = UserId::new("CANARY_HIUPD_UID_101").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("10000000").unwrap(), uid);

    let synced = synchronise(&client, &creds, &initial).await.unwrap().value;
    let logs = capture.captured();
    assert!(
        logs.iter().any(
            |line| line.contains("[WARN") && line.contains("skipping unreadable HIUPD segment")
        ),
        "expected Upd::from_segments warning for malformed HIUPD IBAN; captured logs:\n{}",
        logs.join("\n")
    );
    let all_logs = logs.join("\n");
    assert!(
        all_logs.contains("segment HIUPD has invalid value for field 'iban'"),
        "expected HIUPD invalid iban field warning in log:\n{all_logs}"
    );
    assert!(
        !all_logs.contains(canary_bad_iban),
        "malformed HIUPD IBAN canary leaked into tracing logs:\n{all_logs}"
    );
    let synced_debug = format!("{synced:?}");
    assert!(!synced_debug.contains(canary_bad_iban));
    assert!(bank.all_dialogs_ended());

    // 2. 3072 changed user/customer ID on BankError & Notice redacts non-empty params to "****",
    //    preserves "", and keeps non-3072 parameters verbatim
    let canary_new_uid = "CANARY_3072_NEW_UID_8811";
    let canary_new_cust = "CANARY_3072_NEW_CUST_9922";

    let rc_9942 = ReturnCode {
        code: "9942".into(),
        text: "PIN ungültig.".into(),
        scope: ReturnCodeScope::Message,
        reference_element: None,
        parameters: Vec::new(),
    };
    let rc_3072 = ReturnCode {
        code: "3072".into(),
        text: "Benutzerkennung oder Kunden-ID geändert.".into(),
        scope: ReturnCodeScope::Message,
        reference_element: None,
        parameters: vec![canary_new_uid.into(), canary_new_cust.into(), String::new()],
    };
    let rc_3920 = ReturnCode {
        code: "3920".into(),
        text: "Zugelassene Zwei-Schritt-Verfahren für den Benutzer.".into(),
        scope: ReturnCodeScope::Segment {
            number: 3,
            order_code: Some("HKIDN".into()),
        },
        reference_element: None,
        parameters: vec!["921".into(), "922".into()],
    };

    let bank_err = FinTSError::Bank(Box::new(BankError {
        primary: rc_9942.clone(),
        category: ErrorCategory::WrongPin,
        all_codes: vec![rc_9942, rc_3072.clone(), rc_3920.clone()],
    }));
    let bank_err_display = format!("{bank_err}");
    let bank_err_debug = format!("{bank_err:?}");
    for surface in [&bank_err_display, &bank_err_debug] {
        assert!(
            !surface.contains(canary_new_uid),
            "3072 new_uid canary leaked: {surface}"
        );
        assert!(
            !surface.contains(canary_new_cust),
            "3072 new_cust canary leaked: {surface}"
        );
    }
    assert!(
        bank_err_debug.contains(r#"parameters: ["****", "****", ""]"#),
        "expected 3072 Debug to redact non-empty params and preserve empty string: {bank_err_debug}"
    );
    assert!(
        bank_err_debug.contains(r#"parameters: ["921", "922"]"#),
        "expected non-3072 ReturnCode Debug to preserve parameters verbatim: {bank_err_debug}"
    );

    let notice_3072_debug = format!("{:?}", Notice::from(&rc_3072));
    assert!(!notice_3072_debug.contains(canary_new_uid));
    assert!(!notice_3072_debug.contains(canary_new_cust));
    assert!(
        notice_3072_debug.contains(r#"parameters: ["****", "****", ""]"#),
        "expected 3072 Notice Debug to redact non-empty params and preserve empty string: {notice_3072_debug}"
    );

    let notice_3920_debug = format!("{:?}", Notice::from(&rc_3920));
    assert!(
        notice_3920_debug.contains(r#"parameters: ["921", "922"]"#),
        "expected non-3072 Notice Debug to preserve parameters verbatim: {notice_3920_debug}"
    );

    // 3. FinTSError::Parse from malformed MT940 :61: omits canary reference/amount in Display & Debug
    let mt940_cases = [
        (
            "CANARY_MT940_BADDATE_1122",
            ":20:STARTUMS\r\n:61:BADDAT_CANARY_MT940_BADDATE_1122\r\n",
        ),
        (
            "CANARY_MT940_MARK_3344",
            ":20:STARTUMS\r\n:61:260314X987,65NMSC//CANARY_MT940_MARK_3344\r\n",
        ),
        (
            "CANARY_MT940_NOAMT_5566",
            ":20:STARTUMS\r\n:61:260314CNMSC//CANARY_MT940_NOAMT_5566\r\n",
        ),
    ];
    for (canary, payload) in mt940_cases {
        let err = parse_mt940(payload.as_bytes(), false).unwrap_err();
        assert!(
            matches!(err, FinTSError::Parse(_)),
            "expected FinTSError::Parse for malformed MT940 :61:, got {err:?}"
        );
        let disp = format!("{err}");
        let dbg = format!("{err:?}");
        assert!(
            !disp.contains(canary),
            "MT940 :61: canary leaked in Display: {disp}"
        );
        assert!(
            !dbg.contains(canary),
            "MT940 :61: canary leaked in Debug: {dbg}"
        );
    }

    // 4. FinTSError::InvalidConfig and FinTSError::ThawMismatch from mismatched user_id
    //    omit both user IDs in Display and Debug
    let canary_uid_a = "CANARY_UID_ALPHA_7711";
    let canary_uid_b = "CANARY_UID_BETA_8822";
    let canary_uid_c = "CANARY_UID_GAMMA_9933";

    let state_a = SessionState::new(
        Blz::new("10000000").unwrap(),
        UserId::new(canary_uid_a).unwrap(),
    );
    let creds_b = Credentials::new(
        UserId::new(canary_uid_b).unwrap(),
        Pin::new("12345").unwrap(),
    );
    let invalid_cfg_err = synchronise(&client, &creds_b, &state_a).await.unwrap_err();
    assert!(matches!(invalid_cfg_err, FinTSError::InvalidConfig(_)));
    for surface in [format!("{invalid_cfg_err}"), format!("{invalid_cfg_err:?}")] {
        assert!(!surface.contains(canary_uid_a), "uid A leaked: {surface}");
        assert!(!surface.contains(canary_uid_b), "uid B leaked: {surface}");
    }

    // Open a valid dialog for user A, freeze it, then attempt thaw with user B and with
    // mismatched session_state.user_id = user C.
    let creds_a = Credentials::new(
        UserId::new(canary_uid_a).unwrap(),
        Pin::new("12345").unwrap(),
    );
    let synced_a = synchronise(&client, &creds_a, &state_a)
        .await
        .unwrap()
        .value;
    let (dlg_a, _) = open(&client, &creds_a, &synced_a).await.unwrap();
    let paused_a = dlg_a.freeze().unwrap();

    let thaw_err_outer = Dialog::thaw(paused_a.clone(), &client, &creds_b).unwrap_err();
    assert!(matches!(thaw_err_outer, FinTSError::ThawMismatch(_)));
    for surface in [format!("{thaw_err_outer}"), format!("{thaw_err_outer:?}")] {
        assert!(!surface.contains(canary_uid_a), "uid A leaked: {surface}");
        assert!(!surface.contains(canary_uid_b), "uid B leaked: {surface}");
    }

    let mut paused_mismatch_inner = paused_a;
    paused_mismatch_inner.session_state.user_id = UserId::new(canary_uid_c).unwrap();
    let thaw_err_inner = Dialog::thaw(paused_mismatch_inner, &client, &creds_a).unwrap_err();
    assert!(matches!(thaw_err_inner, FinTSError::ThawMismatch(_)));
    for surface in [format!("{thaw_err_inner}"), format!("{thaw_err_inner:?}")] {
        assert!(!surface.contains(canary_uid_a), "uid A leaked: {surface}");
        assert!(!surface.contains(canary_uid_c), "uid C leaked: {surface}");
    }

    // 5. Malformed HIRMG return code canary via synchronise -> FinTSError::InvalidResponse
    //    omits the canary and includes `(len N)` in both Display and Debug.
    struct RawResponseTransport(Vec<u8>);
    impl Transport for RawResponseTransport {
        fn exchange<'a>(
            &'a self,
            _url: &'a str,
            _fints_message: &'a [u8],
        ) -> rs_fints::BoxFuture<'a, std::result::Result<Vec<u8>, rs_fints::TransportError>>
        {
            let resp = self.0.clone();
            Box::pin(async move { Ok(resp) })
        }
    }

    let canary_bad_code = "CANARY_BAD_CODE_4477";
    let malformed_inner = format!("HIRMG:2:2+{canary_bad_code}::Malformed return code.'");
    let mut malformed_wire = format!(
        "HNHBK:1:3+000000000000+300+0+1'HNVSD:999:1+@{}@{}'HNHBS:3:1+1'",
        malformed_inner.len(),
        malformed_inner
    )
    .into_bytes();
    let wire_len = format!("{:012}", malformed_wire.len());
    malformed_wire[10..22].copy_from_slice(wire_len.as_bytes());

    let bad_code_client = BankClient::builder(
        ProductId::new("DUMMYPROD123").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        BankConfig::new(
            Blz::new("10000000").unwrap(),
            "https://dummy-bank.invalid/fints",
        )
        .unwrap(),
    )
    .with_transport(Arc::new(RawResponseTransport(malformed_wire)) as Arc<dyn Transport>)
    .build()
    .unwrap();

    let bad_code_err = synchronise(&bad_code_client, &creds_a, &state_a)
        .await
        .unwrap_err();
    assert!(matches!(bad_code_err, FinTSError::InvalidResponse(_)));
    let expected_code_len = format!("(len {})", canary_bad_code.len());
    for surface in [format!("{bad_code_err}"), format!("{bad_code_err:?}")] {
        assert!(
            !surface.contains(canary_bad_code),
            "malformed HIRMG return code canary leaked: {surface}"
        );
        assert!(
            surface.contains(&expected_code_len),
            "expected '{expected_code_len}' in InvalidResponse: {surface}"
        );
    }

    // 6. Direct CodecError::InvalidField Debug redaction (`<redacted len=N>`) on decode_hiupd.
    #[cfg(feature = "tooling")]
    {
        use rs_fints::segments::CodecError;
        use rs_fints::segments::params::decode_hiupd;
        use rs_fints::wire::{Element, RawSegment};

        let bad_hiupd = RawSegment::new(
            "HIUPD",
            5,
            6,
            vec![
                Element::group(vec![
                    Element::text("0000012345"),
                    Element::text("00"),
                    Element::text("280"),
                    Element::text("10000000"),
                ]),
                Element::text(canary_bad_iban),
                Element::text("cust1"),
            ],
        );
        let codec_err = decode_hiupd(&bad_hiupd).unwrap_err();
        assert!(matches!(
            codec_err,
            CodecError::InvalidField { field: "iban", .. }
        ));
        let codec_display = format!("{codec_err}");
        let codec_debug = format!("{codec_err:?}");
        let expected_redacted = format!("<redacted len={}>", canary_bad_iban.len());
        for surface in [&codec_display, &codec_debug] {
            assert!(
                !surface.contains(canary_bad_iban),
                "malformed HIUPD IBAN canary leaked in CodecError: {surface}"
            );
        }
        assert!(
            codec_debug.contains(&expected_redacted),
            "expected '{expected_redacted}' in CodecError::InvalidField Debug: {codec_debug}"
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
