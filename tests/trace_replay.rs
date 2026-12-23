//! End-to-end record, secret-leakage verification, and offline replay tests for `src/trace.rs`.
#![cfg(feature = "trace")]

use std::sync::Arc;

use proptest::prelude::*;
use rs_fints::{
    BankClient, BankConfig, Blz, Credentials, DateRange, FetchOptions, Pin, ProductId,
    ProductVersion, RecordingTransport, ReplayTransport, SecurityFunction, SessionState,
    StatementFormat, Step, Tan, TraceMasker, Transport, UserId, fetch_tan_media,
    mask_fints_message, open, synchronise,
};
use testbank::{
    LoginScaMode, TestAccountFixture, TestBank, TestBankConfig, TestCamtPage, TestMt940Page,
    TestSepaAccountFixture, TestTanMediumFixture,
};

fn make_client(transport: Arc<dyn Transport>) -> BankClient {
    let cfg =
        BankConfig::new(Blz::new("12030000").unwrap(), "https://testbank.invalid/fints").unwrap();
    BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        cfg,
    )
    .with_transport(transport)
    .build()
    .unwrap()
}

fn sample_camt_xml() -> Vec<u8> {
    br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <GrpHdr><MsgId>MSG-REAL-001</MsgId></GrpHdr>
    <Rpt>
      <Id>RPT-REAL-001</Id>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">1234.56</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <ValDt><Dt>2026-03-14</Dt></ValDt>
        <AcctSvcrRef>REAL-BANKREF-1</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <Refs><EndToEndId>REAL-E2E-1</EndToEndId><MndtId>REAL-MNDT-1</MndtId></Refs>
            <RltdPties>
              <Cdtr><Pty><Nm>Real Counterparty GmbH</Nm></Pty></Cdtr>
              <CdtrAcct><Id><IBAN>DE12500105170648489890</IBAN></Id></CdtrAcct>
            </RltdPties>
            <RmtInf><Ustrd>Confidential Salary March 2026</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
        .to_vec()
}

fn sample_mt940_bytes() -> Vec<u8> {
    b":20:STARTUMS\r\n:25:12030000/0012345678\r\n:28C:00001/001\r\n:60F:C260301EUR8765,43\r\n:61:2603140314D321,99NMSCSECRETREF//REALMTREF1\r\n:86:166?00SEPA-UEBERWEISUNG?20SVWZ+Secret MT940 Purpose?32Private Person\r\n:62F:C260314EUR8443,44\r\n-\r\n"
        .to_vec()
}

#[tokio::test]
async fn records_masks_and_replays_full_camt_and_mt940_flows_offline() {
    let cfg = TestBankConfig {
        expected_pin: "S3cr3tP1n99".into(),
        assigned_system_id: "REAL-BANK-SYS-42".into(),
        login_sca: LoginScaMode::ManualTan {
            expected_tan: "887766".into(),
            challenge_text: "Enter TAN".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        },
        camt_pages: vec![TestCamtPage {
            booked_xmls: vec![sample_camt_xml()],
            ..Default::default()
        }],
        mt940_pages: vec![TestMt940Page {
            booked_mt940: Some(sample_mt940_bytes()),
            ..Default::default()
        }],
        sepa_accounts: vec![TestSepaAccountFixture {
            sepa_usable: true,
            iban: Some("DE89370400440532013000".into()),
            bic: Some("BYLADEM1001".into()),
            account_number: Some("0012345678".into()),
            subaccount: Some("00".into()),
            blz: Some("12030000".into()),
        }],
        ..Default::default()
    };

    // 1. Live recording pass against TestBank
    let bank = Arc::new(TestBank::new(cfg));
    let recorder = Arc::new(RecordingTransport::new(bank));
    let live_client = make_client(Arc::clone(&recorder) as Arc<dyn Transport>);

    let uid = UserId::new("secret_customer_alice").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("S3cr3tP1n99").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);

    let mut state = synchronise(&live_client, &creds, &initial)
        .await
        .unwrap()
        .value;
    state.tan_method = Some(SecurityFunction::new("922").unwrap());

    let (mut dialog, step) = open(&live_client, &creds, &state).await.unwrap();
    let Step::NeedTan { resume, .. } = step else {
        panic!("expected TAN challenge");
    };
    let Step::Done(_) = dialog
        .submit_tan(resume, &Tan::new("887766").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected login completion after TAN");
    };

    let Step::Done(_) = dialog.fetch_sepa_accounts().await.unwrap() else {
        panic!("unexpected TAN on HKSPA");
    };
    let acct = dialog.accounts()[0].clone();

    let Step::Done(live_balance) = dialog.balance(&acct).await.unwrap() else {
        panic!("unexpected TAN on HKSAL");
    };
    assert_eq!(live_balance.value.booked.money.amount.to_string(), "1500.25");

    let Step::Done(live_camt) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("unexpected TAN on HKCAZ");
    };
    assert_eq!(live_camt.value.transactions.len(), 1);

    let mt940_opts = FetchOptions {
        prefer_format: Some(StatementFormat::Mt940),
        ..Default::default()
    };
    let Step::Done(live_mt940) = dialog
        .transactions(&acct, DateRange::unbounded(), mt940_opts.clone())
        .await
        .unwrap()
    else {
        panic!("unexpected TAN on HKKAZ");
    };
    assert_eq!(live_mt940.value.transactions.len(), 1);

    dialog.end().await.unwrap();

    // 2. Assert ZERO sensitive material survives in JSON or Base64-decoded wire bytes
    let trace_json = recorder.to_json().unwrap();
    let trace = recorder.trace();
    assert!(!trace.exchanges.is_empty());

    let secrets = [
        "S3cr3tP1n99",
        "887766",
        "secret_customer_alice",
        "REAL-BANK-SYS-42",
        "DE89370400440532013000",
        "DE12500105170648489890",
        "0012345678",
        "1500,25",
        "1950,30",
        "1234.56",
        "Real Counterparty GmbH",
        "Confidential Salary March 2026",
        "REAL-BANKREF-1",
        "REAL-E2E-1",
        "REAL-MNDT-1",
        "8765,43",
        "8443,44",
        "321,99",
        "SECRETREF",
        "REALMTREF1",
        "Secret MT940 Purpose",
        "Private Person",
    ];

    for secret in secrets {
        assert!(!trace_json.contains(secret), "secret leaked in JSON: {secret}");
    }
    for (idx, ex) in trace.exchanges.iter().enumerate() {
        let req_str = String::from_utf8_lossy(&ex.request_bytes().unwrap()).into_owned();
        let resp_str = String::from_utf8_lossy(&ex.response_bytes().unwrap()).into_owned();
        for secret in secrets {
            assert!(
                !req_str.contains(secret),
                "secret leaked in exchange[{idx}].request: {secret}"
            );
            assert!(
                !resp_str.contains(secret),
                "secret leaked in exchange[{idx}].response: {secret}"
            );
        }
    }

    // 3. Offline replay using ReplayTransport with completely dummy credentials
    let replay = Arc::new(ReplayTransport::from_json(&trace_json).unwrap());
    let replay_client = make_client(Arc::clone(&replay) as Arc<dyn Transport>);

    let dummy_uid = UserId::new("offline_ci_user").unwrap();
    let dummy_creds = Credentials::new(dummy_uid.clone(), Pin::new("00000").unwrap());
    let replay_initial = SessionState::new(Blz::new("12030000").unwrap(), dummy_uid);

    let mut replay_state = synchronise(&replay_client, &dummy_creds, &replay_initial)
        .await
        .unwrap()
        .value;
    assert_eq!(replay_state.system_id.as_str(), "SYS_001");
    replay_state.tan_method = Some(SecurityFunction::new("922").unwrap());

    let (mut replay_dialog, replay_open) = open(&replay_client, &dummy_creds, &replay_state)
        .await
        .unwrap();
    let Step::NeedTan {
        resume: replay_resume,
        ..
    } = replay_open
    else {
        panic!("expected TAN step during replay");
    };
    let Step::Done(_) = replay_dialog
        .submit_tan(replay_resume, &Tan::new("111111").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected completion after replay TAN");
    };

    let Step::Done(_) = replay_dialog.fetch_sepa_accounts().await.unwrap() else {
        panic!("unexpected TAN on replayed HKSPA");
    };
    assert_eq!(replay_dialog.accounts().len(), 1);
    let replay_acct = replay_dialog.accounts()[0].clone();
    assert_eq!(
        replay_acct.iban.as_ref().map(|i| i.as_str()),
        Some("DE00000000000000000001")
    );

    let Step::Done(replay_balance) = replay_dialog.balance(&replay_acct).await.unwrap() else {
        panic!("unexpected TAN on replayed HKSAL");
    };
    assert_eq!(
        replay_balance.value.booked.money.amount.to_string(),
        "100.00"
    );

    let Step::Done(replay_camt) = replay_dialog
        .transactions(&replay_acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("unexpected TAN on replayed HKCAZ");
    };
    assert_eq!(replay_camt.value.transactions.len(), 1);
    assert_eq!(replay_camt.value.transactions[0].amount.to_string(), "-10.00");

    let Step::Done(replay_mt940) = replay_dialog
        .transactions(&replay_acct, DateRange::unbounded(), mt940_opts)
        .await
        .unwrap()
    else {
        panic!("unexpected TAN on replayed HKKAZ");
    };
    assert_eq!(replay_mt940.value.transactions.len(), 1);
    assert_eq!(replay_mt940.value.transactions[0].amount.to_string(), "-10.00");

    replay_dialog.end().await.unwrap();

    assert_eq!(replay.remaining(), 0);
}

#[tokio::test]
async fn replay_transport_rejects_segment_mismatch_and_exhaustion() {
    let bank = Arc::new(TestBank::new(TestBankConfig::default()));
    let recorder = Arc::new(RecordingTransport::new(bank));
    let client = make_client(Arc::clone(&recorder) as Arc<dyn Transport>);

    let uid = UserId::new("alice").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);
    let _ = synchronise(&client, &creds, &initial).await.unwrap();

    let json = recorder.to_json().unwrap();
    let replay = Arc::new(ReplayTransport::from_json(&json).unwrap());
    assert_eq!(replay.remaining(), 2);

    // Sending wrong business segment sequence triggers mismatch error
    let wrong_req = b"HNHBK:1:3+000000000060+300+0+1'HNVSD:999:1+@12@HKEND:3:1+0''HNHBS:4:1+1'";
    let err = replay
        .exchange("https://testbank.invalid/fints", wrong_req)
        .await
        .unwrap_err();
    assert!(err.message.contains("mismatch"), "got: {}", err.message);

    // Consuming remaining exchange and calling once more reports exhaustion
    let empty_replay = ReplayTransport::from_json(r#"{"format":"rs-fints-trace/1","exchanges":[]}"#)
        .unwrap();
    let err2 = empty_replay
        .exchange("https://testbank.invalid/fints", wrong_req)
        .await
        .unwrap_err();
    assert!(err2.message.contains("exhausted"), "got: {}", err2.message);
}

#[tokio::test]
async fn records_masks_and_replays_multipage_camt_split_mt940_hitab_decoupled_pushtan_and_3072() {
    let canary_pin = "CANARY_TRACE_PIN_5150";
    let canary_old_uid = "canary_old_user_77";
    let canary_new_uid = "canary_new_user_88";
    let canary_sys_id = "CANARY-REAL-SYS-99";
    let canary_iban = "DE00120300000000077788";
    let canary_device = "Canary-Phone-Pro-99";
    let canary_phone = "+491709998877";
    let canary_owner = "Canary Trace Owner";

    let camt_p1 = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Id><IBAN>{canary_iban}</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">777.11</Amt>
        <CdtDbtInd>CRDT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-10</Dt></BookgDt>
        <AcctSvcrRef>CANARY-CAMT-REF-1</AcctSvcrRef>
        <NtryDtls><TxDtls>
          <RltdPties><Dbtr><Pty><Nm>Canary Payer One</Nm></Pty></Dbtr></RltdPties>
          <RmtInf><Ustrd>Canary Page One Purpose</Ustrd></RmtInf>
        </TxDtls></NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
    )
    .into_bytes();

    let camt_p2 = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Id><IBAN>{canary_iban}</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">888.22</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-11</Dt></BookgDt>
        <AcctSvcrRef>CANARY-CAMT-REF-2</AcctSvcrRef>
        <NtryDtls><TxDtls>
          <RltdPties><Cdtr><Pty><Nm>Canary Payee Two</Nm></Pty></Cdtr></RltdPties>
          <RmtInf><Ustrd>Canary Page Two Purpose</Ustrd></RmtInf>
        </TxDtls></NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
    )
    .into_bytes();

    // MT940 split mid-:86: across two 3040 pages
    let full_mt940 = b":20:STARTUMS\r\n:25:12030000/0000077788\r\n:28C:00001/001\r\n\
        :60F:C260301EUR4567,89\r\n\
        :61:2603120312D654,32NMSCCANARYCUST//CANARYMTREF\r\n\
        :86:166?00LASTSCHRIFT?20SVWZ+Canary Split Narrative Middle?32Canary MT940 Counterparty\r\n\
        :62F:C260312EUR3913,57\r\n-\r\n";
    let split_at = full_mt940
        .windows(5)
        .position(|w| w == b"Split")
        .unwrap()
        + 5;
    let mt_chunk_1 = full_mt940[..split_at].to_vec();
    let mt_chunk_2 = full_mt940[split_at..].to_vec();

    let cfg = TestBankConfig {
        expected_pin: canary_pin.into(),
        assigned_system_id: canary_sys_id.into(),
        changed_user_id: Some(canary_new_uid.into()),
        accounts: vec![TestAccountFixture {
            account_number: "0000077788".into(),
            subaccount: Some("00".into()),
            blz: "12030000".into(),
            iban: canary_iban.into(),
            currency: "EUR".into(),
            owner_name: canary_owner.into(),
            product_name: "Girokonto".into(),
            allowed_orders: vec!["HKSAL".into(), "HKCAZ".into(), "HKKAZ".into()],
        }],
        tan_media: vec![TestTanMediumFixture {
            class: "M".into(),
            status: 1,
            security_function: Some("921".into()),
            name: canary_device.into(),
            mobile_masked: Some(canary_phone.into()),
        }],
        login_sca: LoginScaMode::DecoupledPushTan {
            pending_polls: 1,
            challenge_text: "Approve pushTAN".into(),
        },
        camt_pages: vec![
            TestCamtPage {
                expected_touchdown: None,
                booked_xmls: vec![camt_p1],
                next_touchdown: Some("TD-CAMT-2".into()),
                ..Default::default()
            },
            TestCamtPage {
                expected_touchdown: Some("TD-CAMT-2".into()),
                booked_xmls: vec![camt_p2],
                next_touchdown: None,
                ..Default::default()
            },
        ],
        mt940_pages: vec![
            TestMt940Page {
                expected_touchdown: None,
                booked_mt940: Some(mt_chunk_1),
                next_touchdown: Some("TD-MT-2".into()),
                ..Default::default()
            },
            TestMt940Page {
                expected_touchdown: Some("TD-MT-2".into()),
                booked_mt940: Some(mt_chunk_2),
                next_touchdown: None,
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // 1. Live record pass
    let bank = Arc::new(TestBank::new(cfg));
    let recorder = Arc::new(RecordingTransport::new(bank));
    let live_client = make_client(Arc::clone(&recorder) as Arc<dyn Transport>);

    let uid = UserId::new(canary_old_uid).unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new(canary_pin).unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);

    let sync_state = synchronise(&live_client, &creds, &initial)
        .await
        .unwrap()
        .value;
    assert_eq!(sync_state.user_id.as_str(), canary_new_uid);
    assert_eq!(
        sync_state.previous_user_id.as_ref().map(UserId::as_str),
        Some(canary_old_uid)
    );

    let updated_creds = Credentials::new(sync_state.user_id.clone(), Pin::new(canary_pin).unwrap());
    let sf = SecurityFunction::new("921").unwrap();
    let (media, mut state) = fetch_tan_media(&live_client, &updated_creds, &sync_state, &sf)
        .await
        .unwrap()
        .value;
    assert_eq!(media[0].name, canary_device);
    state.tan_method = Some(sf.clone());
    state.tan_medium = Some(media[0].name.clone());

    let (mut dialog, open_step) = open(&live_client, &updated_creds, &state).await.unwrap();
    let Step::NeedTan { challenge, resume } = open_step else {
        panic!("expected decoupled 3955");
    };
    assert!(challenge.decoupled);
    let Step::NeedTan { resume: r2, .. } = dialog.poll(resume).await.unwrap() else {
        panic!("expected 3956 pending");
    };
    let Step::Done(_) = dialog.poll(r2).await.unwrap() else {
        panic!("expected 0020 approved");
    };

    let acct = dialog.accounts()[0].clone();
    let Step::Done(live_camt) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done on multi-page CAMT");
    };
    assert_eq!(live_camt.value.raw_documents.len(), 2);
    assert_eq!(live_camt.value.transactions.len(), 2);

    let mt_opts = FetchOptions {
        prefer_format: Some(StatementFormat::Mt940),
        ..Default::default()
    };
    let Step::Done(live_mt) = dialog
        .transactions(&acct, DateRange::unbounded(), mt_opts.clone())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done on split MT940");
    };
    assert_eq!(live_mt.value.raw_documents.len(), 2);
    assert_eq!(live_mt.value.transactions.len(), 1);

    dialog.end().await.unwrap();

    // 2. Assert ZERO canary secrets or PII appear in trace JSON or decoded wire payloads
    let trace_json = recorder.to_json().unwrap();
    let trace = recorder.trace();
    let canaries = [
        canary_pin,
        canary_old_uid,
        canary_new_uid,
        canary_sys_id,
        canary_iban,
        "0000077788",
        canary_device,
        canary_phone,
        canary_owner,
        "777.11",
        "888.22",
        "CANARY-CAMT-REF-1",
        "CANARY-CAMT-REF-2",
        "Canary Payer One",
        "Canary Page One Purpose",
        "Canary Payee Two",
        "Canary Page Two Purpose",
        "4567,89",
        "3913,57",
        "654,32",
        "CANARYCUST",
        "CANARYMTREF",
        "Canary Split",
        "Narrative Middle",
        "Canary MT940 Counterparty",
    ];

    for canary in canaries {
        assert!(!trace_json.contains(canary), "canary leaked in JSON: {canary}");
    }
    for (idx, ex) in trace.exchanges.iter().enumerate() {
        let req_str = String::from_utf8_lossy(&ex.request_bytes().unwrap()).into_owned();
        let resp_str = String::from_utf8_lossy(&ex.response_bytes().unwrap()).into_owned();
        for canary in canaries {
            assert!(
                !req_str.contains(canary),
                "canary leaked in exchange[{idx}].request: {canary}"
            );
            assert!(
                !resp_str.contains(canary),
                "canary leaked in exchange[{idx}].response: {canary}"
            );
        }
    }

    // 3. Full offline replay using dummy credentials
    let replay = Arc::new(ReplayTransport::from_json(&trace_json).unwrap());
    let replay_client = make_client(Arc::clone(&replay) as Arc<dyn Transport>);

    let dummy_uid = UserId::new("offline_dummy_user").unwrap();
    let dummy_creds = Credentials::new(dummy_uid.clone(), Pin::new("00000").unwrap());
    let replay_initial = SessionState::new(Blz::new("12030000").unwrap(), dummy_uid);

    let replay_sync = synchronise(&replay_client, &dummy_creds, &replay_initial)
        .await
        .unwrap()
        .value;
    // 3072 masked user-ID change replayed cleanly
    assert_eq!(replay_sync.user_id.as_str(), "USER_002");
    assert_eq!(
        replay_sync.previous_user_id.as_ref().map(UserId::as_str),
        Some("offline_dummy_user")
    );

    let replay_creds = Credentials::new(replay_sync.user_id.clone(), Pin::new("00000").unwrap());
    let (replay_media, mut replay_state) =
        fetch_tan_media(&replay_client, &replay_creds, &replay_sync, &sf)
            .await
            .unwrap()
            .value;
    assert_eq!(replay_media.len(), 1);
    assert_eq!(replay_media[0].name, "TAN_MEDIUM_001");
    assert_eq!(replay_media[0].mobile_masked.as_deref(), Some("+49***0000"));
    replay_state.tan_method = Some(sf);
    replay_state.tan_medium = Some(replay_media[0].name.clone());

    let (mut replay_dialog, replay_open) = open(&replay_client, &replay_creds, &replay_state)
        .await
        .unwrap();
    let Step::NeedTan {
        challenge: rc,
        resume: rr1,
    } = replay_open
    else {
        panic!("expected replayed decoupled 3955");
    };
    assert!(rc.decoupled);
    let Step::NeedTan { resume: rr2, .. } = replay_dialog.poll(rr1).await.unwrap() else {
        panic!("expected replayed 3956 pending");
    };
    let Step::Done(_) = replay_dialog.poll(rr2).await.unwrap() else {
        panic!("expected replayed 0020 approval");
    };

    let replay_acct = replay_dialog.accounts()[0].clone();
    let Step::Done(replay_camt) = replay_dialog
        .transactions(&replay_acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected replayed multi-page CAMT");
    };
    assert_eq!(replay_camt.value.raw_documents.len(), 2);
    assert_eq!(replay_camt.value.transactions.len(), 2);

    let Step::Done(replay_mt) = replay_dialog
        .transactions(&replay_acct, DateRange::unbounded(), mt_opts)
        .await
        .unwrap()
    else {
        panic!("expected replayed split MT940");
    };
    assert_eq!(replay_mt.value.raw_documents.len(), 2);
    assert_eq!(replay_mt.value.transactions.len(), 1);

    replay_dialog.end().await.unwrap();
    assert_eq!(replay.remaining(), 0);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn fuzz_mask_fints_message_never_panics_on_arbitrary_bytes(
        data in proptest::collection::vec(any::<u8>(), 0..512)
    ) {
        let mut masker = TraceMasker::new();
        let _ = mask_fints_message(&data, &mut masker);

        // Also wrap arbitrary bytes inside an HIKAZ binary field inside HNVSD to exercise MT940 masking paths
        let mut inner = format!("HIKAZ:4:7:3+@{}@", data.len()).into_bytes();
        inner.extend_from_slice(&data);
        inner.push(b'\'');
        let mut outer = format!(
            "HNHBK:1:3+000000000000+300+DLG1+1'HNVSD:999:1+@{}@",
            inner.len()
        )
        .into_bytes();
        outer.extend_from_slice(&inner);
        outer.extend_from_slice(b"'HNHBS:5:1+1'");
        let _ = mask_fints_message(&outer, &mut masker);
    }
}
