//! End-to-end record, secret-leakage verification, and offline replay tests for `src/trace.rs`.
#![cfg(all(feature = "trace", feature = "tooling"))]

use std::sync::{Arc, Mutex};

use dummybank::{
    DummyBank, DummyBankConfig, LoginScaMode, TestAccountFixture, TestCamtPage, TestMt940Page,
    TestSepaAccountFixture, TestTanMediumFixture,
};
use jiff::Timestamp;
use proptest::prelude::*;
use rs_fints::wire::envelope::{EnvelopeConfig, unwrap_pin_tan, wrap_pin_tan};
use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{
    BankClient, BankConfig, Blz, BoxFuture, Credentials, DateRange, FetchOptions, MaskedExchange,
    MaskedTrace, Pin, ProductId, ProductVersion, Quirk, QuirkPipeline, RecordingTransport,
    ReplayTransport, SecurityFunction, SessionState, StatementFormat, Step, SystemId, Tan,
    TraceMasker, Transport, TransportError, TransportErrorKind, UserId, fetch_tan_media,
    mask_fints_message, open, synchronise,
};

fn make_client(transport: Arc<dyn Transport>) -> BankClient {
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
    let cfg = DummyBankConfig {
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

    // 1. Live recording pass against DummyBank
    let bank = Arc::new(DummyBank::new(cfg));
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
    assert_eq!(
        live_balance.value.booked.money.amount.to_string(),
        "1500.25"
    );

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
        assert!(
            !trace_json.contains(secret),
            "secret leaked in JSON: {secret}"
        );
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
        .transactions(
            &replay_acct,
            DateRange::unbounded(),
            FetchOptions::default(),
        )
        .await
        .unwrap()
    else {
        panic!("unexpected TAN on replayed HKCAZ");
    };
    assert_eq!(replay_camt.value.transactions.len(), 1);
    assert_eq!(
        replay_camt.value.transactions[0].amount.to_string(),
        "-10.00"
    );

    let Step::Done(replay_mt940) = replay_dialog
        .transactions(&replay_acct, DateRange::unbounded(), mt940_opts)
        .await
        .unwrap()
    else {
        panic!("unexpected TAN on replayed HKKAZ");
    };
    assert_eq!(replay_mt940.value.transactions.len(), 1);
    assert_eq!(
        replay_mt940.value.transactions[0].amount.to_string(),
        "-10.00"
    );

    replay_dialog.end().await.unwrap();

    assert_eq!(replay.remaining(), 0);
}

#[tokio::test]
async fn replay_transport_rejects_segment_mismatch_and_exhaustion() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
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
        .exchange("https://dummybank.invalid/fints", wrong_req)
        .await
        .unwrap_err();
    assert!(err.message.contains("mismatch"), "got: {}", err.message);

    // Consuming remaining exchange and calling once more reports exhaustion
    let empty_replay =
        ReplayTransport::from_json(r#"{"format":"rs-fints-trace/1","exchanges":[]}"#).unwrap();
    let err2 = empty_replay
        .exchange("https://dummybank.invalid/fints", wrong_req)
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
    let split_at = full_mt940.windows(5).position(|w| w == b"Split").unwrap() + 5;
    let mt_chunk_1 = full_mt940[..split_at].to_vec();
    let mt_chunk_2 = full_mt940[split_at..].to_vec();

    let cfg = DummyBankConfig {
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
    let bank = Arc::new(DummyBank::new(cfg));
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
        assert!(
            !trace_json.contains(canary),
            "canary leaked in JSON: {canary}"
        );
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
        .transactions(
            &replay_acct,
            DateRange::unbounded(),
            FetchOptions::default(),
        )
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

struct CanaryEnrichingTransport {
    inner: Arc<DummyBank>,
}

impl Transport for CanaryEnrichingTransport {
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let req = fints_message.to_vec();
        Box::pin(async move {
            let raw = self.inner.exchange(url, &req).await?;
            let mut outer = tokenize(&raw).unwrap();

            // Inject HNHBK DE 5 (Bezugsnachricht: <ref_dialog_id>:<ref_msg_num>) with canary ref dialog ID.
            if let Some(hnhbk) = outer.first_mut()
                && hnhbk.code == "HNHBK"
            {
                if let Some(len_elem) = hnhbk.elements.get_mut(0) {
                    *len_elem = Element::text("000000000000");
                }
                while hnhbk.elements.len() < 4 {
                    hnhbk.elements.push(Element::Empty);
                }
                hnhbk.elements.push(Element::group(vec![
                    Element::text("CANARY_REF_DLG_999"),
                    Element::text("1"),
                ]));
            }

            if let Some(hnvsd) = outer.iter_mut().find(|s| s.code == "HNVSD")
                && let Some(Element::Binary(inner_bytes)) = hnvsd.elements.get_mut(0)
            {
                let mut inner = tokenize(inner_bytes).unwrap();
                for seg in &mut inner {
                    match seg.code.as_str() {
                        "HIUPD" => {
                            // Ensure DE 9 (index 8) carries a monetary account limit canary.
                            while seg.elements.len() <= 8 {
                                seg.elements.push(Element::Empty);
                            }
                            seg.elements[8] = Element::group(vec![
                                Element::text("E"),
                                Element::text("98765,43"),
                                Element::text("EUR"),
                            ]);
                            // Attach a per-order monetary limit on the first allowed-order DEG.
                            if let Some(Element::Group(comps)) = seg.elements.get_mut(9) {
                                comps.push(Element::text("E"));
                                comps.push(Element::text("54321,00"));
                                comps.push(Element::text("EUR"));
                            }
                            // Append trailing bank-specific custom extension text.
                            seg.elements.push(Element::text("CANARY_HIUPD_EXT_SECRET"));
                        }
                        "HIUPA" => {
                            // Enrich HIUPA:4 with DE 4 Benutzername and DE 5 extension.
                            while seg.elements.len() < 5 {
                                seg.elements.push(Element::Empty);
                            }
                            seg.elements[3] = Element::text("Canary Full Customer Name");
                            seg.elements[4] = Element::text("CANARY_HIUPA_EXT_SECRET");
                        }
                        "HITAB" => {
                            // Enrich first HITAB:5 TAN medium DEG with card [3], KtvV3 acct [6],
                            // TAN list [12], masked mobile [14], unmasked mobile [15],
                            // SMS IBAN [16], and SMS account number [18].
                            if let Some(Element::Group(comps)) = seg.elements.get_mut(1) {
                                while comps.len() < 19 {
                                    comps.push(Element::Empty);
                                }
                                comps[3] = Element::text("CANARY-CARD-4444");
                                comps[6] = Element::text("9988776655");
                                comps[12] = Element::text("CANARY-LIST-5555");
                                comps[14] = Element::text("+49***7788");
                                comps[15] = Element::text("+491716655443");
                                comps[16] = Element::text("DE44500105175407324931");
                                comps[18] = Element::text("5407324931");
                            }
                        }
                        _ => {}
                    }
                }
                *inner_bytes = serialize(&inner).unwrap();
            }

            let mut out = serialize(&outer).unwrap();
            let len_str = format!("{:012}", out.len());
            out[10..22].copy_from_slice(len_str.as_bytes());
            Ok(out)
        })
    }
}

#[tokio::test]
async fn records_and_redacts_expanded_pii_and_product_id_canaries_across_segments_and_camt() {
    let canary_product_id = "CANARYPROD99";
    let canary_camt_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <NtryRef>CANARY_NTRY_REF_01</NtryRef>
        <Amt Ccy="EUR">199.95</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <AddtlNtryInf>CANARY_ADDTL_NTRY_INF</AddtlNtryInf>
        <NtryDtls>
          <TxDtls>
            <Chrgs>
              <TtlChrgsAndTaxAmt Ccy="EUR">47.89</TtlChrgsAndTaxAmt>
            </Chrgs>
            <RltdPties>
              <Cdtr>
                <Pty>
                  <Nm>Canary Merchant AG</Nm>
                  <PstlAdr>
                    <StrtNm>Canarystrasse 42</StrtNm>
                    <PstCd>80999</PstCd>
                    <TwnNm>Canaryhausen</TwnNm>
                  </PstlAdr>
                </Pty>
              </Cdtr>
            </RltdPties>
            <RmtInf>
              <Strd>
                <CdtrRefInf><Ref>CANARY_STRUCT_REF_02</Ref></CdtrRefInf>
                <AddtlRmtInf>CANARY_ADDTL_RMT_INF</AddtlRmtInf>
              </Strd>
            </RmtInf>
            <AddtlTxInf>CANARY_ADDTL_TX_INF</AddtlTxInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
        .to_vec();

    let cfg = DummyBankConfig {
        login_sca: LoginScaMode::ManualTan {
            expected_tan: "778899".into(),
            challenge_text: "Approve DE75512108001245126199 via +4917611223344".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        },
        camt_pages: vec![TestCamtPage {
            booked_xmls: vec![canary_camt_xml],
            ..Default::default()
        }],
        ..Default::default()
    };

    let bank = Arc::new(DummyBank::new(cfg));
    let enriched = Arc::new(CanaryEnrichingTransport { inner: bank });
    let recorder = Arc::new(RecordingTransport::new(enriched));

    let bank_cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
    )
    .unwrap();
    let client = BankClient::builder(
        ProductId::new(canary_product_id).unwrap(),
        ProductVersion::new("0.1").unwrap(),
        bank_cfg,
    )
    .with_transport(Arc::clone(&recorder) as Arc<dyn Transport>)
    .build()
    .unwrap();

    let uid = UserId::new("alice").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);

    let sync_state = synchronise(&client, &creds, &initial).await.unwrap().value;
    let sf = SecurityFunction::new("922").unwrap();
    let (_media, mut state) = fetch_tan_media(&client, &creds, &sync_state, &sf)
        .await
        .unwrap()
        .value;
    state.tan_method = Some(sf);

    let (mut dialog, open_step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { resume, .. } = open_step else {
        panic!("expected manual TAN challenge");
    };
    let Step::Done(_) = dialog
        .submit_tan(resume, &Tan::new("778899").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected login completion");
    };

    // HKCAZ returns both CAMT.052 with all 9 new canary tags AND HITAN DE 4 = "nochallenge".
    let acct = dialog.accounts()[0].clone();
    let Step::Done(camt) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done on HKCAZ");
    };
    assert_eq!(camt.value.transactions.len(), 1);
    dialog.end().await.unwrap();

    let trace_json = recorder.to_json().unwrap();
    let trace = recorder.trace();

    let canaries = [
        // HNHBK DE 5 reference dialog ID
        "CANARY_REF_DLG_999",
        // HKVVB DE 4 Product ID
        canary_product_id,
        // HIUPA DE 4 Benutzername and DE 5 extension
        "Canary Full Customer Name",
        "CANARY_HIUPA_EXT_SECRET",
        // HITAB:5 card [3], KtvV3 acct [6], TAN list [12], mobiles [14]/[15], SMS IBAN [16]/acct [18]
        "CANARY-CARD-4444",
        "9988776655",
        "CANARY-LIST-5555",
        "+49***7788",
        "+491716655443",
        "DE44500105175407324931",
        "5407324931",
        // HIUPD DE 9 account limit, per-order limit, trailing extension
        "98765,43",
        "54321,00",
        "CANARY_HIUPD_EXT_SECRET",
        // HITAN DE 4 challenge text PII
        "DE75512108001245126199",
        "+4917611223344",
        // CAMT.052 narrative, charge, reference, and postal address tags
        "CANARY_ADDTL_NTRY_INF",
        "CANARY_ADDTL_TX_INF",
        "47.89",
        "CANARY_NTRY_REF_01",
        "CANARY_STRUCT_REF_02",
        "CANARY_ADDTL_RMT_INF",
        "Canarystrasse 42",
        "80999",
        "Canaryhausen",
    ];

    for canary in canaries {
        assert!(
            !trace_json.contains(canary),
            "canary leaked in trace JSON: {canary}"
        );
    }

    let mut saw_nochallenge = false;
    let mut saw_redacted_challenge = false;
    let mut saw_masked_product_id = false;
    let mut saw_preserved_hksal_order = false;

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
        if req_str.contains("+PRODUCT_ID+") {
            saw_masked_product_id = true;
        }
        if resp_str.contains("nochallenge") {
            saw_nochallenge = true;
        }
        if resp_str.contains("REDACTED CHALLENGE") {
            saw_redacted_challenge = true;
        }
        if resp_str.contains("HKSAL:1") {
            saw_preserved_hksal_order = true;
        }
    }

    assert!(
        saw_masked_product_id,
        "expected HKVVB product ID masked to PRODUCT_ID"
    );
    assert!(
        saw_redacted_challenge,
        "expected HITAN challenge masked to REDACTED CHALLENGE"
    );
    assert!(
        saw_nochallenge,
        "expected literal 'nochallenge' preserved in HITAN DE 4"
    );
    assert!(
        saw_preserved_hksal_order,
        "expected standard HIUPD allowed-order DEG HKSAL:1 preserved"
    );
}

#[tokio::test]
async fn records_masks_and_replays_iso8859_1_camt052_rewriting_decl_to_utf8() {
    let mut iso_booked_xml = Vec::new();
    iso_booked_xml.extend_from_slice(
        br#"<?xml version="1.0" encoding="ISO-8859-1"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">739.45</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <ValDt><Dt>2026-03-14</Dt></ValDt>
        <AcctSvcrRef>ISO-BANKREF-77</AcctSvcrRef>
        <AddtlNtryInf>"#,
    );
    iso_booked_xml.extend_from_slice(b"R\xFCcklastschrift \xC4rger");
    iso_booked_xml.extend_from_slice(
        br#"</AddtlNtryInf>
        <NtryDtls>
          <TxDtls>
            <RltdPties>
              <Cdtr><Pty><Nm>"#,
    );
    iso_booked_xml.extend_from_slice(b"B\xE4ckerei M\xFCller &amp; S\xF6hne");
    iso_booked_xml.extend_from_slice(
        br#"</Nm></Pty></Cdtr>
              <CdtrAcct><Id><IBAN>DE12500105170648489890</IBAN></Id></CdtrAcct>
            </RltdPties>
            <RmtInf><Ustrd>"#,
    );
    iso_booked_xml.extend_from_slice(b"Vertrauliche \xDCberweisung f\xFCr Gr\xF6\xDFe 42,50 \x80");
    iso_booked_xml.extend_from_slice(
        br#"</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#,
    );

    let mut iso_pending_xml = Vec::new();
    iso_pending_xml.extend_from_slice(
        br#"<?xml version="1.0" encoding="ISO-8859-1" standalone="yes"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <Rpt>
      <Ntry>
        <Amt Ccy="EUR">12.34</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>PDNG</Cd></Sts>
        <NtryDtls><TxDtls>
          <RltdPties><Cdtr><Pty><Nm>"#,
    );
    iso_pending_xml.extend_from_slice(b"Vormerkung \xD6lhandel");
    iso_pending_xml.extend_from_slice(
        br#"</Nm></Pty></Cdtr></RltdPties>
        </TxDtls></NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#,
    );

    let cfg = DummyBankConfig {
        camt_pages: vec![TestCamtPage {
            booked_xmls: vec![iso_booked_xml],
            pending_xml: Some(iso_pending_xml),
            ..Default::default()
        }],
        ..Default::default()
    };

    // 1. Live recording pass
    let bank = Arc::new(DummyBank::new(cfg));
    let recorder = Arc::new(RecordingTransport::new(bank));
    let live_client = make_client(Arc::clone(&recorder) as Arc<dyn Transport>);

    let uid = UserId::new("alice").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);

    let mut state = synchronise(&live_client, &creds, &initial)
        .await
        .unwrap()
        .value;
    state.tan_method = Some(SecurityFunction::new("921").unwrap());
    state.tan_medium = Some("iPhone-Push".into());

    let (mut dialog, open_step) = open(&live_client, &creds, &state).await.unwrap();
    let Step::Done(_) = open_step else {
        panic!("expected exempt login Step::Done");
    };
    let acct = dialog.accounts()[0].clone();

    let Step::Done(live_camt) = dialog
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done for live ISO-8859-1 CAMT.052");
    };
    assert_eq!(live_camt.value.transactions.len(), 2);
    assert_eq!(
        live_camt.value.transactions[0]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Bäckerei Müller & Söhne")
    );
    assert_eq!(
        live_camt.value.transactions[0].remittance.as_deref(),
        Some("Vertrauliche Überweisung für Größe 42,50 €")
    );
    assert_eq!(
        live_camt.value.transactions[0].posting_text.as_deref(),
        Some("Rücklastschrift Ärger")
    );
    assert_eq!(
        live_camt.value.transactions[1]
            .counterparty
            .as_ref()
            .and_then(|c| c.name.as_deref()),
        Some("Vormerkung Ölhandel")
    );
    dialog.end().await.unwrap();

    // 2. Verify zero PII leaked (both UTF-8 and raw ISO-8859-1 bytes) and declarations rewritten to UTF-8
    let trace_json = recorder.to_json().unwrap();
    let trace = recorder.trace();

    let utf8_secrets = [
        "DE89370400440532013000",
        "DE12500105170648489890",
        "739.45",
        "12.34",
        "ISO-BANKREF-77",
        "Bäckerei",
        "Müller",
        "Söhne",
        "Vertrauliche",
        "Überweisung",
        "Größe",
        "Rücklastschrift",
        "Ärger",
        "Vormerkung",
        "Ölhandel",
    ];
    let raw_latin1_secrets: &[&[u8]] = &[
        b"B\xE4ckerei",
        b"M\xFCller",
        b"S\xF6hne",
        b"\xDCberweisung",
        b"Gr\xF6\xDFe",
        b"R\xFCcklastschrift",
        b"\xC4rger",
        b"\xD6lhandel",
    ];

    for secret in utf8_secrets {
        assert!(
            !trace_json.contains(secret),
            "secret leaked in trace JSON: {secret}"
        );
    }

    let mut saw_booked_utf8_decl = false;
    let mut saw_pending_utf8_standalone_decl = false;
    for (idx, ex) in trace.exchanges.iter().enumerate() {
        let req_bytes = ex.request_bytes().unwrap();
        let resp_bytes = ex.response_bytes().unwrap();
        let req_str = String::from_utf8_lossy(&req_bytes);
        let resp_str = String::from_utf8_lossy(&resp_bytes);

        for secret in utf8_secrets {
            assert!(
                !req_str.contains(secret),
                "UTF-8 secret leaked in exchange[{idx}].request: {secret}"
            );
            assert!(
                !resp_str.contains(secret),
                "UTF-8 secret leaked in exchange[{idx}].response: {secret}"
            );
        }
        for raw_secret in raw_latin1_secrets {
            assert!(
                !resp_bytes
                    .windows(raw_secret.len())
                    .any(|w| w == *raw_secret),
                "raw ISO-8859-1 secret leaked in exchange[{idx}].response"
            );
        }

        // Inspect masked HICAZ binary XML payloads directly (booked DE 3 + pending DE 4)
        let outer = tokenize(&resp_bytes).unwrap();
        if let Some(hnvsd) = outer.iter().find(|s| s.code == "HNVSD")
            && let Some(Element::Binary(inner_bytes)) = hnvsd.element(0)
        {
            let inner = tokenize(inner_bytes).unwrap();
            for seg in inner.iter().filter(|s| s.code == "HICAZ") {
                let mut check_booked = |xml: &[u8]| {
                    let xml_str =
                        std::str::from_utf8(xml).expect("masked booked CAMT.052 must be UTF-8");
                    assert!(
                        xml_str.contains(r#"<?xml version="1.0" encoding="UTF-8"?>"#),
                        "expected rewritten UTF-8 declaration, got: {xml_str}"
                    );
                    assert!(
                        !xml_str.contains("ISO-8859-1"),
                        "stale ISO-8859-1 declaration remained in masked booked XML"
                    );
                    saw_booked_utf8_decl = true;
                };
                match seg.element(2) {
                    Some(Element::Group(items)) => {
                        for item in items {
                            if let Element::Binary(xml) = item {
                                check_booked(xml);
                            }
                        }
                    }
                    Some(Element::Binary(xml)) => check_booked(xml),
                    _ => {}
                }
                if let Some(Element::Binary(xml)) = seg.element(3) {
                    let xml_str =
                        std::str::from_utf8(xml).expect("masked pending CAMT.052 must be UTF-8");
                    assert!(
                        xml_str
                            .contains(r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#),
                        "expected rewritten UTF-8 standalone declaration, got: {xml_str}"
                    );
                    assert!(
                        !xml_str.contains("ISO-8859-1"),
                        "stale ISO-8859-1 declaration remained in masked pending XML"
                    );
                    saw_pending_utf8_standalone_decl = true;
                }
            }
        }
    }
    assert!(
        saw_booked_utf8_decl,
        "expected to observe rewritten UTF-8 declaration in booked HICAZ payload"
    );
    assert!(
        saw_pending_utf8_standalone_decl,
        "expected to observe rewritten UTF-8 standalone declaration in pending HICAZ payload"
    );

    // 3. Offline replay cleanly parses the masked UTF-8 CAMT.052 through Dialog::transactions
    let replay = Arc::new(ReplayTransport::from_json(&trace_json).unwrap());
    let replay_client = make_client(Arc::clone(&replay) as Arc<dyn Transport>);

    let dummy_uid = UserId::new("offline_user").unwrap();
    let dummy_creds = Credentials::new(dummy_uid.clone(), Pin::new("00000").unwrap());
    let replay_initial = SessionState::new(Blz::new("12030000").unwrap(), dummy_uid);

    let mut replay_state = synchronise(&replay_client, &dummy_creds, &replay_initial)
        .await
        .unwrap()
        .value;
    replay_state.tan_method = Some(SecurityFunction::new("921").unwrap());
    replay_state.tan_medium = Some("TAN_MEDIUM_001".into());

    let (mut replay_dialog, replay_open) = open(&replay_client, &dummy_creds, &replay_state)
        .await
        .unwrap();
    let Step::Done(_) = replay_open else {
        panic!("expected Step::Done on replayed login");
    };
    let replay_acct = replay_dialog.accounts()[0].clone();

    let Step::Done(replay_camt) = replay_dialog
        .transactions(
            &replay_acct,
            DateRange::unbounded(),
            FetchOptions::default(),
        )
        .await
        .unwrap()
    else {
        panic!("expected Step::Done on replayed HKCAZ");
    };
    assert_eq!(replay_camt.value.transactions.len(), 2);
    assert_eq!(
        replay_camt.value.transactions[0].amount.to_string(),
        "-10.00"
    );
    assert_eq!(
        replay_camt.value.transactions[0].remittance.as_deref(),
        Some("REDACTED REMITTANCE")
    );
    assert_eq!(
        replay_camt.value.transactions[0].posting_text.as_deref(),
        Some("REDACTED")
    );
    assert_eq!(
        replay_camt.value.transactions[1].amount.to_string(),
        "-10.00"
    );

    replay_dialog.end().await.unwrap();
    assert_eq!(replay.remaining(), 0);
}

struct StaticResponseTransport {
    responses: Mutex<std::collections::VecDeque<Result<Vec<u8>, TransportError>>>,
}

impl StaticResponseTransport {
    fn new(responses: Vec<Result<Vec<u8>, TransportError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
        }
    }
}

impl Transport for StaticResponseTransport {
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        _fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let next = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .expect("StaticResponseTransport ran out of queued responses");
        Box::pin(async move { next })
    }
}

fn build_wrapped_request(
    sec_func: &str,
    user_id: &str,
    system_id: &str,
    dialog_id: &str,
    tan: Option<&str>,
    biz: Vec<RawSegment>,
) -> Vec<u8> {
    let cfg = EnvelopeConfig {
        blz: Blz::new("12030000").unwrap(),
        user_id: UserId::new(user_id).unwrap(),
        system_id: SystemId::new(system_id).unwrap(),
        dialog_id: dialog_id.into(),
        message_number: 2,
        security_function: SecurityFunction::new(sec_func).unwrap(),
        control_ref: "12345678901234".into(),
        timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
    };
    let pin = Pin::new("CANARY_PIN_99").unwrap();
    let tan_val = tan.map(|t| Tan::new(t).unwrap());
    wrap_pin_tan(&cfg, &biz, &pin, tan_val.as_ref())
        .unwrap()
        .to_vec()
}

fn minimal_response_wire() -> Vec<u8> {
    let inner = serialize(&[RawSegment::new(
        "HIRMG",
        2,
        2,
        vec![Element::group(vec![
            Element::text("0010"),
            Element::Empty,
            Element::text("OK"),
        ])],
    )])
    .unwrap();
    let outer = vec![
        RawSegment::new(
            "HNHBK",
            1,
            3,
            vec![
                Element::text("000000000000"),
                Element::text("300"),
                Element::text("DLG_1"),
                Element::text("1"),
            ],
        ),
        RawSegment::new("HNVSD", 999, 1, vec![Element::binary(inner)]),
        RawSegment::new("HNHBS", 3, 1, vec![Element::text("1")]),
    ];
    let mut out = serialize(&outer).unwrap();
    let len_str = format!("{:012}", out.len());
    out[10..22].copy_from_slice(len_str.as_bytes());
    out
}

#[tokio::test]
async fn replay_transport_enforces_strict_request_matching_without_leaking_secrets() {
    const CANARY_USER: &str = "CANARY_USER_99";
    const CANARY_PIN: &str = "CANARY_PIN_99";
    const CANARY_TAN: &str = "987654";
    const CANARY_IBAN: &str = "DE89370400440532013000";

    let assert_no_secret_leak = |msg: &str| {
        for secret in [CANARY_USER, CANARY_PIN, CANARY_TAN, CANARY_IBAN] {
            assert!(!msg.contains(secret), "secret '{secret}' leaked in: {msg}");
        }
    };

    let hkcaz_seg = |version: u16, iban: &str, from_date: &str, touchdown: Option<&str>| {
        RawSegment::new(
            "HKCAZ",
            3,
            version,
            vec![
                Element::group(vec![Element::text(iban)]),
                Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"),
                Element::text("N"),
                Element::text(from_date),
                Element::Empty,
                Element::Empty,
                touchdown.map_or(Element::Empty, Element::text),
            ],
        )
    };
    let hktan_seg = |proc: &str, task_ref: Option<&str>, medium: Option<&str>| {
        RawSegment::new(
            "HKTAN",
            4,
            7,
            vec![
                Element::text(proc),
                Element::text("HKCAZ"),
                Element::Empty,
                Element::Empty,
                task_ref.map_or(Element::Empty, Element::text),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                medium.map_or(Element::Empty, Element::text),
            ],
        )
    };
    let init_segs = |cust: &str, sys: &str, prod: &str, ver: &str, medium: Option<&str>| {
        vec![
            RawSegment::new(
                "HKIDN",
                3,
                2,
                vec![
                    Element::group(vec![Element::text("280"), Element::text("12030000")]),
                    Element::text(cust),
                    Element::text(sys),
                    Element::text("1"),
                ],
            ),
            RawSegment::new(
                "HKVVB",
                4,
                3,
                vec![
                    Element::text("0"),
                    Element::text("0"),
                    Element::text("0"),
                    Element::text(prod),
                    Element::text(ver),
                ],
            ),
            hktan_seg("4", None, medium),
        ]
    };

    // Record a 2-exchange trace via RecordingTransport:
    // exchange 0: HKIDN + HKVVB + HKTAN(proc=4, medium=Some) (921, PIN-only)
    // exchange 1: HKCAZ(v1, from=20260301, td=TD1) + HKTAN(proc=2, task=TASK1, medium=None) (921, PIN+TAN)
    let rec_req0 = build_wrapped_request(
        "921",
        "rec_user",
        "REC-SYS-1",
        "REC-DLG-1",
        None,
        init_segs(
            "rec_user",
            "REC-SYS-1",
            "ORIGPROD",
            "1.0",
            Some("OrigPhone"),
        ),
    );
    let rec_req1 = build_wrapped_request(
        "921",
        "rec_user",
        "REC-SYS-1",
        "REC-DLG-1",
        Some("112233"),
        vec![
            hkcaz_seg(1, CANARY_IBAN, "20260301", Some("RAW-TD-1")),
            hktan_seg("2", Some("RAW-TASK-1"), None),
        ],
    );

    let inner = Arc::new(StaticResponseTransport::new(vec![
        Ok(minimal_response_wire()),
        Ok(minimal_response_wire()),
    ]));
    let recorder = RecordingTransport::new(inner);
    recorder.exchange("https://x", &rec_req0).await.unwrap();
    recorder.exchange("https://x", &rec_req1).await.unwrap();
    let base_trace = recorder.trace();

    // 1. Permitted variations succeed: different customer_id, product_id/version, dialog_id,
    //    different non-"0" system_id, and different tan_medium_name string (presence matches).
    let replay_ok = ReplayTransport::new(base_trace.clone()).unwrap();
    let ok_req0 = build_wrapped_request(
        "921",
        "other_dummy_user",
        "OTHER-SYS-9",
        "OTHER-DLG-9",
        None,
        init_segs(
            "other_dummy_cust",
            "OTHER-SYS-9",
            "DIFFPROD",
            "9.9",
            Some("DifferentPhoneName"),
        ),
    );
    replay_ok.exchange("https://x", &ok_req0).await.unwrap();
    assert_eq!(replay_ok.remaining(), 1);

    // 2. Backwards compatibility: empty request_b64 skips signature check while keeping segment check.
    let mut legacy_trace = MaskedTrace::new();
    legacy_trace.exchanges.push(MaskedExchange {
        request_b64: String::new(),
        ..base_trace.exchanges[0].clone()
    });
    let legacy_replay = ReplayTransport::new(legacy_trace).unwrap();
    let legacy_req = build_wrapped_request(
        "922",
        CANARY_USER,
        "0",
        "0",
        Some(CANARY_TAN),
        vec![
            RawSegment::new("HKIDN", 3, 2, vec![]),
            RawSegment::new("HKVVB", 4, 3, vec![]),
            hktan_seg("2", None, None),
        ],
    );
    legacy_replay
        .exchange("https://x", &legacy_req)
        .await
        .unwrap();

    // 3. Rejections: verify 0-based exchange index, exact failure reason / DE number, and zero secret leaks.
    let matched_iban = "DE00000000000000000001";
    let canary_req = |sf: &str, tan: Option<&str>, biz: Vec<RawSegment>| {
        build_wrapped_request(sf, CANARY_USER, "ALT-SYS", "ALT-DLG", tan, biz)
    };
    let strip_inner_segment = |raw: &[u8], code: &str| {
        let mut outer = tokenize(raw).unwrap();
        for seg in &mut outer {
            if seg.code == "HNVSD"
                && let Some(Element::Binary(inner_bytes)) = seg.elements.get_mut(0)
            {
                let filtered: Vec<RawSegment> = tokenize(inner_bytes)
                    .unwrap()
                    .into_iter()
                    .filter(|s| s.code != code)
                    .collect();
                *inner_bytes = serialize(&filtered).unwrap();
            }
        }
        serialize(&outer).unwrap()
    };
    let ok_ex0 = init_segs(CANARY_USER, "ALT-SYS", "P", "1", Some("Phone"));
    let ok_hkcaz = hkcaz_seg(1, matched_iban, "20260301", Some("TD_001"));
    let ok_hktan = hktan_seg("2", Some("TASK_001"), None);

    let cases: Vec<(usize, Vec<u8>, &str)> = vec![
        (
            0,
            canary_req("922", None, ok_ex0.clone()),
            "security function",
        ),
        (
            0,
            strip_inner_segment(&canary_req("921", None, ok_ex0.clone()), "HNSHK"),
            "security function mismatch: expected '921', got <missing>",
        ),
        (
            0,
            canary_req("921", Some(CANARY_TAN), ok_ex0.clone()),
            "TAN presence",
        ),
        (
            0,
            strip_inner_segment(&canary_req("921", None, ok_ex0), "HNSHA"),
            "TAN presence mismatch: expected false, got <missing>",
        ),
        (
            0,
            canary_req(
                "921",
                None,
                init_segs(CANARY_USER, "0", "P", "1", Some("Phone")),
            ),
            "HKIDN:2) canonical element mismatch at DE 3",
        ),
        (
            0,
            canary_req(
                "921",
                None,
                init_segs(CANARY_USER, "ALT-SYS", "P", "1", None),
            ),
            "DE 11",
        ),
        (
            1,
            canary_req(
                "921",
                Some(CANARY_TAN),
                vec![
                    hkcaz_seg(2, CANARY_IBAN, "20260301", Some("TD_001")),
                    ok_hktan.clone(),
                ],
            ),
            "version mismatch",
        ),
        (
            1,
            canary_req(
                "921",
                Some(CANARY_TAN),
                vec![
                    hkcaz_seg(1, CANARY_IBAN, "20260301", Some("TD_001")),
                    ok_hktan.clone(),
                ],
            ),
            "DE 1",
        ),
        (
            1,
            canary_req(
                "921",
                Some(CANARY_TAN),
                vec![
                    hkcaz_seg(1, matched_iban, "20260399", Some("TD_001")),
                    ok_hktan.clone(),
                ],
            ),
            "DE 4",
        ),
        (
            1,
            canary_req(
                "921",
                Some(CANARY_TAN),
                vec![
                    hkcaz_seg(1, matched_iban, "20260301", Some("TD_WRONG")),
                    ok_hktan,
                ],
            ),
            "DE 7",
        ),
        (
            1,
            canary_req(
                "921",
                Some(CANARY_TAN),
                vec![ok_hkcaz.clone(), hktan_seg("S", Some("TASK_001"), None)],
            ),
            "DE 1",
        ),
        (
            1,
            canary_req(
                "921",
                Some(CANARY_TAN),
                vec![ok_hkcaz, hktan_seg("2", Some("WRONG_TASK"), None)],
            ),
            "DE 5",
        ),
    ];

    for (ex_idx, bad_req, expected_needle) in cases {
        let replay = ReplayTransport::new(base_trace.clone()).unwrap();
        if ex_idx == 1 {
            replay.exchange("https://x", &ok_req0).await.unwrap();
        }
        let msg = replay
            .exchange("https://x", &bad_req)
            .await
            .unwrap_err()
            .message;
        let idx_tag = format!("exchange {ex_idx}");
        assert!(
            msg.contains(&idx_tag) && msg.contains(expected_needle),
            "got: {msg}"
        );
        assert_no_secret_leak(&msg);
    }
}

struct StripBomQuirk;

impl Quirk for StripBomQuirk {
    fn name(&self) -> &'static str {
        "strip-utf8-bom"
    }

    fn fix_raw_response(&self, raw: Vec<u8>) -> Vec<u8> {
        raw.strip_prefix(&[0xEF, 0xBB, 0xBF])
            .unwrap_or(&raw)
            .to_vec()
    }
}

#[tokio::test]
async fn recording_transport_tolerates_quirks_returns_original_bytes_and_skips_failed_exchanges() {
    let req = build_wrapped_request(
        "921",
        "alice",
        "SYS1",
        "DLG1",
        None,
        vec![RawSegment::new("HKEND", 3, 1, vec![Element::text("DLG1")])],
    );

    // Stage 2 quirky inner payload: leading whitespace + missing trailing '\''
    let quirky_inner = b"\r\n HIRMG:2:2+0010::Secret Notice".to_vec();
    let base_outer = serialize(&[
        RawSegment::new(
            "HNHBK",
            1,
            3,
            vec![
                Element::text("000000000000"),
                Element::text("300"),
                Element::text("REAL_DLG"),
                Element::text("1"),
            ],
        ),
        RawSegment::new("HNVSD", 999, 1, vec![Element::binary(quirky_inner)]),
        RawSegment::new("HNHBS", 3, 1, vec![Element::text("1")]),
    ])
    .unwrap();
    // Stage 1 quirky outer payload: leading control whitespace, missing trailing '\'', trailing NUL+CRLF
    let mut quirky_resp = b"\r\n ".to_vec();
    quirky_resp.extend_from_slice(&base_outer[..base_outer.len() - 1]);
    quirky_resp.extend_from_slice(b"\0\r\n");

    let inner = Arc::new(StaticResponseTransport::new(vec![
        Ok(quirky_resp.clone()),
        Err(TransportError::new(
            TransportErrorKind::Connect,
            "simulated network drop",
        )),
    ]));
    let recorder = RecordingTransport::new(inner);

    // 1. Default tolerant RecordingTransport records cleanly and returns unmodified bytes.
    let returned = recorder.exchange("https://x", &req).await.unwrap();
    assert_eq!(returned, quirky_resp);
    let recorded = recorder.trace();
    assert_eq!(recorded.exchanges.len(), 1);
    assert_eq!(recorded.exchanges[0].response_segments, vec!["HIRMG"]);
    let masked_resp = recorded.exchanges[0].response_bytes().unwrap();
    assert!(!String::from_utf8_lossy(&masked_resp).contains("Secret Notice"));
    let unwrapped = unwrap_pin_tan(&masked_resp).unwrap();
    assert_eq!(unwrapped.declared_length, masked_resp.len());
    assert_eq!(unwrapped.actual_length, masked_resp.len());

    // 2. Transport errors propagate cleanly without appending a partial exchange; prior exchange stays intact.
    let err = recorder.exchange("https://x", &req).await.unwrap_err();
    assert_eq!(err.kind, TransportErrorKind::Connect);
    assert!(err.message.contains("simulated network drop"));
    assert_eq!(recorder.trace().exchanges.len(), 1);

    // 3. Custom Quirk (UTF-8 BOM stripping) via RecordingTransport::with_quirks.
    let mut bom_resp = vec![0xEF, 0xBB, 0xBF];
    bom_resp.extend_from_slice(&minimal_response_wire());
    let bom_inner = Arc::new(StaticResponseTransport::new(vec![Ok(bom_resp.clone())]));
    let custom_recorder = RecordingTransport::new(bom_inner)
        .with_quirks(QuirkPipeline::default_tolerant().with_quirk(Arc::new(StripBomQuirk)));
    let returned_bom = custom_recorder.exchange("https://x", &req).await.unwrap();
    assert_eq!(returned_bom, bom_resp);
    assert_eq!(custom_recorder.trace().exchanges.len(), 1);
    assert_eq!(
        custom_recorder.trace().exchanges[0].response_segments,
        vec!["HIRMG"]
    );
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
