//! End-to-end record, secret-leakage verification, and offline replay tests for `src/trace.rs`.
#![cfg(feature = "trace")]

use std::sync::Arc;

use rs_fints::{
    BankClient, BankConfig, Blz, Credentials, DateRange, FetchOptions, Pin, ProductId,
    ProductVersion, RecordingTransport, ReplayTransport, SecurityFunction, SessionState,
    StatementFormat, Step, Tan, Transport, UserId, open, synchronise,
};
use testbank::{
    LoginScaMode, TestBank, TestBankConfig, TestCamtPage, TestMt940Page, TestSepaAccountFixture,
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
