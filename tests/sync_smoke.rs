//! Smoke tests exercising `synchronise` end-to-end against the in-process `dummybank`.

use std::sync::Arc;

use dummybank::{DummyBank, DummyBankConfig};
use rs_fints::{
    BankClient, BankConfig, Blz, Credentials, ErrorCategory, FinTSError, Pin, ProductId,
    ProductVersion, SecurityFunction, SessionState, UserId, accounts_from_upd, synchronise,
};

fn make_client(bank: Arc<DummyBank>) -> BankClient {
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
    .build()
    .unwrap()
}

#[tokio::test]
async fn synchronise_happy_path_updates_state_closes_dialog_and_roundtrips_json() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_extra_notice("3010", "Bankwartung Sonntag"),
    ));
    let client = make_client(Arc::clone(&bank));
    let uid = UserId::new("alice").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);

    let completed = synchronise(&client, &creds, &initial).await.unwrap();
    let state = completed.value;

    assert_eq!(state.system_id.as_str(), "DUMMYBANK-SYS-0001");
    assert_eq!(state.bpd_version, 24);
    assert_eq!(state.upd_version, 7);
    assert!(state.can_skip_sync());
    assert_eq!(
        state.allowed_security_functions,
        vec![
            SecurityFunction::new("921").unwrap(),
            SecurityFunction::new("922").unwrap(),
        ]
    );
    assert_eq!(completed.notices.len(), 1);
    assert_eq!(completed.notices[0].code, "3010");
    assert!(bank.all_dialogs_ended());

    let requests = bank.recorded_requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].business_segments,
        vec!["HKIDN", "HKVVB", "HKSYN"]
    );
    assert_eq!(requests[1].business_segments, vec!["HKEND"]);

    let json = state.to_json().unwrap();
    let restored = SessionState::from_json(&json).unwrap();
    let bpd = restored.bpd().unwrap().unwrap();
    let upd = restored.upd().unwrap().unwrap();
    let accounts = accounts_from_upd(&bpd, &upd);
    assert_eq!(accounts.len(), 1);
    assert!(accounts[0].capabilities.balance);
    assert!(accounts[0].capabilities.camt);
    assert!(accounts[0].capabilities.mt940);
    assert_eq!(accounts[0].capabilities.days_stored, Some(90));
}

#[tokio::test]
async fn synchronise_handles_3072_changed_user_id_and_upd_v0_exclusion() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_upd_version(0)
            .with_changed_user_id("alice-new"),
    ));
    let client = make_client(Arc::clone(&bank));
    let uid = UserId::new("alice-old").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);

    let completed = synchronise(&client, &creds, &initial).await.unwrap();
    let state = completed.value;

    assert_eq!(state.user_id.as_str(), "alice-new");
    assert_eq!(
        state.previous_user_id.as_ref().map(UserId::as_str),
        Some("alice-old")
    );
    assert_eq!(state.upd_version, 0);
    assert!(state.upd_wire.is_none());
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn synchronise_wrong_pin_returns_bank_error_wrong_pin() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let client = make_client(bank);
    let uid = UserId::new("alice").unwrap();
    let creds = Credentials::new(uid.clone(), Pin::new("wrong").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), uid);

    let err = synchronise(&client, &creds, &initial).await.unwrap_err();
    match err {
        FinTSError::Bank(bank_err) => {
            assert_eq!(bank_err.primary.code, "9942");
            assert_eq!(bank_err.category, ErrorCategory::WrongPin);
        }
        other => panic!("expected Bank(WrongPin), got {other:?}"),
    }
}
