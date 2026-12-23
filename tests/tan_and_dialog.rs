//! End-to-end integration tests for Wave 2 (M2): TAN engine, `Step<T>`, `HKTAB`,
//! `Dialog` lifecycle, decoupled polling, `9941` retries, cancellation, and `freeze`/`thaw`.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use jiff::Timestamp;
use rs_fints::{
    BankClient, BankConfig, Blz, CancelOutcome, Clock, Credentials, Dialog, ErrorCategory,
    FinTSError, OrderKind, PausedDialog, PendingResume, Pin, ProductId, ProductVersion,
    SecurityFunction, SessionState, Step, Tan, TanMedia, UserId, fetch_tan_media, open,
    synchronise,
};
use testbank::{LoginScaMode, TestBank, TestBankConfig, build_matrix_hhduc};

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

fn make_client(bank: Arc<TestBank>, blz: &str, url: &str, clock: Arc<FakeClock>) -> BankClient {
    let cfg = BankConfig::new(Blz::new(blz).unwrap(), url).unwrap();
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

async fn sync_and_select(
    client: &BankClient,
    creds: &Credentials,
    blz: &str,
    sec_func: &str,
    medium: Option<&str>,
) -> SessionState {
    let initial = SessionState::new(Blz::new(blz).unwrap(), creds.user_id.clone());
    let mut state = synchronise(client, creds, &initial).await.unwrap().value;
    state.tan_method = Some(SecurityFunction::new(sec_func).unwrap());
    state.tan_medium = medium.map(str::to_owned);
    state
}

#[tokio::test]
async fn open_with_3076_sca_exemption_completes_immediately_and_ends_cleanly() {
    let bank = Arc::new(TestBank::new(
        TestBankConfig::default().with_login_sca(LoginScaMode::Exempt),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;

    let (dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::Done(completed) = step else {
        panic!("expected Step::Done on 3076 exemption");
    };
    assert_eq!(completed.value.accounts.len(), 1);
    assert_eq!(dialog.accounts().len(), 1);
    assert!(dialog.bpd().is_some());
    assert!(!dialog.is_ended());

    let final_state = dialog.end().await.unwrap();
    assert_eq!(final_state.system_id.as_str(), "TESTBANK-SYS-0001");
    assert!(bank.all_dialogs_ended());

    // Confirm HKTAN:4 for HKIDN carried the chosen tan_medium_name
    let reqs = bank.recorded_requests();
    let open_req = reqs
        .iter()
        .find(|r| r.business_segments == vec!["HKIDN", "HKVVB", "HKTAN"])
        .unwrap();
    assert_eq!(open_req.hktan_process.as_deref(), Some("4"));
    assert_eq!(open_req.hktan_order_code.as_deref(), Some("HKIDN"));
    assert_eq!(open_req.hktan_medium.as_deref(), Some("iPhone-Push"));
}

#[tokio::test]
async fn open_manual_tan_with_hhduc_matrix_image_and_9941_retry() {
    let png_bytes = b"\x89PNG\r\n\x1a\nFAKEPNG".to_vec();
    let hhduc = build_matrix_hhduc("image/png", &png_bytes);
    let bank = Arc::new(TestBank::new(TestBankConfig::default().with_login_sca(
        LoginScaMode::ManualTan {
            expected_tan: "654321".into(),
            challenge_text: "Bitte photoTAN scannen".into(),
            hhduc: Some(hhduc.clone()),
            max_wrong_attempts: 3,
        },
    )));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "922", None).await;

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { challenge, resume } = step else {
        panic!("expected Step::NeedTan for manual TAN");
    };
    assert!(!challenge.decoupled);
    assert_eq!(
        challenge.challenge_text.as_deref(),
        Some("Bitte photoTAN scannen")
    );
    assert_eq!(
        challenge.media,
        Some(TanMedia::Image {
            mime_type: "image/png".into(),
            data: png_bytes,
        })
    );
    assert_eq!(challenge.raw_hhduc, Some(hhduc));
    assert!(challenge.rejected.is_none());

    // First attempt: wrong TAN -> 9941 retryable Step::NeedTan with rejected metadata
    let step2 = dialog
        .submit_tan(resume, &Tan::new("000000").unwrap())
        .await
        .unwrap();
    let Step::NeedTan {
        challenge: c2,
        resume: r2,
    } = step2
    else {
        panic!("expected retryable Step::NeedTan after 9941");
    };
    let rej = c2.rejected.as_ref().unwrap();
    assert_eq!(rej.code, "9941");
    assert_eq!(rej.attempts_left, Some(2));
    assert!(!dialog.is_ended());

    // Second attempt: correct TAN -> Step::Done
    let step3 = dialog
        .submit_tan(r2, &Tan::new("654321").unwrap())
        .await
        .unwrap();
    let Step::Done(done) = step3 else {
        panic!("expected Step::Done after valid TAN");
    };
    assert_eq!(done.value.accounts.len(), 1);
    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn open_manual_tan_with_flicker_code_and_fatal_9931_lock() {
    let bank = Arc::new(TestBank::new(TestBankConfig::default().with_login_sca(
        LoginScaMode::ManualTan {
            expected_tan: "999999".into(),
            challenge_text: "ChipTAN eingeben".into(),
            hhduc: Some(b"0F8105123456041234".to_vec()),
            max_wrong_attempts: 1,
        },
    )));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "922", None).await;

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { challenge, resume } = step else {
        panic!("expected Step::NeedTan");
    };
    assert_eq!(
        challenge.media,
        Some(TanMedia::Flicker("0F8105123456041234".into()))
    );

    // Exhausting attempts yields 9941 + 9931 + 9800 -> fatal Bank error & dialog ended
    let err = dialog
        .submit_tan(resume, &Tan::new("111111").unwrap())
        .await
        .unwrap_err();
    match err {
        FinTSError::Bank(bank_err) => {
            assert!(
                bank_err.category == ErrorCategory::WrongTan
                    || bank_err.category == ErrorCategory::AccountLocked
            );
        }
        other => panic!("expected Bank error, got {other:?}"),
    }
    assert!(dialog.is_ended());
    // Freezing an ended dialog is rejected
    assert!(matches!(dialog.freeze(), Err(FinTSError::InvalidState(_))));
}

#[tokio::test]
async fn open_decoupled_pushtan_polls_with_process_s_then_approves() {
    let bank = Arc::new(TestBank::new(TestBankConfig::default().with_login_sca(
        LoginScaMode::DecoupledPushTan {
            pending_polls: 2,
            challenge_text: "Bitte in der App bestätigen".into(),
        },
    )));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        Arc::clone(&clock),
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { challenge, resume } = step else {
        panic!("expected Step::NeedTan for 3955 decoupled");
    };
    assert!(challenge.decoupled);
    assert_eq!(challenge.polls_remaining, Some(30));
    assert_eq!(
        challenge.not_before,
        Some(Timestamp::from_second(1_700_000_005).unwrap())
    );
    assert_eq!(challenge.auto_polling_allowed, Some(true));

    // Poll 1 -> 3956 pending
    clock.advance(5);
    let Step::NeedTan {
        challenge: c1,
        resume: r1,
    } = dialog.poll(resume).await.unwrap()
    else {
        panic!("expected pending after poll 1");
    };
    assert_eq!(c1.polls_remaining, Some(29));
    assert_eq!(
        c1.not_before,
        Some(Timestamp::from_second(1_700_000_007).unwrap())
    );

    // Poll 2 -> 3956 pending
    clock.advance(2);
    let Step::NeedTan {
        challenge: c2,
        resume: r2,
    } = dialog.poll(r1).await.unwrap()
    else {
        panic!("expected pending after poll 2");
    };
    assert_eq!(c2.polls_remaining, Some(28));

    // Poll 3 -> 0020 approved!
    clock.advance(2);
    let Step::Done(done) = dialog.poll(r2).await.unwrap() else {
        panic!("expected Step::Done on poll 3");
    };
    assert_eq!(done.value.accounts.len(), 1);
    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());

    // Confirm polls used HKTAN:7 process S
    let poll_reqs: Vec<_> = bank
        .recorded_requests()
        .into_iter()
        .filter(|r| r.business_segments == vec!["HKTAN"])
        .collect();
    assert_eq!(poll_reqs.len(), 3);
    assert!(poll_reqs.iter().all(|r| r.hktan_process.as_deref() == Some("S")));
}

#[tokio::test]
async fn decoupled_poll_enforces_max_polls_before_sending() {
    let bank = Arc::new(TestBank::new(
        TestBankConfig::default()
            .with_decoupled_max_polls(2)
            .with_login_sca(LoginScaMode::DecoupledPushTan {
                pending_polls: 10,
                challenge_text: "App Freigabe".into(),
            }),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { resume, .. } = step else {
        panic!("expected Step::NeedTan");
    };

    let Step::NeedTan { resume: r1, .. } = dialog.poll(resume).await.unwrap() else {
        panic!("expected pending");
    };
    let Step::NeedTan {
        challenge: c2,
        resume: r2,
    } = dialog.poll(r1).await.unwrap()
    else {
        panic!("expected pending");
    };
    assert_eq!(c2.polls_remaining, Some(0));

    let count_before = bank.recorded_requests().len();
    let err = dialog.poll(r2).await.unwrap_err();
    assert!(matches!(err, FinTSError::DecoupledMaxPolls { max_polls: 2 }));
    // Must NOT have sent a wire request when max_polls was already reached!
    assert_eq!(bank.recorded_requests().len(), count_before);

    dialog.end().await.unwrap();
}

#[tokio::test]
async fn cancel_pending_tan_sends_hktan_cancel_or_reports_not_supported() {
    // 1. Cancel supported
    let bank = Arc::new(TestBank::new(
        TestBankConfig::default()
            .with_cancel_allowed(true)
            .with_login_sca(LoginScaMode::DecoupledPushTan {
                pending_polls: 5,
                challenge_text: "App".into(),
            }),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { resume, .. } = step else {
        panic!("expected Step::NeedTan");
    };
    assert_eq!(dialog.cancel(resume).await.unwrap(), CancelOutcome::Cancelled);
    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());

    // 2. Cancel not supported by bank HITANS
    let bank2 = Arc::new(TestBank::new(
        TestBankConfig::default()
            .with_cancel_allowed(false)
            .with_login_sca(LoginScaMode::DecoupledPushTan {
                pending_polls: 5,
                challenge_text: "App".into(),
            }),
    ));
    let clock2 = Arc::new(FakeClock::new(1_700_000_000));
    let client2 = make_client(
        Arc::clone(&bank2),
        "12030000",
        "https://testbank.invalid/fints",
        clock2,
    );
    let state2 = sync_and_select(&client2, &creds, "12030000", "921", Some("iPhone-Push")).await;
    let (mut dialog2, step2) = open(&client2, &creds, &state2).await.unwrap();
    let Step::NeedTan { resume: r2, .. } = step2 else {
        panic!("expected Step::NeedTan");
    };
    assert_eq!(
        dialog2.cancel(r2).await.unwrap(),
        CancelOutcome::NotSupportedByBank
    );
    dialog2.end().await.unwrap();
}

#[tokio::test]
async fn freeze_and_thaw_resumes_pending_open_across_client_boundary_and_rejects_mismatch() {
    let secret_pin = "S3cr3tPin99";
    let bank = Arc::new(TestBank::new(
        TestBankConfig::default()
            .with_expected_pin(secret_pin)
            .with_login_sca(LoginScaMode::DecoupledPushTan {
                pending_polls: 1,
                challenge_text: "Approve in app".into(),
            }),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client_a = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        Arc::clone(&clock),
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new(secret_pin).unwrap());
    let state = sync_and_select(&client_a, &creds, "12030000", "921", Some("iPhone-Push")).await;

    let (mut dialog_a, step) = open(&client_a, &creds, &state).await.unwrap();
    let Step::NeedTan { resume, .. } = step else {
        panic!("expected Step::NeedTan");
    };

    // Perform 1 pending poll in "process A" before freezing
    let Step::NeedTan { .. } = dialog_a.poll(resume).await.unwrap() else {
        panic!("expected pending");
    };

    let paused = dialog_a.freeze().unwrap();
    let json = paused.to_json().unwrap();
    // PausedDialog JSON must NEVER contain the PIN
    assert!(!json.contains(secret_pin));

    // Thaw rejects mismatched URL, BLZ, or user_id
    let wrong_url_client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://evil.invalid/fints",
        Arc::clone(&clock),
    );
    assert!(matches!(
        Dialog::thaw(
            PausedDialog::from_json(&json).unwrap(),
            &wrong_url_client,
            &creds
        ),
        Err(FinTSError::ThawMismatch(_))
    ));

    let wrong_blz_client = make_client(
        Arc::clone(&bank),
        "50010517",
        "https://testbank.invalid/fints",
        Arc::clone(&clock),
    );
    assert!(matches!(
        Dialog::thaw(
            PausedDialog::from_json(&json).unwrap(),
            &wrong_blz_client,
            &creds
        ),
        Err(FinTSError::ThawMismatch(_))
    ));

    let wrong_user_creds =
        Credentials::new(UserId::new("bob").unwrap(), Pin::new("12345").unwrap());
    assert!(matches!(
        Dialog::thaw(
            PausedDialog::from_json(&json).unwrap(),
            &client_a,
            &wrong_user_creds
        ),
        Err(FinTSError::ThawMismatch(_))
    ));

    // Thaw into a fresh BankClient ("process B") and complete the pending poll
    let client_b = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        clock,
    );
    let restored_paused = PausedDialog::from_json(&json).unwrap();
    let (mut dialog_b, pending_resume) = Dialog::thaw(restored_paused, &client_b, &creds).unwrap();
    let Some(PendingResume::Open(resume_b)) = pending_resume else {
        panic!("expected PendingResume::Open after thaw");
    };

    let Step::Done(opened) = dialog_b.poll(resume_b).await.unwrap() else {
        panic!("expected Step::Done on second poll after thaw");
    };
    assert_eq!(opened.value.accounts.len(), 1);
    dialog_b.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn fetch_tan_media_discovers_devices_without_medium_in_hktan_and_handles_missing_hitabs() {
    let bank = Arc::new(TestBank::new(TestBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://testbank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());
    let state = synchronise(&client, &creds, &initial).await.unwrap().value;

    let sf = SecurityFunction::new("921").unwrap();
    let completed = fetch_tan_media(&client, &creds, &state, &sf).await.unwrap();
    let (media, _next_state) = completed.value;
    assert_eq!(media.len(), 2);
    assert_eq!(media[0].name, "iPhone-Push");
    assert_eq!(media[0].mobile_masked.as_deref(), Some("+49****890"));
    assert_eq!(media[1].name, "photoTAN-Reader");
    assert!(bank.all_dialogs_ended());

    // Confirm HKTAN for HKTAB carried NO tan_medium_name (DE 11)
    let hktab_req = bank
        .recorded_requests()
        .into_iter()
        .find(|r| r.business_segments.iter().any(|s| s == "HKTAB"))
        .unwrap();
    assert_eq!(hktab_req.hktan_order_code.as_deref(), Some("HKTAB"));
    assert_eq!(hktab_req.hktan_medium, None);

    // When bank does not advertise HITABS in BPD, fetch_tan_media fails with VersionMismatch
    let no_hitabs_bank = Arc::new(TestBank::new(
        TestBankConfig::default().with_advertise_hitabs(false),
    ));
    let clock2 = Arc::new(FakeClock::new(1_700_000_000));
    let client2 = make_client(
        no_hitabs_bank,
        "12030000",
        "https://testbank.invalid/fints",
        clock2,
    );
    let state2 = synchronise(&client2, &creds, &initial).await.unwrap().value;
    let err = fetch_tan_media(&client2, &creds, &state2, &sf)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        FinTSError::VersionMismatch {
            order: OrderKind::TanMedia,
            ..
        }
    ));
}

#[tokio::test]
async fn open_applies_bank_profile_direct_pin_only_and_user_id_rule() {
    // 1. ING profile (50010517): DirectPinOnly ("999"), no HKTAN on HKIDN
    let ing_bank = Arc::new(TestBank::new(TestBankConfig::default().with_blz("50010517")));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let ing_client = make_client(
        Arc::clone(&ing_bank),
        "50010517",
        "https://ing.invalid/fints",
        Arc::clone(&clock),
    );
    let creds = Credentials::new(UserId::new("1234567890").unwrap(), Pin::new("12345").unwrap());
    let ing_state = sync_and_select(&ing_client, &creds, "50010517", "921", None).await;
    let (ing_dialog, step) = open(&ing_client, &creds, &ing_state).await.unwrap();
    assert!(matches!(step, Step::Done(_)));
    ing_dialog.end().await.unwrap();

    let ing_open_req = ing_bank
        .recorded_requests()
        .into_iter()
        .find(|r| r.business_segments == vec!["HKIDN", "HKVVB"])
        .unwrap();
    assert_eq!(ing_open_req.security_function, "999");

    // 2. Consorsbank profile (70120400): appends "001" to 9/10-digit user IDs
    let consors_bank = Arc::new(TestBank::new(TestBankConfig::default().with_blz("70120400")));
    let consors_client = make_client(
        Arc::clone(&consors_bank),
        "70120400",
        "https://consors.invalid/fints",
        clock,
    );
    let consors_state = sync_and_select(&consors_client, &creds, "70120400", "921", None).await;
    let (consors_dialog, step) = open(&consors_client, &creds, &consors_state).await.unwrap();
    assert!(matches!(step, Step::Done(_)));
    consors_dialog.end().await.unwrap();

    let consors_open_req = consors_bank
        .recorded_requests()
        .into_iter()
        .find(|r| r.business_segments == vec!["HKIDN", "HKVVB", "HKTAN"])
        .unwrap();
    assert_eq!(
        consors_open_req.hkidn_customer_id.as_deref(),
        Some("1234567890001")
    );
}
