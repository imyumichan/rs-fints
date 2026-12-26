//! End-to-end integration tests for Wave 2 (M2): TAN engine, `Step<T>`, `HKTAB`,
//! `Dialog` lifecycle, decoupled polling, `9941` retries, cancellation, and `freeze`/`thaw`.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use dummybank::{DummyBank, DummyBankConfig, LoginScaMode, build_matrix_hhduc};
use jiff::Timestamp;
use jiff::civil::DateTime;
use rs_fints::banks::{BankProfile, consorsbank, default_profile, ing};
use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{
    BankClient, BankConfig, Blz, BoxFuture, CancelOutcome, Clock, Credentials, Dialog,
    ErrorCategory, FinTSError, OrderKind, PausedDialog, PendingResume, Pin, ProductId,
    ProductVersion, SecurityFunction, SessionState, Step, Tan, TanMedia, TanOverride, Transport,
    TransportError, UserId, fetch_tan_media, open, synchronise,
};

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

fn make_client(bank: Arc<DummyBank>, blz: &str, url: &str, clock: Arc<FakeClock>) -> BankClient {
    make_client_with_profile(bank, blz, url, clock, None)
}

/// `None` leaves the profile unset so the implicit default path is exercised.
fn make_client_with_profile(
    bank: Arc<DummyBank>,
    blz: &str,
    url: &str,
    clock: Arc<FakeClock>,
    profile: Option<BankProfile>,
) -> BankClient {
    let cfg = BankConfig::new(Blz::new(blz).unwrap(), url).unwrap();
    let mut builder = BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        cfg,
    )
    .with_transport(bank)
    .with_clock(clock);
    if let Some(profile) = profile {
        builder = builder.with_profile(profile);
    }
    builder.build().unwrap()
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
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_login_sca(LoginScaMode::Exempt),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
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
    assert_eq!(final_state.system_id.as_str(), "DUMMYBANK-SYS-0001");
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
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default().with_login_sca(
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
        "https://dummybank.invalid/fints",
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
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default().with_login_sca(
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
        "https://dummybank.invalid/fints",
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
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default().with_login_sca(
        LoginScaMode::DecoupledPushTan {
            pending_polls: 2,
            challenge_text: "Bitte in der App bestätigen".into(),
        },
    )));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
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
    assert!(
        poll_reqs
            .iter()
            .all(|r| r.hktan_process.as_deref() == Some("S"))
    );
}

#[tokio::test]
async fn decoupled_poll_enforces_max_polls_before_sending() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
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
        "https://dummybank.invalid/fints",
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
    assert!(matches!(
        err,
        FinTSError::DecoupledMaxPolls { max_polls: 2 }
    ));
    // Must NOT have sent a wire request when max_polls was already reached!
    assert_eq!(bank.recorded_requests().len(), count_before);

    dialog.end().await.unwrap();
}

#[tokio::test]
async fn cancel_pending_tan_sends_hktan_cancel_or_reports_not_supported() {
    // 1. Cancel supported
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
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
        "https://dummybank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { resume, .. } = step else {
        panic!("expected Step::NeedTan");
    };
    assert_eq!(
        dialog.cancel(resume).await.unwrap(),
        CancelOutcome::Cancelled
    );
    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());

    // 2. Cancel not supported by bank HITANS
    let bank2 = Arc::new(DummyBank::new(
        DummyBankConfig::default()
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
        "https://dummybank.invalid/fints",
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
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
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
        "https://dummybank.invalid/fints",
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
        "https://dummybank.invalid/fints",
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
        "https://dummybank.invalid/fints",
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
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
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
    let no_hitabs_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_advertise_hitabs(false),
    ));
    let clock2 = Arc::new(FakeClock::new(1_700_000_000));
    let client2 = make_client(
        no_hitabs_bank,
        "12030000",
        "https://dummybank.invalid/fints",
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
async fn open_applies_opt_in_ing_and_consorsbank_presets() {
    // 1. ING preset: DirectPinOnly ("999"), no HKTAN on HKIDN
    let ing_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("50010517"),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let ing_client = make_client_with_profile(
        Arc::clone(&ing_bank),
        "50010517",
        "https://ing.invalid/fints",
        Arc::clone(&clock),
        Some(ing()),
    );
    let creds = Credentials::new(
        UserId::new("1234567890").unwrap(),
        Pin::new("12345").unwrap(),
    );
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

    // 2. Consorsbank preset: appends "001" to 9/10-digit user IDs
    let consors_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("70120400"),
    ));
    let consors_client = make_client_with_profile(
        Arc::clone(&consors_bank),
        "70120400",
        "https://consors.invalid/fints",
        clock,
        Some(consorsbank()),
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

#[tokio::test]
async fn open_uses_generic_profile_for_former_ing_and_consorsbank_blzs() {
    let creds = Credentials::new(
        UserId::new("1234567890").unwrap(),
        Pin::new("12345").unwrap(),
    );
    let clock = Arc::new(FakeClock::new(1_700_000_000));

    let ing_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("50010517"),
    ));
    let ing_client = make_client(
        Arc::clone(&ing_bank),
        "50010517",
        "https://ing.invalid/fints",
        Arc::clone(&clock),
    );
    let ing_state = sync_and_select(&ing_client, &creds, "50010517", "921", None).await;
    let (ing_dialog, step) = open(&ing_client, &creds, &ing_state).await.unwrap();
    assert!(matches!(step, Step::Done(_)));
    ing_dialog.end().await.unwrap();

    let ing_open_req = ing_bank
        .recorded_requests()
        .into_iter()
        .find(|r| {
            r.business_segments.iter().any(|s| s == "HKIDN")
                && !r.business_segments.iter().any(|s| s == "HKSYN")
        })
        .unwrap();
    assert_eq!(
        ing_open_req.business_segments,
        vec!["HKIDN", "HKVVB", "HKTAN"]
    );
    assert_eq!(ing_open_req.security_function, "921");

    let consors_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("70120400"),
    ));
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
        Some("1234567890")
    );
}

#[derive(Debug, Clone)]
struct WireCapture {
    hktan_version: Option<u16>,
    hkvvb_versions: Option<(String, String)>,
}

struct InspectingTransport<F> {
    inner: Arc<DummyBank>,
    captures: Arc<Mutex<Vec<WireCapture>>>,
    rewrite_response: F,
}

impl<F> Transport for InspectingTransport<F>
where
    F: Fn(Vec<u8>) -> Vec<u8> + Send + Sync,
{
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let req = fints_message.to_vec();
        let outer = tokenize(&req).unwrap();
        let mut hktan_version = None;
        let mut hkvvb_versions = None;
        if let Some(hnvsd) = outer.iter().find(|s| s.code == "HNVSD")
            && let Some(Element::Binary(inner_bytes)) = hnvsd.element(0)
        {
            let inner = tokenize(inner_bytes).unwrap();
            if let Some(hktan) = inner.iter().find(|s| s.code == "HKTAN") {
                hktan_version = Some(hktan.version);
            }
            if let Some(hkvvb) = inner.iter().find(|s| s.code == "HKVVB") {
                let bpd = hkvvb
                    .element(0)
                    .and_then(Element::as_text)
                    .unwrap_or("")
                    .to_owned();
                let upd = hkvvb
                    .element(1)
                    .and_then(Element::as_text)
                    .unwrap_or("")
                    .to_owned();
                hkvvb_versions = Some((bpd, upd));
            }
        }
        self.captures.lock().unwrap().push(WireCapture {
            hktan_version,
            hkvvb_versions,
        });

        Box::pin(async move {
            let resp = self.inner.exchange(url, &req).await?;
            Ok((self.rewrite_response)(resp))
        })
    }
}

fn build_mixed_hitans_segments() -> Vec<RawSegment> {
    // HITANS:5 (stride 22) advertising method 901 only
    let hitans_5 = RawSegment::new(
        "HITANS",
        0,
        5,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(vec![
                Element::text("N"),
                Element::text("N"),
                Element::text("0"),
                // Method 901 (22 fields)
                Element::text("901"),
                Element::text("2"),
                Element::text("iTAN"),
                Element::Empty,
                Element::Empty,
                Element::text("Legacy v5 TAN"),
                Element::text("6"),
                Element::text("1"),
                Element::text("TAN"),
                Element::text("6"),
                Element::text("1"),
                Element::text("N"),
                Element::text("0"),
                Element::text("N"),
                Element::text("N"),
                Element::text("0"),
                Element::text("0"),
                Element::text("N"),
                Element::text("N"),
                Element::text("00"),
                Element::text("0"),
                Element::text("0"),
            ]),
        ],
    );

    // HITANS:6 (stride 21) advertising method 902 only
    let hitans_6 = RawSegment::new(
        "HITANS",
        0,
        6,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(vec![
                Element::text("N"),
                Element::text("N"),
                Element::text("0"),
                // Method 902 (21 fields)
                Element::text("902"),
                Element::text("2"),
                Element::text("chipTAN"),
                Element::text("HHD"),
                Element::text("1.4"),
                Element::text("chipTAN v6"),
                Element::text("6"),
                Element::text("1"),
                Element::text("TAN"),
                Element::text("6"),
                Element::text("N"),
                Element::text("0"),
                Element::text("J"),
                Element::text("N"),
                Element::text("N"),
                Element::text("N"),
                Element::text("N"),
                Element::text("00"),
                Element::text("0"),
                Element::text("J"),
                Element::text("0"),
            ]),
        ],
    );

    // HITANS:7 (stride 26) advertising method 903 only
    let hitans_7 = RawSegment::new(
        "HITANS",
        0,
        7,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(vec![
                Element::text("N"),
                Element::text("N"),
                Element::text("0"),
                // Method 903 (26 fields)
                Element::text("903"),
                Element::text("2"),
                Element::text("pushTAN"),
                Element::text("Decoupled"),
                Element::text("1.0"),
                Element::text("Decoupled v7"),
                Element::text("6"),
                Element::text("1"),
                Element::text("TAN"),
                Element::text("6"),
                Element::text("N"),
                Element::text("0"),
                Element::text("J"),
                Element::text("N"),
                Element::text("N"),
                Element::text("N"),
                Element::text("N"),
                Element::text("00"),
                Element::text("0"),
                Element::text("N"),
                Element::text("5"),
                Element::text("30"),
                Element::text("5"),
                Element::text("2"),
                Element::text("J"),
                Element::text("J"),
            ]),
        ],
    );

    vec![hitans_5, hitans_6, hitans_7]
}

fn replace_bpd_hitans(raw: Vec<u8>) -> Vec<u8> {
    let mut outer = tokenize(&raw).unwrap();
    let mut last_inner_num = 2u16;
    for seg in &mut outer {
        if seg.code == "HNVSD"
            && let Some(Element::Binary(inner_bytes)) = seg.elements.get_mut(0)
        {
            let mut inner = tokenize(inner_bytes).unwrap();
            if inner.iter().any(|s| s.code == "HIBPA") {
                inner.retain(|s| s.code != "HITANS");
                if let Some(pos) = inner.iter().position(|s| s.code == "HIPINS") {
                    for (offset, seg) in build_mixed_hitans_segments().into_iter().enumerate() {
                        inner.insert(pos + 1 + offset, seg);
                    }
                }
                for (i, seg) in inner.iter_mut().enumerate() {
                    seg.number = u16::try_from(i + 2).unwrap();
                }
            }
            last_inner_num = inner.last().map_or(2, |s| s.number);
            *inner_bytes = serialize(&inner).unwrap();
        }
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

#[tokio::test]
async fn mixed_hitans_v5_v6_v7_negotiates_per_method_hktan_version() {
    let cfg = DummyBankConfig {
        allowed_security_functions: vec!["901".into(), "902".into(), "903".into()],
        ..Default::default()
    };
    let bank = Arc::new(DummyBank::new(cfg));
    let captures = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank),
        captures: Arc::clone(&captures),
        rewrite_response: replace_bpd_hitans,
    });

    let bank_cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
    )
    .unwrap();
    let client = BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        bank_cfg,
    )
    .with_transport(transport)
    .with_clock(Arc::new(FakeClock::new(1_700_000_000)))
    .build()
    .unwrap();

    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let initial = SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());
    let synced = synchronise(&client, &creds, &initial).await.unwrap().value;

    let bpd = synced.bpd().unwrap().unwrap();
    assert_eq!(bpd.hitans_versions, vec![5, 6, 7]);

    // 1. Selecting 902 (HITANS:6 only) must negotiate HKTAN:6, NOT HKTAN:7!
    captures.lock().unwrap().clear();
    let mut state_902 = synced.clone();
    state_902.tan_method = Some(SecurityFunction::new("902").unwrap());
    let (dlg_902, step_902) = open(&client, &creds, &state_902).await.unwrap();
    assert!(matches!(step_902, Step::Done(_)));
    assert_eq!(captures.lock().unwrap()[0].hktan_version, Some(6));
    dlg_902.end().await.unwrap();

    // 2. Selecting 903 (HITANS:7 only) must negotiate HKTAN:7.
    captures.lock().unwrap().clear();
    let mut state_903 = synced.clone();
    state_903.tan_method = Some(SecurityFunction::new("903").unwrap());
    let (dlg_903, step_903) = open(&client, &creds, &state_903).await.unwrap();
    assert!(matches!(step_903, Step::Done(_)));
    assert_eq!(captures.lock().unwrap()[0].hktan_version, Some(7));
    dlg_903.end().await.unwrap();

    // 3. Selecting 901 (HITANS:5 only) must fail with VersionMismatch before sending on the wire.
    captures.lock().unwrap().clear();
    let mut state_901 = synced.clone();
    state_901.tan_method = Some(SecurityFunction::new("901").unwrap());
    let err = open(&client, &creds, &state_901).await.unwrap_err();
    assert!(matches!(
        err,
        FinTSError::VersionMismatch {
            order: OrderKind::Tan,
            ref offered,
            ref implemented,
        } if offered == &[5] && implemented == &[6, 7]
    ));
    assert!(captures.lock().unwrap().is_empty());
}

#[tokio::test]
async fn synchronise_sends_zero_hkvvb_versions_when_wire_caches_are_none() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let captures = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank),
        captures: Arc::clone(&captures),
        rewrite_response: |resp| resp,
    });

    let bank_cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
    )
    .unwrap();
    let client = BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        bank_cfg,
    )
    .with_transport(transport)
    .with_clock(Arc::new(FakeClock::new(1_700_000_000)))
    .build()
    .unwrap();

    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    // 1. Both bpd_wire and upd_wire are None even though versions > 0 -> HKVVB must send (0, 0).
    let mut stale = SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());
    stale.bpd_version = 24;
    stale.upd_version = 7;
    stale.bpd_wire = None;
    stale.upd_wire = None;

    let synced = synchronise(&client, &creds, &stale).await.unwrap().value;
    assert_eq!(
        captures.lock().unwrap()[0].hkvvb_versions,
        Some(("0".to_owned(), "0".to_owned()))
    );
    assert!(synced.bpd_wire.is_some());
    assert!(synced.upd_wire.is_some());

    // 2. bpd_wire present (v24), upd_wire None (v7) -> HKVVB must send (24, 0).
    captures.lock().unwrap().clear();
    let mut half_cached = synced.clone();
    half_cached.upd_wire = None;
    let resynced = synchronise(&client, &creds, &half_cached)
        .await
        .unwrap()
        .value;
    assert_eq!(
        captures.lock().unwrap()[0].hkvvb_versions,
        Some(("24".to_owned(), "0".to_owned()))
    );
    assert!(resynced.upd_wire.is_some());
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn open_returns_no_bpd_for_two_step_tan_without_cached_bpd_but_allows_pin_only() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_login_sca(LoginScaMode::Exempt),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    // 1. Two-step TAN method without cached BPD fails with NoBpd before any network exchange.
    let mut unsynced_two_step =
        SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());
    unsynced_two_step.tan_method = Some(SecurityFunction::new("921").unwrap());

    let err = open(&client, &creds, &unsynced_two_step).await.unwrap_err();
    assert!(matches!(err, FinTSError::NoBpd));
    assert!(bank.recorded_requests().is_empty());

    // 2. PIN-only (999 / default None) without cached BPD succeeds.
    let unsynced_pin_only = SessionState::new(Blz::new("12030000").unwrap(), creds.user_id.clone());
    let (pin_dialog, pin_step) = open(&client, &creds, &unsynced_pin_only).await.unwrap();
    assert!(matches!(pin_step, Step::Done(_)));
    pin_dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());

    // 3. DirectPinOnly profile (e.g. opt-in `ing` preset) without cached BPD also succeeds,
    //    even if `state.tan_method` holds a two-step code.
    let ing_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_login_sca(LoginScaMode::Exempt),
    ));
    let ing_client = make_client_with_profile(
        Arc::clone(&ing_bank),
        "50010517",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
        Some(ing()),
    );
    let mut ing_state = SessionState::new(Blz::new("50010517").unwrap(), creds.user_id.clone());
    ing_state.tan_method = Some(SecurityFunction::new("921").unwrap());
    let (ing_dialog, ing_step) = open(&ing_client, &creds, &ing_state).await.unwrap();
    assert!(matches!(ing_step, Step::Done(_)));
    ing_dialog.end().await.unwrap();
    assert!(ing_bank.all_dialogs_ended());

    // 4. Explicit HKIDN TanOverride::Never suppresses HKTAN and succeeds without cached BPD.
    let no_hkidn_tan_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_login_sca(LoginScaMode::Exempt),
    ));
    let no_hkidn_tan_profile = BankProfile {
        id: "no-hkidn-tan",
        tan_overrides: &[("HKIDN", TanOverride::Never)],
        ..default_profile()
    };
    let no_hkidn_tan_client = make_client_with_profile(
        Arc::clone(&no_hkidn_tan_bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
        Some(no_hkidn_tan_profile),
    );
    let (override_dialog, override_step) = open(&no_hkidn_tan_client, &creds, &unsynced_two_step)
        .await
        .unwrap();
    assert!(matches!(override_step, Step::Done(_)));
    override_dialog.end().await.unwrap();
    assert!(no_hkidn_tan_bank.all_dialogs_ended());
}

fn rewrite_response_inner_segments(
    raw: Vec<u8>,
    mut edit: impl FnMut(&mut Vec<RawSegment>),
) -> Vec<u8> {
    let mut outer = tokenize(&raw).unwrap();
    let mut last_inner_num = 2u16;
    for seg in &mut outer {
        if seg.code == "HNVSD"
            && let Some(Element::Binary(inner_bytes)) = seg.elements.get_mut(0)
        {
            let mut inner = tokenize(inner_bytes).unwrap();
            edit(&mut inner);
            last_inner_num = inner.last().map_or(2, |s| s.number);
            *inner_bytes = serialize(&inner).unwrap();
        }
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

#[tokio::test]
async fn freeze_sets_advisory_hibpa_expires_at_ignoring_tan_valid_until_and_thaw_does_not_enforce_expiry()
 {
    // Given: HIBPA advertises min_timeout=60s and max_timeout=600s, while the HITAN challenge
    // advertises an earlier valid_until (+20s from t=1_700_000_000, i.e., 2023-11-14T22:13:40).
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default().with_login_sca(
        LoginScaMode::ManualTan {
            expected_tan: "654321".into(),
            challenge_text: "Enter TAN".into(),
            hhduc: None,
            max_wrong_attempts: 2,
        },
    )));
    let captures = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank),
        captures,
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                for seg in inner.iter_mut() {
                    if seg.code == "HITAN" && seg.elements.len() >= 3 {
                        while seg.elements.len() < 6 {
                            seg.elements.push(Element::Empty);
                        }
                        // DE 6: valid_until = 2023-11-14 22:13:40 (+20s after t=1_700_000_000)
                        seg.elements[5] = Element::group(vec![
                            Element::text("20231114"),
                            Element::text("221340"),
                        ]);
                    }
                }
            })
        },
    });

    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let bank_cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
    )
    .unwrap();
    let client_clock: Arc<dyn Clock> = clock.clone();
    let client = BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        bank_cfg,
    )
    .with_transport(transport)
    .with_clock(client_clock)
    .build()
    .unwrap();

    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "922", None).await;

    // When: opening pauses on NeedTan and the caller freezes the dialog.
    let (dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::NeedTan { challenge, .. } = step else {
        panic!("expected Step::NeedTan");
    };
    let expected_valid_until = Some(DateTime::constant(2023, 11, 14, 22, 13, 40, 0));
    assert_eq!(challenge.valid_until, expected_valid_until);

    let paused = dialog.freeze().unwrap();

    // Then: expires_at is derived strictly from HIBPA min_timeout (+60s), ignoring valid_until (+20s),
    // while callers can still inspect valid_until on paused.pending_job.
    assert_eq!(
        paused.last_activity_at,
        Timestamp::from_second(1_700_000_000).unwrap()
    );
    assert_eq!(
        paused.expires_at,
        Some(Timestamp::from_second(1_700_000_060).unwrap())
    );
    assert_eq!(
        paused
            .pending_job
            .as_ref()
            .and_then(|j| j.challenge().valid_until),
        expected_valid_until
    );

    // And: Dialog::thaw does not enforce expires_at even after the clock moves well past expiry.
    clock.advance(3_600);
    let (mut thawed, pending) = Dialog::thaw(paused, &client, &creds).unwrap();
    let Some(PendingResume::Open(resume)) = pending else {
        panic!("expected PendingResume::Open after thaw");
    };
    let Step::Done(_) = thawed
        .submit_tan(resume, &Tan::new("654321").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done after submitting TAN");
    };
    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn freeze_falls_back_to_hibpa_max_timeout_when_min_timeout_is_absent() {
    // Given: HIBPA omits min_timeout (DE 8) and advertises only max_timeout=600s (DE 9).
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_login_sca(LoginScaMode::Exempt),
    ));
    let captures = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank),
        captures,
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                for seg in inner.iter_mut() {
                    if seg.code == "HIBPA" && seg.elements.len() >= 9 {
                        seg.elements[7] = Element::Empty;
                    }
                }
            })
        },
    });

    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let bank_cfg = BankConfig::new(
        Blz::new("12030000").unwrap(),
        "https://dummybank.invalid/fints",
    )
    .unwrap();
    let client = BankClient::builder(
        ProductId::new("TESTPRODUCT1").unwrap(),
        ProductVersion::new("0.1").unwrap(),
        bank_cfg,
    )
    .with_transport(transport)
    .with_clock(clock)
    .build()
    .unwrap();

    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;

    // When: an open dialog is frozen.
    let (dialog, step) = open(&client, &creds, &state).await.unwrap();
    assert!(matches!(step, Step::Done(_)));
    let paused = dialog.freeze().unwrap();

    // Then: expires_at falls back to HIBPA max_timeout (+600s).
    assert_eq!(
        paused.expires_at,
        Some(Timestamp::from_second(1_700_000_600).unwrap())
    );

    let (thawed, pending) = Dialog::thaw(paused, &client, &creds).unwrap();
    assert!(pending.is_none());
    thawed.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}
