//! End-to-end integration tests for Wave 2 (M2): TAN engine, `Step<T>`, `HKTAB`,
//! `Dialog` lifecycle, decoupled polling, `9941` retries, cancellation, and `freeze`/`thaw`.
#![cfg(feature = "tooling")]

use std::collections::VecDeque;
use std::str::FromStr;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use dummybank::{
    DummyBank, DummyBankConfig, LoginScaMode, TestAccountFixture, TestSepaAccountFixture,
    build_matrix_hhduc,
};
use jiff::Timestamp;
use jiff::civil::DateTime;
use rs_fints::banks::{BankProfile, consorsbank, default_profile, ing};
use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{
    BankClient, BankConfig, Blz, BoxFuture, CancelOutcome, Clock, Credentials, DateRange, Dialog,
    ErrorCategory, FetchOptions, FinTSError, OrderKind, PAUSED_DIALOG_FORMAT, PausedDialog,
    PendingJobState, PendingResume, PendingTanMeta, Pin, ProductId, ProductVersion,
    SESSION_STATE_FORMAT, SecurityFunction, SessionState, Step, Tan, TanChallenge, TanMedia,
    TanOverride, TaskReference, Transport, TransportError, TransportErrorKind, UserId,
    fetch_tan_media, open, synchronise,
};
use rust_decimal::Decimal;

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
async fn consorsbank_freeze_and_thaw_normalizes_user_id_and_rejects_mismatch() {
    // Given: a Consorsbank client (UserIdRule::Append001If9Or10Digits) and two equivalent
    // user IDs ("123456789" <-> "123456789001") plus a distinct third user ID ("987654321").
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_blz("70120400")
            .with_login_sca(LoginScaMode::Exempt),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client_with_profile(
        Arc::clone(&bank),
        "70120400",
        "https://consors.invalid/fints",
        clock,
        Some(consorsbank()),
    );
    let creds_short = Credentials::new(
        UserId::new("123456789").unwrap(),
        Pin::new("12345").unwrap(),
    );
    let creds_long = Credentials::new(
        UserId::new("123456789001").unwrap(),
        Pin::new("12345").unwrap(),
    );
    let creds_other = Credentials::new(
        UserId::new("987654321").unwrap(),
        Pin::new("12345").unwrap(),
    );

    // When / Then (1): freeze with 9-digit user ID, reject unrelated user ID, and thaw with "001"-suffixed ID.
    let state_short = sync_and_select(&client, &creds_short, "70120400", "921", None).await;
    let (dlg_short, step_short) = open(&client, &creds_short, &state_short).await.unwrap();
    assert!(matches!(step_short, Step::Done(_)));
    let paused_short = dlg_short.freeze().unwrap();

    assert!(matches!(
        Dialog::thaw(paused_short.clone(), &client, &creds_other),
        Err(FinTSError::ThawMismatch(_))
    ));

    let (thawed_long, pending_long) = Dialog::thaw(paused_short, &client, &creds_long).unwrap();
    assert!(pending_long.is_none());
    thawed_long.end().await.unwrap();

    // When / Then (2): freeze with "001"-suffixed user ID, reject unrelated user ID, and thaw with 9-digit ID.
    let state_long = sync_and_select(&client, &creds_long, "70120400", "921", None).await;
    let (dlg_long, step_long) = open(&client, &creds_long, &state_long).await.unwrap();
    assert!(matches!(step_long, Step::Done(_)));
    let paused_long = dlg_long.freeze().unwrap();

    assert!(matches!(
        Dialog::thaw(paused_long.clone(), &client, &creds_other),
        Err(FinTSError::ThawMismatch(_))
    ));

    let (thawed_short, pending_short) = Dialog::thaw(paused_long, &client, &creds_short).unwrap();
    assert!(pending_short.is_none());
    thawed_short.end().await.unwrap();

    assert!(bank.all_dialogs_ended());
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

fn build_mock_response(
    dialog_id: &str,
    message_number: u32,
    inner_segments: &[RawSegment],
) -> Vec<u8> {
    let inner_bytes = serialize(inner_segments).unwrap();
    let last_inner_num = inner_segments.last().map_or(2, |s| s.number);
    let hnhbs_num = last_inner_num + 1;
    let msg_num_str = message_number.to_string();

    let outer = vec![
        RawSegment::new(
            "HNHBK",
            1,
            3,
            vec![
                Element::text("000000000000"),
                Element::text("300"),
                Element::text(dialog_id),
                Element::text(msg_num_str.as_str()),
            ],
        ),
        RawSegment::new("HNVSD", 999, 1, vec![Element::binary(inner_bytes)]),
        RawSegment::new("HNHBS", hnhbs_num, 1, vec![Element::text(msg_num_str)]),
    ];

    let mut raw = serialize(&outer).unwrap();
    let len_str = format!("{:012}", raw.len());
    raw[10..22].copy_from_slice(len_str.as_bytes());
    raw
}

struct ScriptedTransport {
    responses: Mutex<VecDeque<Vec<u8>>>,
    requests: Arc<Mutex<Vec<Vec<RawSegment>>>>,
}

impl ScriptedTransport {
    fn new(responses: Vec<Vec<u8>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Transport for ScriptedTransport {
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let outer = tokenize(fints_message).unwrap();
        let inner = outer
            .iter()
            .find(|s| s.code == "HNVSD")
            .and_then(|s| s.element(0))
            .and_then(|e| match e {
                Element::Binary(b) => Some(tokenize(b).unwrap()),
                _ => None,
            })
            .unwrap_or_default();
        self.requests.lock().unwrap().push(inner);

        let next = self.responses.lock().unwrap().pop_front();
        Box::pin(async move {
            next.ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "scripted transport exhausted responses",
                )
            })
        })
    }
}

fn make_client_with_any_transport(
    transport: Arc<dyn Transport>,
    clock: Arc<FakeClock>,
) -> BankClient {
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

fn sample_pending_tan_meta(
    task_ref: &str,
    hktan_version: u16,
    decoupled: bool,
    cancel_allowed: bool,
) -> PendingTanMeta {
    let tr = TaskReference::new(task_ref).unwrap();
    PendingTanMeta {
        task_reference: tr.clone(),
        challenge: TanChallenge {
            task_reference: tr,
            challenge_text: Some("Approve order".into()),
            challenge_markup: false,
            media: None,
            raw_hhduc: None,
            decoupled,
            not_before: None,
            auto_polling_allowed: Some(decoupled),
            valid_until: None,
            polls_remaining: if decoupled { Some(5) } else { None },
            rejected: None,
        },
        polls_used: 0,
        max_polls: if decoupled { Some(5) } else { None },
        wait_before_next_poll: if decoupled { Some(2) } else { None },
        hktan_version,
        cancel_allowed,
    }
}

fn hirmg_code(code: &str, text: &str) -> RawSegment {
    RawSegment::new(
        "HIRMG",
        2,
        2,
        vec![Element::group(vec![
            Element::text(code),
            Element::Empty,
            Element::text(text),
        ])],
    )
}

fn hirms_code(num: u16, code: &str, text: &str) -> RawSegment {
    RawSegment::new(
        "HIRMS",
        num,
        2,
        vec![Element::group(vec![
            Element::text(code),
            Element::Empty,
            Element::text(text),
        ])],
    )
    .with_reference(3)
}

#[tokio::test]
async fn resumable_balance_and_sepa_accounts_complete_after_tan_and_freeze_thaw() {
    // 1. AccountBalance TAN completion via freeze/thaw + submit_tan (and poll).
    let cfg = DummyBankConfig::default()
        .with_hipins_tan_required("HKSAL", true)
        .with_hksal_tan(LoginScaMode::ManualTan {
            expected_tan: "246810".into(),
            challenge_text: "Approve balance query".into(),
            hhduc: None,
            max_wrong_attempts: 2,
        })
        .with_hipins_tan_required("HKSPA", true)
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
        ]);
    let mut cfg = cfg;
    cfg.hkspa_require_tan = Some(LoginScaMode::ManualTan {
        expected_tan: "135791".into(),
        challenge_text: "Approve SEPA account fetch".into(),
        hhduc: None,
        max_wrong_attempts: 2,
    });

    let bank = Arc::new(DummyBank::new(cfg));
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
    assert!(matches!(step, Step::Done(_)));
    let acct = dialog.accounts()[0].clone();

    // Balance triggers TAN -> freeze -> thaw -> PendingResume::Balance -> submit_tan -> Step::Done
    let Step::NeedTan { challenge, .. } = dialog.balance(&acct).await.unwrap() else {
        panic!("expected Step::NeedTan on HKSAL");
    };
    assert_eq!(
        challenge.challenge_text.as_deref(),
        Some("Approve balance query")
    );
    let paused_bal = dialog.freeze().unwrap();
    let (mut dialog, pending) = Dialog::thaw(paused_bal, &client, &creds).unwrap();
    let Some(PendingResume::Balance(bal_resume)) = pending else {
        panic!("expected PendingResume::Balance after thaw");
    };
    let Step::Done(bal_done) = dialog
        .submit_tan(bal_resume, &Tan::new("246810").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done for balance after submit_tan");
    };
    assert_eq!(
        bal_done.value.booked.money.amount,
        Decimal::from_str("1500.25").unwrap()
    );

    // SEPA accounts triggers TAN -> freeze -> thaw -> PendingResume::SepaAccounts -> submit_tan -> Step::Done
    let Step::NeedTan { challenge, .. } = dialog.fetch_sepa_accounts().await.unwrap() else {
        panic!("expected Step::NeedTan on HKSPA");
    };
    assert_eq!(
        challenge.challenge_text.as_deref(),
        Some("Approve SEPA account fetch")
    );
    let paused_sepa = dialog.freeze().unwrap();
    let (mut dialog, pending) = Dialog::thaw(paused_sepa, &client, &creds).unwrap();
    let Some(PendingResume::SepaAccounts(sepa_resume)) = pending else {
        panic!("expected PendingResume::SepaAccounts after thaw");
    };
    let Step::Done(sepa_done) = dialog
        .submit_tan(sepa_resume, &Tan::new("135791").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done for SEPA accounts after submit_tan");
    };
    assert_eq!(sepa_done.value.len(), 2);
    assert_eq!(
        dialog.accounts()[0].bic.as_ref().map(|b| b.as_str()),
        Some("BYLADEM1001")
    );

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());

    // 2. AccountBalance decoupled poll completion
    let bank_dec = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_hipins_tan_required("HKSAL", true)
            .with_hksal_tan(LoginScaMode::DecoupledPushTan {
                pending_polls: 0,
                challenge_text: "Approve balance in app".into(),
            }),
    ));
    let clock_dec = Arc::new(FakeClock::new(1_700_000_000));
    let client_dec = make_client(
        Arc::clone(&bank_dec),
        "12030000",
        "https://dummybank.invalid/fints",
        clock_dec,
    );
    let state_dec =
        sync_and_select(&client_dec, &creds, "12030000", "921", Some("iPhone-Push")).await;
    let (mut dlg_dec, step_dec) = open(&client_dec, &creds, &state_dec).await.unwrap();
    assert!(matches!(step_dec, Step::Done(_)));
    let acct_dec = dlg_dec.accounts()[0].clone();
    let Step::NeedTan { resume: r_dec, .. } = dlg_dec.balance(&acct_dec).await.unwrap() else {
        panic!("expected Step::NeedTan for decoupled balance");
    };
    let Step::Done(bal_dec) = dlg_dec.poll(r_dec).await.unwrap() else {
        panic!("expected Step::Done on decoupled balance poll");
    };
    assert_eq!(
        bal_dec.value.booked.money.amount,
        Decimal::from_str("1500.25").unwrap()
    );
    dlg_dec.end().await.unwrap();
    assert!(bank_dec.all_dialogs_ended());
}

#[tokio::test]
async fn resumable_tan_media_completes_with_hitab_3010_empty_or_missing_hitab_error() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let base_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let sync_client = make_client(
        Arc::clone(&base_bank),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let state = sync_and_select(&sync_client, &creds, "12030000", "921", None).await;
    let (open_dlg, _) = open(&sync_client, &creds, &state).await.unwrap();
    let base_paused = open_dlg.freeze().unwrap();

    // Case A: HITAB present -> returns decoded Vec<TanMedium> via submit_tan
    let mut paused_hitab = base_paused.clone();
    paused_hitab.pending_job = Some(PendingJobState::TanMedia {
        tan: sample_pending_tan_meta("TANMEDIA-REF-1", 7, false, true),
        hktab_version: 5,
    });
    let hitab_seg = RawSegment::new(
        "HITAB",
        4,
        5,
        vec![
            Element::text("0"),
            Element::group(vec![
                Element::text("M"),
                Element::text("1"),
                Element::text("921"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::text("ThawedPhone"),
                Element::text("+49****111"),
            ]),
        ],
    );
    let resp_a = build_mock_response(
        &paused_hitab.dialog_id,
        paused_hitab.next_message_number,
        &[
            hirmg_code("0010", "Nachricht entgegengenommen."),
            hirms_code(3, "0020", "Auftrag ausgeführt."),
            hitab_seg,
        ],
    );
    let client_a = make_client_with_any_transport(
        Arc::new(ScriptedTransport::new(vec![resp_a])),
        Arc::clone(&clock),
    );
    let (mut dlg_a, pending_a) = Dialog::thaw(paused_hitab, &client_a, &creds).unwrap();
    let Some(PendingResume::TanMedia(resume_a)) = pending_a else {
        panic!("expected PendingResume::TanMedia");
    };
    let Step::Done(done_a) = dlg_a
        .submit_tan(resume_a, &Tan::new("123456").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done with HITAB media");
    };
    assert_eq!(done_a.value.len(), 1);
    assert_eq!(done_a.value[0].name, "ThawedPhone");
    assert_eq!(done_a.value[0].mobile_masked.as_deref(), Some("+49****111"));

    // Case B: Missing HITAB with 3010 -> empty Vec<TanMedium> via poll
    let mut paused_3010 = base_paused.clone();
    paused_3010.pending_job = Some(PendingJobState::TanMedia {
        tan: sample_pending_tan_meta("TANMEDIA-REF-2", 7, true, true),
        hktab_version: 5,
    });
    let resp_b = build_mock_response(
        &paused_3010.dialog_id,
        paused_3010.next_message_number,
        &[
            hirmg_code("0010", "Nachricht entgegengenommen."),
            hirms_code(3, "3010", "Keine TAN-Medien vorhanden."),
        ],
    );
    let client_b = make_client_with_any_transport(
        Arc::new(ScriptedTransport::new(vec![resp_b])),
        Arc::clone(&clock),
    );
    let (mut dlg_b, pending_b) = Dialog::thaw(paused_3010, &client_b, &creds).unwrap();
    let Some(PendingResume::TanMedia(resume_b)) = pending_b else {
        panic!("expected PendingResume::TanMedia");
    };
    let Step::Done(done_b) = dlg_b.poll(resume_b).await.unwrap() else {
        panic!("expected Step::Done with empty media on 3010");
    };
    assert!(done_b.value.is_empty());

    // Case C: Missing HITAB and no 3010 -> InvalidResponse
    let mut paused_missing = base_paused;
    paused_missing.pending_job = Some(PendingJobState::TanMedia {
        tan: sample_pending_tan_meta("TANMEDIA-REF-3", 7, false, true),
        hktab_version: 5,
    });
    let resp_c = build_mock_response(
        &paused_missing.dialog_id,
        paused_missing.next_message_number,
        &[
            hirmg_code("0010", "Nachricht entgegengenommen."),
            hirms_code(3, "0020", "Auftrag ausgeführt."),
        ],
    );
    let client_c =
        make_client_with_any_transport(Arc::new(ScriptedTransport::new(vec![resp_c])), clock);
    let (mut dlg_c, pending_c) = Dialog::thaw(paused_missing, &client_c, &creds).unwrap();
    let Some(PendingResume::TanMedia(resume_c)) = pending_c else {
        panic!("expected PendingResume::TanMedia");
    };
    let err = dlg_c
        .submit_tan(resume_c, &Tan::new("123456").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidResponse(ref m) if m.contains("HITAB")));
}

#[tokio::test]
async fn submit_tan_handles_chained_tan_challenge_and_clears_pending_job_on_bank_error() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let base_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let sync_client = make_client(
        Arc::clone(&base_bank),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let state = sync_and_select(&sync_client, &creds, "12030000", "922", None).await;
    let (open_dlg, _) = open(&sync_client, &creds, &state).await.unwrap();
    let base_paused = open_dlg.freeze().unwrap();

    // 1. Chained TAN challenge during submit_tan: bank replies with 0030 + HITAN(new task_reference)
    let mut paused_chain = base_paused.clone();
    paused_chain.pending_job = Some(PendingJobState::Open {
        tan: sample_pending_tan_meta("INITIAL-REF-1", 7, false, true),
    });
    let chained_hitan = RawSegment::new(
        "HITAN",
        4,
        7,
        vec![
            Element::text("2"),
            Element::Empty,
            Element::text("CHAINED-REF-2"),
            Element::text("Second factor required"),
        ],
    )
    .with_reference(3);
    let resp_chain = build_mock_response(
        &paused_chain.dialog_id,
        paused_chain.next_message_number,
        &[
            hirmg_code("0010", "Nachricht entgegengenommen."),
            hirms_code(
                3,
                "0030",
                "Auftrag empfangen - bitte zweiten Faktor bestätigen.",
            ),
            chained_hitan,
        ],
    );
    let resp_done = build_mock_response(
        &paused_chain.dialog_id,
        paused_chain.next_message_number + 1,
        &[
            hirmg_code("0010", "Nachricht entgegengenommen."),
            hirms_code(3, "0020", "Auftrag ausgeführt."),
        ],
    );
    let transport_chain = Arc::new(ScriptedTransport::new(vec![resp_chain, resp_done]));
    let reqs_chain = Arc::clone(&transport_chain.requests);
    let client_chain = make_client_with_any_transport(transport_chain, Arc::clone(&clock));

    let (mut dlg_chain, pending) = Dialog::thaw(paused_chain, &client_chain, &creds).unwrap();
    let Some(PendingResume::Open(r1)) = pending else {
        panic!("expected PendingResume::Open");
    };
    let Step::NeedTan {
        challenge: c2,
        resume: r2,
    } = dlg_chain
        .submit_tan(r1, &Tan::new("111111").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected chained Step::NeedTan");
    };
    assert_eq!(c2.task_reference.as_str(), "CHAINED-REF-2");
    assert_eq!(c2.challenge_text.as_deref(), Some("Second factor required"));
    assert_eq!(r2.task_reference().as_str(), "CHAINED-REF-2");

    // Submitting second TAN uses the updated task_reference and finishes
    let Step::Done(_) = dlg_chain
        .submit_tan(r2, &Tan::new("222222").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done after second TAN");
    };
    {
        let recorded = reqs_chain.lock().unwrap();
        let second_hktan = recorded[1].iter().find(|s| s.code == "HKTAN").unwrap();
        assert_eq!(
            second_hktan.element(4).and_then(Element::as_text),
            Some("CHAINED-REF-2")
        );
    }

    // 2. Non-9941 bank error during submit_tan clears pending_job while keeping dialog alive
    let mut paused_err = base_paused;
    paused_err.pending_job = Some(PendingJobState::Open {
        tan: sample_pending_tan_meta("ERR-REF-1", 7, false, true),
    });
    let resp_err = build_mock_response(
        &paused_err.dialog_id,
        paused_err.next_message_number,
        &[hirmg_code(
            "9010",
            "Nachricht ist komplett nicht bearbeitet.",
        )],
    );
    let client_err =
        make_client_with_any_transport(Arc::new(ScriptedTransport::new(vec![resp_err])), clock);
    let (mut dlg_err, pending_err) = Dialog::thaw(paused_err, &client_err, &creds).unwrap();
    let Some(PendingResume::Open(r_err)) = pending_err else {
        panic!("expected PendingResume::Open");
    };
    let err = dlg_err
        .submit_tan(r_err, &Tan::new("999999").unwrap())
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::Bank(_)));
    assert!(!dlg_err.is_ended());
    // Pending job must be cleared on bank error
    let after_err = dlg_err.freeze().unwrap();
    assert!(after_err.pending_job.is_none());
}

#[tokio::test]
async fn poll_covers_hktan6_process_2_hitan_refresh_and_bank_error_clearing_pending() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let base_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let sync_client = make_client(
        Arc::clone(&base_bank),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let state = sync_and_select(&sync_client, &creds, "12030000", "921", None).await;
    let (open_dlg, _) = open(&sync_client, &creds, &state).await.unwrap();
    let base_paused = open_dlg.freeze().unwrap();

    // 1. HKTAN:6 polling uses process "2", and 3956 + HITAN updates task_reference & valid_until
    let mut paused_v6 = base_paused.clone();
    paused_v6.pending_job = Some(PendingJobState::Open {
        tan: sample_pending_tan_meta("POLL-V6-REF-1", 6, true, true),
    });
    let refreshed_hitan = RawSegment::new(
        "HITAN",
        4,
        6,
        vec![
            Element::text("2"),
            Element::Empty,
            Element::text("POLL-V6-REF-2"),
            Element::Empty,
            Element::Empty,
            Element::group(vec![Element::text("20261224"), Element::text("123456")]),
        ],
    )
    .with_reference(3);
    let resp_pending = build_mock_response(
        &paused_v6.dialog_id,
        paused_v6.next_message_number,
        &[
            hirmg_code("0010", "Nachricht entgegengenommen."),
            hirms_code(3, "3956", "Starke Kundenauthentifizierung noch ausstehend."),
            refreshed_hitan,
        ],
    );
    let resp_ok = build_mock_response(
        &paused_v6.dialog_id,
        paused_v6.next_message_number + 1,
        &[
            hirmg_code("0010", "Nachricht entgegengenommen."),
            hirms_code(3, "0020", "Auftrag ausgeführt."),
        ],
    );
    let transport_v6 = Arc::new(ScriptedTransport::new(vec![resp_pending, resp_ok]));
    let reqs_v6 = Arc::clone(&transport_v6.requests);
    let client_v6 = make_client_with_any_transport(transport_v6, Arc::clone(&clock));

    let (mut dlg_v6, pending) = Dialog::thaw(paused_v6, &client_v6, &creds).unwrap();
    let Some(PendingResume::Open(r1)) = pending else {
        panic!("expected PendingResume::Open");
    };
    let Step::NeedTan {
        challenge: c2,
        resume: r2,
    } = dlg_v6.poll(r1).await.unwrap()
    else {
        panic!("expected 3956 Step::NeedTan");
    };
    assert_eq!(c2.task_reference.as_str(), "POLL-V6-REF-2");
    assert_eq!(r2.task_reference().as_str(), "POLL-V6-REF-2");
    assert_eq!(
        c2.valid_until,
        Some(DateTime::constant(2026, 12, 24, 12, 34, 56, 0))
    );

    let Step::Done(_) = dlg_v6.poll(r2).await.unwrap() else {
        panic!("expected Step::Done on second v6 poll");
    };
    {
        let recorded = reqs_v6.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        let hktan_1 = recorded[0].iter().find(|s| s.code == "HKTAN").unwrap();
        assert_eq!(hktan_1.version, 6);
        assert_eq!(hktan_1.element(0).and_then(Element::as_text), Some("2"));
        assert_eq!(
            hktan_1.element(4).and_then(Element::as_text),
            Some("POLL-V6-REF-1")
        );
        let hktan_2 = recorded[1].iter().find(|s| s.code == "HKTAN").unwrap();
        assert_eq!(hktan_2.version, 6);
        assert_eq!(hktan_2.element(0).and_then(Element::as_text), Some("2"));
        assert_eq!(
            hktan_2.element(4).and_then(Element::as_text),
            Some("POLL-V6-REF-2")
        );
    }

    // 2. Bank error during poll clears pending_job
    let mut paused_err = base_paused;
    paused_err.pending_job = Some(PendingJobState::Open {
        tan: sample_pending_tan_meta("POLL-ERR-REF", 7, true, true),
    });
    let resp_err = build_mock_response(
        &paused_err.dialog_id,
        paused_err.next_message_number,
        &[hirmg_code("9010", "Temporärer Fehler.")],
    );
    let client_err =
        make_client_with_any_transport(Arc::new(ScriptedTransport::new(vec![resp_err])), clock);
    let (mut dlg_err, pending_err) = Dialog::thaw(paused_err, &client_err, &creds).unwrap();
    let Some(PendingResume::Open(r_err)) = pending_err else {
        panic!("expected PendingResume::Open");
    };
    let err = dlg_err.poll(r_err).await.unwrap_err();
    assert!(matches!(err, FinTSError::Bank(_)));
    assert!(!dlg_err.is_ended());
    assert!(dlg_err.freeze().unwrap().pending_job.is_none());
}

#[tokio::test]
async fn cancel_covers_already_ended_dialog_9800_abort_and_non_9800_bank_error() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let base_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let sync_client = make_client(
        Arc::clone(&base_bank),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let state = sync_and_select(&sync_client, &creds, "12030000", "921", None).await;
    let (open_dlg, _) = open(&sync_client, &creds, &state).await.unwrap();
    let mut base_paused = open_dlg.freeze().unwrap();
    base_paused.pending_job = Some(PendingJobState::Open {
        tan: sample_pending_tan_meta("CANCEL-REF-1", 7, true, true),
    });

    // 1. Bank responds to cancel with 9800 -> CancelOutcome::DialogEnded
    let resp_9800 = build_mock_response(
        &base_paused.dialog_id,
        base_paused.next_message_number,
        &[hirmg_code("9800", "Dialog abgebrochen.")],
    );
    let client_9800 = make_client_with_any_transport(
        Arc::new(ScriptedTransport::new(vec![resp_9800])),
        Arc::clone(&clock),
    );
    let (mut dlg_9800, pending_9800) =
        Dialog::thaw(base_paused.clone(), &client_9800, &creds).unwrap();
    let Some(PendingResume::Open(r_9800)) = pending_9800 else {
        panic!("expected PendingResume::Open");
    };
    assert_eq!(
        dlg_9800.cancel(r_9800).await.unwrap(),
        CancelOutcome::DialogEnded
    );
    assert!(dlg_9800.is_ended());

    // 2. Calling cancel on an already-ended dialog -> CancelOutcome::DialogEnded (no wire call)
    // Re-thaw a fresh Resume token to pass to the already-ended dlg_9800.
    let (_, Some(PendingResume::Open(extra_resume))) =
        Dialog::thaw(base_paused.clone(), &client_9800, &creds).unwrap()
    else {
        panic!("expected PendingResume::Open");
    };
    assert_eq!(
        dlg_9800.cancel(extra_resume).await.unwrap(),
        CancelOutcome::DialogEnded
    );

    // 3. Bank responds to cancel with non-9800 error -> Err(FinTSError::Bank(_))
    let resp_9010 = build_mock_response(
        &base_paused.dialog_id,
        base_paused.next_message_number,
        &[hirmg_code("9010", "Stornierung fehlgeschlagen.")],
    );
    let client_9010 =
        make_client_with_any_transport(Arc::new(ScriptedTransport::new(vec![resp_9010])), clock);
    let (mut dlg_9010, pending_9010) = Dialog::thaw(base_paused, &client_9010, &creds).unwrap();
    let Some(PendingResume::Open(r_9010)) = pending_9010 else {
        panic!("expected PendingResume::Open");
    };
    let err = dlg_9010.cancel(r_9010).await.unwrap_err();
    assert!(matches!(err, FinTSError::Bank(_)));
    assert!(!dlg_9010.is_ended());
    assert!(dlg_9010.freeze().unwrap().pending_job.is_none());
}

#[tokio::test]
async fn state_guards_reject_ended_no_pending_mismatched_resume_and_concurrent_orders() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let base_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let sync_client = make_client(
        Arc::clone(&base_bank),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let state = sync_and_select(&sync_client, &creds, "12030000", "921", None).await;
    let (open_dlg, _) = open(&sync_client, &creds, &state).await.unwrap();
    let acct = open_dlg.accounts()[0].clone();
    let clean_paused = open_dlg.freeze().unwrap();

    // Helper to mint a Resume<Opened> bound to specific dialog_id + task_reference
    let make_open_resume = |dialog_id: &str, task_ref: &str| {
        let mut p = clean_paused.clone();
        p.dialog_id = dialog_id.to_owned();
        p.pending_job = Some(PendingJobState::Open {
            tan: sample_pending_tan_meta(task_ref, 7, false, true),
        });
        let (_, Some(PendingResume::Open(r))) = Dialog::thaw(p, &sync_client, &creds).unwrap()
        else {
            panic!("expected PendingResume::Open");
        };
        r
    };

    // Helper to mint a Resume<AccountBalance>
    let make_balance_resume = |dialog_id: &str, task_ref: &str| {
        let mut p = clean_paused.clone();
        p.dialog_id = dialog_id.to_owned();
        p.pending_job = Some(PendingJobState::Balance {
            tan: sample_pending_tan_meta(task_ref, 7, false, true),
            account_key: acct.key.clone(),
            hksal_version: 7,
        });
        let (_, Some(PendingResume::Balance(r))) = Dialog::thaw(p, &sync_client, &creds).unwrap()
        else {
            panic!("expected PendingResume::Balance");
        };
        r
    };

    // 1. No pending TAN -> submit_tan and poll rejected
    let (mut dlg_no_pending, _) = Dialog::thaw(clean_paused.clone(), &sync_client, &creds).unwrap();
    let err = dlg_no_pending
        .submit_tan(
            make_open_resume(&clean_paused.dialog_id, "REF-1"),
            &Tan::new("123456").unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("no pending TAN")));
    let err = dlg_no_pending
        .poll(make_open_resume(&clean_paused.dialog_id, "REF-1"))
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("no pending TAN")));

    // 2. Dialog with pending Open TAN:
    let mut paused_pending = clean_paused.clone();
    paused_pending.pending_job = Some(PendingJobState::Open {
        tan: sample_pending_tan_meta("ACTIVE-REF", 7, true, true),
    });
    let (mut dlg_pending, _) = Dialog::thaw(paused_pending.clone(), &sync_client, &creds).unwrap();

    // 2a. Mismatched Resume job type (Balance token against Open pending job)
    let err = dlg_pending
        .submit_tan(
            make_balance_resume(&clean_paused.dialog_id, "ACTIVE-REF"),
            &Tan::new("123456").unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("job type")));

    // 2b. Mismatched dialog_id
    let err = dlg_pending
        .poll(make_open_resume("DIFFERENT-DIALOG-ID", "ACTIVE-REF"))
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("dialog_id")));

    // 2c. Mismatched task_reference
    let err = dlg_pending
        .submit_tan(
            make_open_resume(&clean_paused.dialog_id, "WRONG-REF"),
            &Tan::new("123456").unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("task_reference")));

    // 2d. Issuing new orders while a TAN challenge is pending is rejected
    let err = dlg_pending.balance(&acct).await.unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("pending")));
    let err = dlg_pending
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("pending")));
    let err = dlg_pending.fetch_sepa_accounts().await.unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("pending")));

    // 3. Ended dialog -> submit_tan, poll, and all new orders rejected
    let resp_9800 = build_mock_response(
        &paused_pending.dialog_id,
        paused_pending.next_message_number,
        &[hirmg_code("9800", "Dialog abgebrochen.")],
    );
    let client_end =
        make_client_with_any_transport(Arc::new(ScriptedTransport::new(vec![resp_9800])), clock);
    let (mut dlg_ended, Some(PendingResume::Open(r_end))) =
        Dialog::thaw(paused_pending, &client_end, &creds).unwrap()
    else {
        panic!("expected PendingResume::Open");
    };
    assert_eq!(
        dlg_ended.cancel(r_end).await.unwrap(),
        CancelOutcome::DialogEnded
    );
    assert!(dlg_ended.is_ended());

    let err = dlg_ended
        .submit_tan(
            make_open_resume(&clean_paused.dialog_id, "ACTIVE-REF"),
            &Tan::new("123456").unwrap(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("ended")));
    let err = dlg_ended
        .poll(make_open_resume(&clean_paused.dialog_id, "ACTIVE-REF"))
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("ended")));
    let err = dlg_ended.balance(&acct).await.unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("ended")));
    let err = dlg_ended
        .transactions(&acct, DateRange::unbounded(), FetchOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("ended")));
    let err = dlg_ended.fetch_sepa_accounts().await.unwrap_err();
    assert!(matches!(err, FinTSError::InvalidState(ref m) if m.contains("ended")));
}

#[tokio::test]
async fn thaw_validates_format_dialog_id_message_number_and_reconstructs_accounts() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );
    let state = sync_and_select(&client, &creds, "12030000", "921", None).await;
    let (open_dlg, _) = open(&client, &creds, &state).await.unwrap();
    let valid_paused = open_dlg.freeze().unwrap();
    assert_eq!(valid_paused.format, PAUSED_DIALOG_FORMAT);
    assert_eq!(valid_paused.session_state.format, SESSION_STATE_FORMAT);

    // 1. Unsupported paused.format
    let mut bad_fmt = valid_paused.clone();
    bad_fmt.format = "rs-fints-paused/99".into();
    assert!(matches!(
        Dialog::thaw(bad_fmt, &client, &creds),
        Err(FinTSError::StateFormat(_))
    ));

    // 2. Unsupported paused.session_state.format
    let mut bad_session_fmt = valid_paused.clone();
    bad_session_fmt.session_state.format = "rs-fints-session/99".into();
    assert!(matches!(
        Dialog::thaw(bad_session_fmt, &client, &creds),
        Err(FinTSError::StateFormat(_))
    ));

    // 3. Invalid dialog_id ("0", "", "   ")
    for invalid_id in ["0", "", "   "] {
        let mut bad_id = valid_paused.clone();
        bad_id.dialog_id = invalid_id.into();
        assert!(matches!(
            Dialog::thaw(bad_id, &client, &creds),
            Err(FinTSError::StateFormat(_))
        ));
    }

    // 4. next_message_number < 2 (0 and 1)
    for bad_num in [0, 1] {
        let mut bad_msg = valid_paused.clone();
        bad_msg.next_message_number = bad_num;
        assert!(matches!(
            Dialog::thaw(bad_msg, &client, &creds),
            Err(FinTSError::StateFormat(_))
        ));
    }

    // 5. Account reconstruction when paused.accounts is empty:
    //    5a. BPD + UPD present -> reconstructs accounts from UPD
    let mut empty_accts_with_upd = valid_paused.clone();
    empty_accts_with_upd.accounts.clear();
    let (reconstructed, _) = Dialog::thaw(empty_accts_with_upd, &client, &creds).unwrap();
    assert_eq!(reconstructed.accounts().len(), 1);

    //    5b. UPD absent -> yields empty accounts
    let mut empty_accts_no_upd = valid_paused;
    empty_accts_no_upd.accounts.clear();
    empty_accts_no_upd.session_state.upd_wire = None;
    let (no_accts, _) = Dialog::thaw(empty_accts_no_upd, &client, &creds).unwrap();
    assert!(no_accts.accounts().is_empty());
}

#[tokio::test]
async fn dialog_and_resume_debug_redact_dialog_id() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "922", None).await;

    let (open_dlg, _) = open(&client, &creds, &state).await.unwrap();
    let mut paused = open_dlg.freeze().unwrap();
    let secret_dialog_id = "SECRET-DIALOG-ID-987654";
    paused.dialog_id = secret_dialog_id.to_owned();
    paused.pending_job = Some(PendingJobState::Open {
        tan: sample_pending_tan_meta("OP-TASK-REF-1", 7, false, true),
    });

    let (dialog, Some(PendingResume::Open(resume))) =
        Dialog::thaw(paused, &client, &creds).unwrap()
    else {
        panic!("expected PendingResume::Open");
    };
    assert_eq!(resume.dialog_id(), secret_dialog_id);

    let resume_dbg = format!("{resume:?}");
    assert!(resume_dbg.contains("Resume"));
    assert!(resume_dbg.contains("****"));
    assert!(resume_dbg.contains("OP-TASK-REF-1"));
    assert!(!resume_dbg.contains(secret_dialog_id));

    let dialog_dbg = format!("{dialog:?}");
    assert!(dialog_dbg.contains("Dialog"));
    assert!(dialog_dbg.contains("****"));
    assert!(dialog_dbg.contains("has_pending_job: true"));
    assert!(!dialog_dbg.contains(secret_dialog_id));
}

#[tokio::test]
async fn blz_mismatch_rejected_with_invalid_config_in_synchronise_open_and_fetch_tan_media() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let wrong_blz_state = SessionState::new(Blz::new("50010517").unwrap(), creds.user_id.clone());
    let sf = SecurityFunction::new("921").unwrap();

    let err_sync = synchronise(&client, &creds, &wrong_blz_state)
        .await
        .unwrap_err();
    assert!(
        matches!(err_sync, FinTSError::InvalidConfig(ref m) if m.contains("BLZ")),
        "expected InvalidConfig from synchronise, got {err_sync:?}"
    );

    let err_open = open(&client, &creds, &wrong_blz_state).await.unwrap_err();
    assert!(
        matches!(err_open, FinTSError::InvalidConfig(ref m) if m.contains("BLZ")),
        "expected InvalidConfig from open, got {err_open:?}"
    );

    let err_media = fetch_tan_media(&client, &creds, &wrong_blz_state, &sf)
        .await
        .unwrap_err();
    assert!(
        matches!(err_media, FinTSError::InvalidConfig(ref m) if m.contains("BLZ")),
        "expected InvalidConfig from fetch_tan_media, got {err_media:?}"
    );

    assert!(
        bank.recorded_requests().is_empty(),
        "BLZ mismatch guards must reject before any network I/O"
    );
}

#[tokio::test]
async fn open_tan_challenge_without_hitan_returns_invalid_response() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());

    for (sec_func, sca_mode) in [
        (
            "922",
            LoginScaMode::ManualTan {
                expected_tan: "123456".into(),
                challenge_text: "Enter TAN".into(),
                hhduc: None,
                max_wrong_attempts: 3,
            },
        ),
        (
            "921",
            LoginScaMode::DecoupledPushTan {
                pending_polls: 1,
                challenge_text: "Approve in app".into(),
            },
        ),
    ] {
        let bank = Arc::new(DummyBank::new(
            DummyBankConfig::default().with_login_sca(sca_mode),
        ));
        let captures = Arc::new(Mutex::new(Vec::new()));
        let transport = Arc::new(InspectingTransport {
            inner: Arc::clone(&bank),
            captures,
            rewrite_response: |resp| {
                rewrite_response_inner_segments(resp, |inner| {
                    inner.retain(|s| s.code != "HITAN");
                })
            },
        });
        let client =
            make_client_with_any_transport(transport, Arc::new(FakeClock::new(1_700_000_000)));
        let state = sync_and_select(&client, &creds, "12030000", sec_func, None).await;

        let err = open(&client, &creds, &state).await.unwrap_err();
        assert!(
            matches!(err, FinTSError::InvalidResponse(ref m) if m.contains("HITAN")),
            "expected InvalidResponse for missing HITAN (sec_func={sec_func}), got {err:?}"
        );
    }
}

#[tokio::test]
async fn fetch_tan_media_handles_3010_empty_interactive_tan_and_missing_hitab_with_hkend() {
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let sf = SecurityFunction::new("921").unwrap();

    // Case A: 3010 and no HITAB -> returns empty Vec<TanMedium> cleanly and sends HKEND.
    let bank_3010 = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let transport_3010 = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank_3010),
        captures: Arc::new(Mutex::new(Vec::new())),
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                if inner.iter().any(|s| s.code == "HITAB") {
                    inner.retain(|s| s.code != "HITAB");
                    let next_num = inner.last().map_or(2, |s| s.number) + 1;
                    inner.push(hirms_code(next_num, "3010", "Keine TAN-Medien vorhanden."));
                }
            })
        },
    });
    let client_3010 =
        make_client_with_any_transport(transport_3010, Arc::new(FakeClock::new(1_700_000_000)));
    let state_3010 = sync_and_select(&client_3010, &creds, "12030000", "921", None).await;

    let done_3010 = fetch_tan_media(&client_3010, &creds, &state_3010, &sf)
        .await
        .unwrap();
    assert!(done_3010.value.0.is_empty());
    assert!(bank_3010.all_dialogs_ended());

    // Case B: Interactive TAN challenge (0030 without 3076) -> sends HKEND and returns UnsupportedOperation.
    let bank_tan = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let transport_tan = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank_tan),
        captures: Arc::new(Mutex::new(Vec::new())),
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                if inner.iter().any(|s| s.code == "HITAB") {
                    inner.retain(|s| s.code != "HITAB" && s.code != "HIRMS");
                    inner.push(hirms_code(
                        3,
                        "0030",
                        "Auftrag empfangen - bitte TAN eingeben.",
                    ));
                }
            })
        },
    });
    let client_tan =
        make_client_with_any_transport(transport_tan, Arc::new(FakeClock::new(1_700_000_000)));
    let state_tan = sync_and_select(&client_tan, &creds, "12030000", "921", None).await;

    let err_tan = fetch_tan_media(&client_tan, &creds, &state_tan, &sf)
        .await
        .unwrap_err();
    assert!(
        matches!(err_tan, FinTSError::UnsupportedOperation(ref m) if m.contains("HKTAB")),
        "expected UnsupportedOperation for interactive TAN during HKTAB, got {err_tan:?}"
    );
    assert!(
        bank_tan.all_dialogs_ended(),
        "temporary HKTAB dialog must be closed with HKEND on UnsupportedOperation"
    );

    // Case C: Neither HITAB, 3010, nor TAN challenge -> sends HKEND and returns InvalidResponse.
    let bank_missing = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let transport_missing = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank_missing),
        captures: Arc::new(Mutex::new(Vec::new())),
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                if inner.iter().any(|s| s.code == "HITAB") {
                    inner.retain(|s| s.code != "HITAB");
                }
            })
        },
    });
    let client_missing =
        make_client_with_any_transport(transport_missing, Arc::new(FakeClock::new(1_700_000_000)));
    let state_missing = sync_and_select(&client_missing, &creds, "12030000", "921", None).await;

    let err_missing = fetch_tan_media(&client_missing, &creds, &state_missing, &sf)
        .await
        .unwrap_err();
    assert!(
        matches!(err_missing, FinTSError::InvalidResponse(ref m) if m.contains("HITAB")),
        "expected InvalidResponse when HITAB is missing without 3010/TAN, got {err_missing:?}"
    );
    assert!(
        bank_missing.all_dialogs_ended(),
        "temporary HKTAB dialog must be closed with HKEND on InvalidResponse"
    );
}

#[tokio::test]
async fn fetch_sepa_accounts_merges_iban_only_national_only_and_unmatched_hispa_entries() {
    let cfg = DummyBankConfig {
        accounts: vec![
            // Rewritten below to IBAN-only HIUPD (blz=None, account_number=None, subaccount=None).
            TestAccountFixture {
                account_number: "0012345678".into(),
                subaccount: Some("01".into()),
                blz: "12030000".into(),
                iban: "DE89370400440532013000".into(),
                currency: "EUR".into(),
                owner_name: "IBAN Only Owner".into(),
                product_name: "Girokonto".into(),
                allowed_orders: vec!["HKSAL".into(), "HKCAZ".into()],
            },
            // Rewritten below to national-only HIUPD (iban=None, bic=None).
            TestAccountFixture {
                account_number: "0000202051".into(),
                subaccount: None,
                blz: "12030000".into(),
                iban: "DE02120300000000202051".into(),
                currency: "EUR".into(),
                owner_name: "National Only Owner".into(),
                product_name: "Tagesgeld".into(),
                allowed_orders: vec!["HKSAL".into()],
            },
        ],
        ..DummyBankConfig::default()
    }
    .with_sepa_accounts(vec![
        // 1. Matches HIUPD account #0 by IBAN and enriches blz, account_number, subaccount, bic.
        TestSepaAccountFixture {
            sepa_usable: true,
            iban: Some("DE89370400440532013000".into()),
            bic: Some("BYLADEM1001".into()),
            account_number: Some("0012345678".into()),
            subaccount: Some("01".into()),
            blz: Some("12030000".into()),
        },
        // 2. Matches HIUPD account #1 by national key and enriches missing IBAN + BIC.
        TestSepaAccountFixture {
            sepa_usable: true,
            iban: Some("DE02120300000000202051".into()),
            bic: Some("BYLADEM1001".into()),
            account_number: Some("0000202051".into()),
            subaccount: None,
            blz: Some("12030000".into()),
        },
        // 3. Unmatched IBAN-only HISPA entry (missing BLZ/account_number -> _ => None fallback).
        TestSepaAccountFixture {
            sepa_usable: true,
            iban: Some("DE27100777770209299700".into()),
            bic: Some("DEUTDEDB100".into()),
            account_number: None,
            subaccount: None,
            blz: None,
        },
        // 4. Unmatched HISPA entry with neither IBAN nor national key -> skipped cleanly.
        TestSepaAccountFixture {
            sepa_usable: false,
            iban: None,
            bic: None,
            account_number: None,
            subaccount: None,
            blz: None,
        },
    ]);

    let bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank),
        captures: Arc::new(Mutex::new(Vec::new())),
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                for (hiupd_idx, seg) in inner.iter_mut().filter(|s| s.code == "HIUPD").enumerate() {
                    if hiupd_idx == 0 && !seg.elements.is_empty() {
                        // Drop national KTV (DE 1) so account #0 is IBAN-only.
                        seg.elements[0] = Element::Empty;
                    } else if hiupd_idx == 1 && seg.elements.len() > 1 {
                        // Drop IBAN (DE 2) so account #1 is national-only.
                        seg.elements[1] = Element::Empty;
                    }
                }
            })
        },
    });
    let client = make_client_with_any_transport(transport, Arc::new(FakeClock::new(1_700_000_000)));
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;

    let (mut dialog, step) = open(&client, &creds, &state).await.unwrap();
    assert!(matches!(step, Step::Done(_)));
    assert_eq!(dialog.accounts().len(), 2);
    assert!(dialog.accounts()[0].blz.is_none());
    assert!(dialog.accounts()[0].account_number.is_none());
    assert!(dialog.accounts()[0].subaccount.is_none());
    assert!(dialog.accounts()[1].iban.is_none());
    assert!(dialog.accounts()[1].bic.is_none());

    let Step::Done(sepa_done) = dialog.fetch_sepa_accounts().await.unwrap() else {
        panic!("expected Step::Done from HKSPA");
    };
    assert_eq!(sepa_done.value.len(), 3);

    // Account #0 enriched by IBAN match with BLZ, account_number, subaccount, and BIC.
    let acct0 = &sepa_done.value[0];
    assert_eq!(
        acct0.iban.as_ref().map(|i| i.as_str()),
        Some("DE89370400440532013000")
    );
    assert_eq!(acct0.blz.as_ref().map(Blz::as_str), Some("12030000"));
    assert_eq!(acct0.account_number.as_deref(), Some("0012345678"));
    assert_eq!(acct0.subaccount.as_deref(), Some("01"));
    assert_eq!(acct0.bic.as_ref().map(|b| b.as_str()), Some("BYLADEM1001"));

    // Account #1 enriched by national key match with IBAN and BIC.
    let acct1 = &sepa_done.value[1];
    assert_eq!(
        acct1.iban.as_ref().map(|i| i.as_str()),
        Some("DE02120300000000202051")
    );
    assert_eq!(acct1.bic.as_ref().map(|b| b.as_str()), Some("BYLADEM1001"));

    // Account #2 appended via IBAN fallback key; entry #4 (no IBAN/national key) ignored.
    let acct2 = &sepa_done.value[2];
    assert_eq!(
        acct2.iban.as_ref().map(|i| i.as_str()),
        Some("DE27100777770209299700")
    );
    assert_eq!(acct2.bic.as_ref().map(|b| b.as_str()), Some("DEUTDEDB100"));
    assert!(acct2.blz.is_none());
    assert!(acct2.account_number.is_none());

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn open_returns_empty_accounts_when_bank_omits_upd() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let transport = Arc::new(InspectingTransport {
        inner: Arc::clone(&bank),
        captures: Arc::new(Mutex::new(Vec::new())),
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                inner.retain(|s| s.code != "HIUPA" && s.code != "HIUPD");
            })
        },
    });
    let client = make_client_with_any_transport(transport, Arc::new(FakeClock::new(1_700_000_000)));
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", Some("iPhone-Push")).await;
    assert!(state.upd_wire.is_none());

    let (dialog, step) = open(&client, &creds, &state).await.unwrap();
    let Step::Done(done) = step else {
        panic!("expected Step::Done when UPD is omitted");
    };
    assert!(done.value.accounts.is_empty());
    assert!(dialog.accounts().is_empty());
    assert!(dialog.bpd().is_some());

    dialog.end().await.unwrap();
    assert!(bank.all_dialogs_ended());
}

#[tokio::test]
async fn user_id_mismatch_rejected_with_invalid_config_before_network_io() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );

    let state_uid = "SECRET_STATE_USER_111";
    let creds_uid = "SECRET_CREDS_USER_222";
    let state = SessionState::new(
        Blz::new("12030000").unwrap(),
        UserId::new(state_uid).unwrap(),
    );
    let creds = Credentials::new(UserId::new(creds_uid).unwrap(), Pin::new("12345").unwrap());
    let sf = SecurityFunction::new("921").unwrap();

    for (label, err) in [
        (
            "synchronise",
            synchronise(&client, &creds, &state).await.unwrap_err(),
        ),
        ("open", open(&client, &creds, &state).await.unwrap_err()),
        (
            "fetch_tan_media",
            fetch_tan_media(&client, &creds, &state, &sf)
                .await
                .unwrap_err(),
        ),
    ] {
        assert!(
            matches!(err, FinTSError::InvalidConfig(_)),
            "expected InvalidConfig from {label}, got {err:?}"
        );
        for surface in [format!("{err}"), format!("{err:?}")] {
            assert!(
                !surface.contains(state_uid),
                "{label} error leaked state user_id: {surface}"
            );
            assert!(
                !surface.contains(creds_uid),
                "{label} error leaked creds user_id: {surface}"
            );
        }
    }

    assert_eq!(
        bank.recorded_requests().len(),
        0,
        "user_id mismatch guards must reject before any transport exchange"
    );
}

#[tokio::test]
async fn user_id_3072_rotation_accepts_old_and_new_credentials_and_rejects_third_user() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_changed_user_id("alice_rotated")
            .with_login_sca(LoginScaMode::Exempt),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );

    let old_creds = Credentials::new(
        UserId::new("alice_legacy").unwrap(),
        Pin::new("12345").unwrap(),
    );
    let new_creds = Credentials::new(
        UserId::new("alice_rotated").unwrap(),
        Pin::new("12345").unwrap(),
    );
    let third_creds = Credentials::new(
        UserId::new("charlie_intruder").unwrap(),
        Pin::new("12345").unwrap(),
    );
    let sf = SecurityFunction::new("921").unwrap();

    // synchronise receives 3072 -> state.user_id = "alice_rotated", previous_user_id = Some("alice_legacy")
    let initial = SessionState::new(Blz::new("12030000").unwrap(), old_creds.user_id.clone());
    let mut rotated = synchronise(&client, &old_creds, &initial)
        .await
        .unwrap()
        .value;
    rotated.tan_method = Some(sf.clone());
    assert_eq!(rotated.user_id.as_str(), "alice_rotated");
    assert_eq!(
        rotated.previous_user_id.as_ref().map(UserId::as_str),
        Some("alice_legacy")
    );

    // Both old creds (matching previous_user_id) and updated creds (matching user_id) are accepted
    for creds in [&old_creds, &new_creds] {
        let (dlg, step) = open(&client, creds, &rotated).await.unwrap();
        assert!(matches!(step, Step::Done(_)));
        dlg.end().await.unwrap();

        let media = fetch_tan_media(&client, creds, &rotated, &sf)
            .await
            .unwrap();
        assert!(!media.value.0.is_empty());
    }
    assert!(bank.all_dialogs_ended());

    // An unrelated third user is rejected before any transport exchange
    let reqs_before = bank.recorded_requests().len();
    for err in [
        open(&client, &third_creds, &rotated).await.unwrap_err(),
        fetch_tan_media(&client, &third_creds, &rotated, &sf)
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(err, FinTSError::InvalidConfig(_)));
        for surface in [format!("{err}"), format!("{err:?}")] {
            assert!(!surface.contains("alice_legacy"));
            assert!(!surface.contains("alice_rotated"));
            assert!(!surface.contains("charlie_intruder"));
        }
    }
    assert_eq!(bank.recorded_requests().len(), reqs_before);
}

#[tokio::test]
async fn user_id_rule_append001_equivalence_accepts_both_directions_and_rejects_other() {
    let bank = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_blz("70120400")
            .with_login_sca(LoginScaMode::Exempt),
    ));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client_with_profile(
        Arc::clone(&bank),
        "70120400",
        "https://consors.invalid/fints",
        clock,
        Some(consorsbank()),
    );

    let short_uid = UserId::new("123456789").unwrap();
    let long_uid = UserId::new("123456789001").unwrap();
    let other_uid = UserId::new("987654321").unwrap();

    let short_creds = Credentials::new(short_uid.clone(), Pin::new("12345").unwrap());
    let long_creds = Credentials::new(long_uid.clone(), Pin::new("12345").unwrap());
    let other_creds = Credentials::new(other_uid, Pin::new("12345").unwrap());
    let sf = SecurityFunction::new("921").unwrap();

    // Direction 1: SessionState("123456789") + Credentials("123456789001")
    let state_short = SessionState::new(Blz::new("70120400").unwrap(), short_uid);
    let mut synced_short = synchronise(&client, &long_creds, &state_short)
        .await
        .unwrap()
        .value;
    synced_short.tan_method = Some(sf.clone());
    let (dlg1, step1) = open(&client, &long_creds, &synced_short).await.unwrap();
    assert!(matches!(step1, Step::Done(_)));
    dlg1.end().await.unwrap();
    let _ = fetch_tan_media(&client, &long_creds, &synced_short, &sf)
        .await
        .unwrap();

    // Direction 2: SessionState("123456789001") + Credentials("123456789")
    let state_long = SessionState::new(Blz::new("70120400").unwrap(), long_uid);
    let mut synced_long = synchronise(&client, &short_creds, &state_long)
        .await
        .unwrap()
        .value;
    synced_long.tan_method = Some(sf.clone());
    let (dlg2, step2) = open(&client, &short_creds, &synced_long).await.unwrap();
    assert!(matches!(step2, Step::Done(_)));
    dlg2.end().await.unwrap();
    assert!(bank.all_dialogs_ended());

    // Unrelated user "987654321" rejected before any transport exchange
    let reqs_before = bank.recorded_requests().len();
    let err = open(&client, &other_creds, &synced_short)
        .await
        .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidConfig(_)));
    assert!(!format!("{err}").contains("987654321"));
    assert!(!format!("{err:?}").contains("123456789"));
    assert_eq!(bank.recorded_requests().len(), reqs_before);
}

#[tokio::test]
async fn session_state_upd_v0_returns_none_and_clears_stale_upd_wire() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let mut state = sync_and_select(&client, &creds, "12030000", "921", None).await;
    assert!(state.upd_version > 0);
    assert!(state.upd_wire.is_some());
    assert!(state.upd().unwrap().is_some());

    // Manually set upd_version = 0 while keeping upd_wire populated in memory
    state.upd_version = 0;
    assert!(state.upd_wire.is_some());
    assert!(
        state.upd().unwrap().is_none(),
        "SessionState::upd() must return Ok(None) when upd_version == 0 even if upd_wire is Some"
    );

    // apply_param_updates during synchronise when bank omits UPD also clears stale upd_wire
    let no_upd_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let no_upd_transport = Arc::new(InspectingTransport {
        inner: Arc::clone(&no_upd_bank),
        captures: Arc::new(Mutex::new(Vec::new())),
        rewrite_response: |resp| {
            rewrite_response_inner_segments(resp, |inner| {
                inner.retain(|s| s.code != "HIUPA" && s.code != "HIUPD");
            })
        },
    });
    let no_upd_client =
        make_client_with_any_transport(no_upd_transport, Arc::new(FakeClock::new(1_700_000_000)));
    let resynced = synchronise(&no_upd_client, &creds, &state)
        .await
        .unwrap()
        .value;
    assert_eq!(resynced.upd_version, 0);
    assert!(
        resynced.upd_wire.is_none(),
        "apply_param_updates must clear stale upd_wire whenever upd_version == 0"
    );
}

#[tokio::test]
async fn paused_dialog_from_json_rejects_mismatched_session_state_blz() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let client = make_client(
        Arc::clone(&bank),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );
    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let state = sync_and_select(&client, &creds, "12030000", "921", None).await;
    let (dlg, _) = open(&client, &creds, &state).await.unwrap();
    let mut paused = dlg.freeze().unwrap();

    // Tamper session_state.blz so it differs from paused.blz
    paused.session_state.blz = Blz::new("50010517").unwrap();
    let json = paused.to_json().unwrap();
    let err = PausedDialog::from_json(&json).unwrap_err();
    assert!(
        matches!(err, FinTSError::StateFormat(ref m) if m.contains("BLZ")),
        "expected StateFormat for mismatched session_state.blz, got {err:?}"
    );
}

#[tokio::test]
async fn thaw_enforces_session_blz_user_id_3072_rotation_and_clears_upd_v0_wire() {
    let clock = Arc::new(FakeClock::new(1_700_000_000));
    let base_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let base_client = make_client(
        Arc::clone(&base_bank),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let old_creds = Credentials::new(
        UserId::new("alice_before_3072").unwrap(),
        Pin::new("12345").unwrap(),
    );
    let synced_state = sync_and_select(&base_client, &old_creds, "12030000", "922", None).await;

    // 1. Freeze/thaw baseline for in-memory tampering checks
    let (base_dlg, _) = open(&base_client, &old_creds, &synced_state).await.unwrap();
    let valid_paused = base_dlg.freeze().unwrap();

    // 1a. Rejects paused.session_state.blz != paused.blz with ThawMismatch
    let mut bad_inner_blz = valid_paused.clone();
    bad_inner_blz.session_state.blz = Blz::new("50010517").unwrap();
    assert!(matches!(
        Dialog::thaw(bad_inner_blz, &base_client, &old_creds),
        Err(FinTSError::ThawMismatch(ref m)) if m.contains("BLZ")
    ));

    // 1b. Rejects mismatched paused.session_state.user_id (neither user_id nor previous_user_id matches)
    let mut bad_inner_uid = valid_paused.clone();
    bad_inner_uid.session_state.user_id = UserId::new("SECRET_OTHER_SESSION_UID").unwrap();
    bad_inner_uid.session_state.previous_user_id =
        Some(UserId::new("SECRET_OTHER_PREV_UID").unwrap());
    let err_uid = Dialog::thaw(bad_inner_uid, &base_client, &old_creds).unwrap_err();
    assert!(matches!(err_uid, FinTSError::ThawMismatch(_)));
    for surface in [format!("{err_uid}"), format!("{err_uid:?}")] {
        assert!(!surface.contains("alice_before_3072"));
        assert!(!surface.contains("SECRET_OTHER_SESSION_UID"));
        assert!(!surface.contains("SECRET_OTHER_PREV_UID"));
    }

    // 1c. Clears paused.session_state.upd_wire when upd_version == 0 and does not expose stale accounts
    let mut stale_upd_v0 = valid_paused;
    stale_upd_v0.accounts.clear();
    stale_upd_v0.session_state.upd_version = 0;
    assert!(stale_upd_v0.session_state.upd_wire.is_some());
    let (thawed_v0, _) = Dialog::thaw(stale_upd_v0, &base_client, &old_creds).unwrap();
    assert!(
        thawed_v0.session_state().upd_wire.is_none(),
        "Dialog::thaw must clear upd_wire when upd_version == 0"
    );
    assert!(
        thawed_v0.accounts().is_empty(),
        "Dialog::thaw must not reconstruct stale accounts from UPD v0 upd_wire"
    );

    // 2. Accepts freeze -> thaw when open() received 3072 + 0030 (manual TAN) before freeze()
    let bank_3072_0030 = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_changed_user_id("alice_after_3072")
            .with_login_sca(LoginScaMode::ManualTan {
                expected_tan: "654321".into(),
                challenge_text: "Enter TAN after 3072".into(),
                hhduc: None,
                max_wrong_attempts: 2,
            }),
    ));
    let client_3072_0030 = make_client(
        Arc::clone(&bank_3072_0030),
        "12030000",
        "https://dummybank.invalid/fints",
        Arc::clone(&clock),
    );
    let (dlg_0030, step_0030) = open(&client_3072_0030, &old_creds, &synced_state)
        .await
        .unwrap();
    assert!(matches!(step_0030, Step::NeedTan { .. }));

    let paused_0030 = dlg_0030.freeze().unwrap();
    assert_eq!(paused_0030.user_id.as_str(), "alice_before_3072");
    assert_eq!(
        paused_0030.session_state.user_id.as_str(),
        "alice_after_3072"
    );
    assert_eq!(
        paused_0030
            .session_state
            .previous_user_id
            .as_ref()
            .map(UserId::as_str),
        Some("alice_before_3072")
    );

    let (mut thawed_0030, pending_0030) =
        Dialog::thaw(paused_0030, &client_3072_0030, &old_creds).unwrap();
    let Some(PendingResume::Open(resume_0030)) = pending_0030 else {
        panic!("expected PendingResume::Open after 3072 + 0030 thaw");
    };
    let Step::Done(_) = thawed_0030
        .submit_tan(resume_0030, &Tan::new("654321").unwrap())
        .await
        .unwrap()
    else {
        panic!("expected Step::Done after submit_tan");
    };
    thawed_0030.end().await.unwrap();
    assert!(bank_3072_0030.all_dialogs_ended());

    // 3. Accepts freeze -> thaw when open() received 3072 + 3955 (decoupled pushTAN) before freeze()
    let mut synced_decoupled = synced_state;
    synced_decoupled.tan_method = Some(SecurityFunction::new("921").unwrap());
    let bank_3072_3955 = Arc::new(DummyBank::new(
        DummyBankConfig::default()
            .with_changed_user_id("alice_after_3072")
            .with_login_sca(LoginScaMode::DecoupledPushTan {
                pending_polls: 0,
                challenge_text: "Approve pushTAN after 3072".into(),
            }),
    ));
    let client_3072_3955 = make_client(
        Arc::clone(&bank_3072_3955),
        "12030000",
        "https://dummybank.invalid/fints",
        clock,
    );
    let (dlg_3955, step_3955) = open(&client_3072_3955, &old_creds, &synced_decoupled)
        .await
        .unwrap();
    assert!(matches!(step_3955, Step::NeedTan { .. }));

    let paused_3955 = dlg_3955.freeze().unwrap();
    assert_eq!(paused_3955.user_id.as_str(), "alice_before_3072");
    assert_eq!(
        paused_3955.session_state.user_id.as_str(),
        "alice_after_3072"
    );
    assert_eq!(
        paused_3955
            .session_state
            .previous_user_id
            .as_ref()
            .map(UserId::as_str),
        Some("alice_before_3072")
    );

    let (mut thawed_3955, pending_3955) =
        Dialog::thaw(paused_3955, &client_3072_3955, &old_creds).unwrap();
    let Some(PendingResume::Open(resume_3955)) = pending_3955 else {
        panic!("expected PendingResume::Open after 3072 + 3955 thaw");
    };
    let Step::Done(_) = thawed_3955.poll(resume_3955).await.unwrap() else {
        panic!("expected Step::Done after decoupled poll");
    };
    thawed_3955.end().await.unwrap();
    assert!(bank_3072_3955.all_dialogs_ended());
}
