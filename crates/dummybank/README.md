# dummybank

`dummybank` is an unpublished (`publish = false`), in-process synthetic FinTS 3.0 bank server implementing `rs_fints::Transport` for deterministic offline integration testing. Because it is a separate unpublished workspace member referenced only under `[dev-dependencies]`, it is excluded from published `rs-fints` `.crate` packages and downstream builds.

It is not a standalone network server or CLI. Tests inject `Arc<DummyBank>` into `BankClient` directly in memory (or wrap it inside a local test harness when exercising `HttpTransport`).

## Quick Usage

Add `dummybank` as a workspace dev-dependency (already configured in `rs-fints` and `crates/diagnose`), construct a `DummyBank` with `DummyBankConfig`, and inject it via `BankClientBuilder::with_transport`:

```rust
use std::sync::Arc;

use dummybank::{DummyBank, DummyBankConfig};
use rs_fints::{
    BankClient, BankConfig, Blz, Credentials, Pin, ProductId, ProductVersion,
    SessionState, Transport, UserId, synchronise,
};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));

let client = BankClient::builder(
    ProductId::new("TESTPRODUCT1")?,
    ProductVersion::new("0.1")?,
    BankConfig::new(Blz::new("12030000")?, "https://dummybank.invalid/fints")?,
)
.with_transport(Arc::clone(&bank) as Arc<dyn Transport>)
.build()?;

let uid = UserId::new("alice")?;
let creds = Credentials::new(uid.clone(), Pin::new("12345")?);
let initial = SessionState::new(Blz::new("12030000")?, uid);

let state = synchronise(&client, &creds, &initial).await?.value;
assert_eq!(state.system_id.as_str(), "DUMMYBANK-SYS-0001");
assert!(bank.all_dialogs_ended());

let requests = bank.recorded_requests();
assert_eq!(requests[0].business_segments, vec!["HKIDN", "HKVVB", "HKSYN"]);
assert_eq!(requests[1].business_segments, vec!["HKEND"]);
# Ok(())
# }
```

## Defaults (`DummyBankConfig::default()`)

| Setting | Default Value |
| --- | --- |
| BLZ / Bank name | `12030000` / `"Synthetic DummyBank AG"` |
| Expected PIN | `"12345"` (mismatch returns `9942` + `9800` and ends the dialog) |
| Assigned `system_id` | `"DUMMYBANK-SYS-0001"` |
| BPD / UPD versions | BPD v`24`, UPD v`7` (`upd_usage = 0`) |
| TAN methods (`3920` & `HITANS:6–7`) | `921` (decoupled pushTAN, `max_polls = 30`) and `922` (photoTAN) |
| TAN media (`HITAB:4/5`) | `"iPhone-Push"` (`921`, mobile) and `"photoTAN-Reader"` (`922`, generator) |
| Default account (`HIUPD:6` / `HISPA`) | `0012345678` (`00`), `DE89370400440532013000`, `EUR`, orders `HKSAL`/`HKCAZ`/`HKKAZ` |
| Statement capabilities | `HICAZS:1` (`camt.052.001.02`, `.08`) and `HIKAZS:7`, `days_stored = 90` |
| `HIPINS:1` TAN flags | `HKCAZ` = `J`; `HKSAL`, `HKKAZ`, `HKTAB` = `N` |
| Login SCA (`login_sca`) | `LoginScaMode::Exempt` (`3076`) |

## Supported Protocol Flows & Validations

### Strict Wire & Dialog Validation

Every incoming message is validated before dispatching business segments; malformed requests fail with a `TransportError`:

- `HNHBK:1:3` declared byte length matches exact message length.
- `HNVSK:998:3` and `HNVSD:999:1` outer framing.
- `HNSHK:2:4`, sequential inner segment numbering (`2..=N`), `HNSHA:<N>:2` with matching `control_ref`, and `HNHBS:<N+1>:1` matching the `HNHBK` message number.
- Dialog initialization requires `dialog_id == "0"` and `message_number == 1`; subsequent messages must use the assigned dialog ID, monotonically increasing message numbers, and must not reuse an ended dialog.
- PIN verification against `expected_pin` (wrong PIN emits `9050`/`9800`/`9942` and closes the dialog).

### FinTS Orders

- **Synchronisation (`HKSYN`):** Returns `HISYN:4`, `3920` allowed security functions, BPD/UPD segments when versions differ (or when `upd_version == 0`), optional `3072` changed user ID, and optional extra `3xxx` notices.
- **TAN media discovery (`HKTAB`):** Returns `HITAB:4/5` (and validates that `HKTAN` omits DE 11 `tan_medium_name` during discovery).
- **Dialog open (`HKIDN` + `HKVVB` [+ `HKTAN`]):** Supports immediate `3076` exemption, `0030` manual TAN challenges, and `3955` decoupled pushTAN challenges.
- **Continuation `HKTAN`:** Handles manual TAN submission (process `2`, with `9941` retryable wrong TAN and `9931` + `9800` lockout after `max_wrong_attempts`), decoupled polling (process `S` on v7 / `2` on v6, returning `3956` for `pending_polls` before `0020`), and cancellation (DE 7 `"J"`).
- **SEPA accounts (`HKSPA`):** Returns `HISPA:1–3` with optional order-level SCA.
- **Account balance (`HKSAL`):** Returns `HISAL:5–7` with optional `9075` SCA-upgrade enforcement (`with_hksal_9075`) and optional order-level SCA (`with_hksal_tan`).
- **Transactions (`HKCAZ:1` and `HKKAZ:5–7`):** Serves configured `TestCamtPage` / `TestMt940Page` sequences matched by incoming touchdown token (`expected_touchdown`), returning `3010` when no page matches, `3040` when `next_touchdown` is set, and supporting per-page SCA, `9075`, `9370`, or custom error injection (`fail_with_code`).
- **Dialog end (`HKEND`):** Closes the dialog cleanly with `0010`.

## Configuration & Inspection Helpers

- **Builder methods on `DummyBankConfig`:** `with_blz`, `with_expected_pin`, `with_upd_version`, `with_changed_user_id`, `with_extra_notice`, `with_login_sca`, `with_decoupled_max_polls`, `with_cancel_allowed`, `with_advertise_hitabs`, `with_advertise_hicazs`, `with_national_account_allowed`, `with_sepa_accounts`, `with_hkspa_tan`, `with_balance`, `with_hksal_9075`, `with_hksal_tan`, `with_camt_pages`, `with_mt940_pages`, and `with_hipins_tan_required`.
- **SCA modes (`LoginScaMode`):**
  - `LoginScaMode::Exempt` — immediate `3076` exemption.
  - `LoginScaMode::ManualTan { expected_tan, challenge_text, hhduc, max_wrong_attempts }` — `0030` challenge; use `build_matrix_hhduc(mime_type, image_bytes)` to construct photoTAN/QR `HHD_UC` binary payloads.
  - `LoginScaMode::DecoupledPushTan { pending_polls, challenge_text }` — `3955` challenge followed by `pending_polls` `3956` responses before `0020`.
- **Assertions on `DummyBank`:**
  - `recorded_requests() -> Vec<RecordedRequest>` — inspect dialog IDs, message numbers, security functions, business segment codes, `HKIDN` customer ID, `HKTAN` process/order/medium fields, submitted TANs, and touchdown tokens.
  - `all_dialogs_ended() -> bool` — verify at least one dialog ran and every started dialog was closed via `HKEND` (or aborted by the bank).

## Running Tests & Rustdoc

From the `rs-fints/` workspace root:

```bash
# Run all workspace tests (including dummybank-backed integration suites)
cargo test --workspace --all-features

# Browse full API documentation for dummybank
cargo doc -p dummybank --no-deps --open
```

Existing suites demonstrating `dummybank` patterns:

- [`tests/sync_smoke.rs`](../../tests/sync_smoke.rs) — `HKSYN`, BPD/UPD caching, `3072`, UPD v0, wrong PIN
- [`tests/tan_and_dialog.rs`](../../tests/tan_and_dialog.rs) — `0030`, `3076`, `3955`/`3956`, `9941`/`9931`, `HHD_UC`, `HKTAB`, cancellation, `freeze`/`thaw`
- [`tests/banking_jobs.rs`](../../tests/banking_jobs.rs) — `HKSPA`, `HKSAL`, `9075`, `9370`, `HKCAZ`/`HKKAZ` `3040` pagination and partial failures
- [`tests/dummy_account_e2e.rs`](../../tests/dummy_account_e2e.rs) — secret/PII redaction and HTTP loopback security tests
- [`tests/trace_replay.rs`](../../tests/trace_replay.rs) — recording masked traces against `DummyBank` and replaying offline
- [`crates/diagnose/tests/cli_e2e.rs`](../diagnose/tests/cli_e2e.rs) — CLI end-to-end tests against `DummyBank`
