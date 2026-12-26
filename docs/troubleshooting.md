# Troubleshooting `rs-fints` Integrations

This guide helps callers troubleshoot `rs-fints` integrations: it covers selected return-code handling, common integration errors, diagnostic traces, and bank profiles or wire quirks. FinTS return codes are defined by the FinTS specifications and banks, not by this library. The table below is a non-exhaustive integration aid, not an authoritative protocol glossary: code descriptions are common interpretations, while the handling column describes `rs-fints` behavior. Bank-provided text and bank documentation remain authoritative for a specific response.

## Selected Return Codes and Library Behavior

| Code | `rs-fints` class | Common interpretation (non-authoritative) & Library behavior | Recommended Caller Action |
|---|---|---|---|
| `0010` / `0020` | Success | Message received / order executed. | Normal completion. |
| `0030` | Success | Interactive TAN challenge issued (`HITAN` attached). | Prompt user using `TanChallenge` and call `Dialog::submit_tan`. |
| `1xxx` / `2xxx` | Success | Informational update (e.g., `1040` BPD/UPD info). | Treated as success. |
| `3010` | Warning | No entries / no TAN media available. | Handled gracefully (`fetch_tan_media` returns empty list). |
| `3040` | Warning | More statement data available (`Aufsetzpunkt`). | Handled automatically by `Dialog::transactions` pagination up to `FetchOptions::max_pages`. A `3040` missing a touchdown token yields `FetchCompleteness::PartialFailure` (never `Complete`). |
| `3072` | Warning | Bank changed the user's `user_id`. | `rs-fints` updates `SessionState::user_id` and records `previous_user_id`; persist the updated state. |
| `3076` | Warning | SCA exemption granted by the bank. | `rs-fints` completes immediately with `Step::Done`. |
| `3920` | Warning | List of allowed two-step security functions for this user. | Stored in `SessionState::allowed_security_functions`. |
| `3955` | Warning | Decoupled pushTAN approval initiated. | `Step::NeedTan` with `challenge.decoupled == true`; call `Dialog::poll` after `not_before`. |
| `3956` / `3957` | Warning | Decoupled approval still pending. | `Dialog::poll` returns `Step::NeedTan` again with updated `not_before` and `polls_remaining`. |
| `9000` | Error | Order or message outcome unknown (`ErrorCategory::OutcomeUnknown`). | Treat status as indeterminate; do not blindly assume success or failure. |
| `9040` / `9955` / `9999` | Error | Temporary bank or processing failure (`ErrorCategory::Temporary`). | Retry later with backoff. |
| `9075` | Error | Order requires Strong Customer Authentication (`ErrorCategory::ScaRequired`). | `rs-fints` learns the order in `SessionState::tan_required_learned` and retries once automatically (unless `9800` ended the dialog). PIN-only (`"999"`) dialogs, including the `ing` preset, neither learn nor retry; select a two-step TAN method (and, with a `DirectPinOnly` profile such as `ing`, switch to a profile without it). |
| `9370` (also `9030` / `9160` / `9380`) | Error | Unsupported job/feature, insufficient authorization, or missing required signature (`ErrorCategory::Unsupported`). | Not auto-retried and not learned. Verify account/BPD permissions in `HIUPD`/BPD, or for `9370` attach `HKTAN` process `4` via `BankProfile::tan_overrides` if a bank requires TAN despite `HIPINS = N`. |
| `9391` | Error | Bank rejected cached `system_id` (`ErrorCategory::InvalidSystemId`). | Reset `state.system_id = SystemId::unassigned()` and re-run `synchronise`. |
| `9800` | Error | Bank terminated the FinTS dialog. | `dialog.is_ended()` becomes `true`; persist `dialog.session_state()` and open a new dialog. |
| `9910` / `9942` | Error | Invalid PIN or user credentials (`ErrorCategory::WrongPin`). | Prompt user; **do not** loop retries automatically (3 wrong PINs typically lock German bank accounts). |
| `9930` / `9931` | Error | Account or PIN/TAN access locked (`ErrorCategory::AccountLocked`). | Stop retrying; direct user to their bank's unlock procedure. |
| `9941` | Error | Submitted TAN was invalid (`ErrorCategory::WrongTan`). | If retryable (no `9800`/`9210`/`9931`/`9943`/`9951`), `submit_tan` returns `Step::NeedTan` with `challenge.rejected`. |
| `9943` / `9951` | Error | TAN already used / challenge expired (`ErrorCategory::TanAlreadyUsed` / `ErrorCategory::TanExpired`). | Restart the order to obtain a fresh challenge. |

## Diagnosing Common Integration Issues

### `FinTSError::NoBpd`
You attempted to run `fetch_tan_media`, `open` with two-step `HKTAN`, `balance`, `fetch_sepa_accounts`, or `transactions` using a `SessionState` that has no cached BPD. Run `synchronise(&client, &creds, &state)` first and pass the returned `SessionState`.

### `FinTSError::VersionMismatch`
The bank's BPD did not advertise any segment version that intersects with the versions implemented by `rs-fints` (for example, a TAN method only offered in `HITANS:5` without `HITANS:6`/`7`). Inspect `offered` vs `implemented` on the error variant and verify the user's selected `SessionState::tan_method`.

### `FinTSError::Addressing`
The negotiated segment version requires account fields absent from `Account` (e.g., `HKSAL:7` / `HKCAZ:1` require an `iban`, while `HKSAL:5–6` / `HKKAZ:5–6` require national `blz` and `account_number`). Call `dialog.fetch_sepa_accounts()` (`HKSPA`) right after `open` to enrich `HIUPD` accounts with IBAN/BIC details.

### `TransportErrorKind::RedirectBlocked` or `InsecureUrl`
`HttpTransport` unconditionally blocks HTTP `3xx` redirects, non-HTTP(S) schemes, and non-loopback `http://` URLs to prevent credential leakage. Plaintext `http://` is permitted only for loopback hosts (`127.0.0.1`, `[::1]`, or `localhost`) when explicitly opted in via `HttpTransport::allow_insecure_loopback_for_tests(true)` for local integration tests. Check whether your bank moved its FinTS PIN/TAN endpoint URL in the latest DK `fints_institute.csv` directory and update `BankConfig::url` directly.

### `FinTSError::ThawMismatch`
`Dialog::thaw` detected that the `PausedDialog`'s `blz`, `url`, or `user_id` does not match the `BankClient` or `Credentials` supplied to `thaw`. Verify that your session store keys paused dialogs by user and bank identity and that `Credentials::user_id` was updated if the bank previously sent `3072`.

## Recording a Masked Trace for Bug Reports

### Option 1: Using the `fints-diagnose` CLI (Fastest)

Run a single read-only probe from the workspace root to print your bank's BPD/UPD capabilities, profile maturity, and return codes while writing a structurally masked `"rs-fints-trace/1"` file (`0600` on Unix — flushed even if `open` or a job fails):

```bash
cargo run -p fints-diagnose -- \
  --blz 12030000 --url https://fints.example/fints \
  --user alice --product-id MYAPP0001 \
  --trace-out masked-trace.json \
  diagnose
```

Enter the PIN at the hidden terminal prompt. See the [CLI reference](../crates/diagnose/README.md) for all commands, options, and credential guidance.

You can verify that the masked trace replays cleanly offline without credentials:

```bash
cargo run -p fints-diagnose -- --blz 12030000 --replay masked-trace.json diagnose
```

> **Privacy note:** `fints-diagnose` redacts `user_id`, `system_id`, `3072` parameters, and IBANs in `diagnose` output, and `RecordingTransport` applies best-effort structural masking to wire payloads in `--trace-out`. Because banks can place unexpected customer metadata in non-standard or seemingly structural fields, always inspect both `diagnose` output (especially user-chosen TAN device names such as `"Alice's iPhone"` and bank free-text notices) and the `--trace-out` file before sharing publicly.

### Option 2: Programmatically via `RecordingTransport`

Enable the `trace` feature to capture a structurally masked, replayable trace. `RecordingTransport` applies best-effort structural masking before storage (pseudonymizing or redacting PINs, TANs, user/system/dialog IDs, IBANs, account numbers, balances, counterparty names, remittance text, TAN challenges/`HHD_UC` payloads, `HIRMG`/`HIRMS` free text, unrecognized segments, and non-allowlisted CAMT.052 XML content, while rewriting non-UTF-8 CAMT.052 declarations to `UTF-8` for clean replay). It runs `QuirkPipeline::default_tolerant()` on incoming responses before masking (customizable via `RecordingTransport::with_quirks`) while returning the original unmodified response bytes to `BankClient`.

> **Transport-error recording limitation:** `RecordingTransport` only records exchanges whose inner `Transport::exchange` returned `Ok(response)` and tokenized cleanly. Failed HTTP, TLS, or network round-trips return the underlying `TransportError` without appending an exchange to `"rs-fints-trace/1"`.

```rust
use std::sync::Arc;
use rs_fints::trace::RecordingTransport;
use rs_fints::{BankClient, BankConfig, Blz, HttpTransport, ProductId, ProductVersion};

fn client_with_recording(blz: Blz, url: &str) -> rs_fints::Result<(BankClient, Arc<RecordingTransport>)> {
    let inner = Arc::new(HttpTransport::new()?);
    let recorder = Arc::new(RecordingTransport::new(inner));

    let bank = BankConfig::new(blz, url)?;
    let client = BankClient::builder(
        ProductId::new("MYAPP0001")?,
        ProductVersion::new("1.0")?,
        bank,
    )
    .with_transport(recorder.clone())
    .build()?;

    Ok((client, recorder))
}
```

After reproducing the issue, call `recorder.to_json()?` to export a `"rs-fints-trace/1"` JSON file. Inspect it manually to confirm no unexpected bank-specific extension text or metadata leaked, then attach it to an issue or replay it offline via `ReplayTransport::from_json(&json)?`.

### What Masked Trace Replay Does (and Does Not) Verify

- **What replay verifies:**
  - FinTS dialog flow and SCA state machine transitions (`0030`, `3076`, `3955`/`3956`, `9075`, `9941`), BPD/UPD capability negotiation, and `3040` pagination.
  - Structural request equivalence on every exchange: ordered business segment codes, segment versions, canonical non-credential business elements, `HNSHK` security function, and `HNSHA` TAN presence.
  - Full trace consumption (`replay.remaining() == 0`), enforced automatically on successful `fints-diagnose --replay` runs.
  - Statement parser structure on masked CAMT.052 and MT940 payloads (entry counts, currencies, debit/credit signs, dates, statuses, and multi-page concatenation).
- **What replay does not verify:**
  - Live bank acceptance of credentials, Product ID registration, or bank-side authorization changes.
  - Exact financial arithmetic, real balances, or real transaction amounts (masked to synthetic placeholders such as `100,00` and `10.00`).
  - HTTP, TLS, proxy, or network transport behavior (failed transport exchanges are not recorded).
  - Unmasked free-text bank notices, customer-specific string edge cases, or bank-side rate limits and session timeouts.

## Handling a Bank-Specific Quirk

Every `BankConfig` uses the generic `default_profile()` unless you set a profile explicitly; the BLZ never selects one. `default_profile()` carries `ProfileMaturity::Verified` based on live read-only runs (`1822direkt`, `norisbank`, `comdirect`), while the built-in opt-in presets remain `ProfileMaturity::Provisional` until verified against live bank runs or masked replay traces. `default_profile()` uses `BookingIdSource::None`, so `Transaction::booking_id` stays `None` unless you opt in (CAMT `<AcctSvcrRef>` and MT940 `:61:` references are always preserved in `Transaction::bank_reference`).

<!-- Generated from `rs_fints::banks::BUILTIN_PROFILES`; refresh with `cargo xtask update-docs`. -->
<!-- BEGIN GENERATED PROFILES -->
| Profile | Maturity | Init Mode | User ID Rule | TAN Overrides | Booking ID Source |
|---|---|---|---|---|---|
| `default` | `Verified` | `Standard` | `AsIs` | none | `None` |
| `ing` | `Provisional` | `DirectPinOnly("999")` | `AsIs` | `HKIDN: Never` | `None` |
| `consorsbank` | `Provisional` | `Standard` | `Append001If9Or10Digits` | `HKSAL: Always`, `HKKAZ: Always` | `None` |
| `dkb` | `Provisional` | `Standard` | `AsIs` | none | `CamtEntryAcctSvcrRef` |
<!-- END GENERATED PROFILES -->

1. **Protocol behavior differences** (direct PIN-only login, forced `HKTAN` attachment, user ID suffix rules, CAMT booking IDs): set a profile with `BankConfig::with_profile(...)` or `BankClientBuilder::with_profile(...)`, either an opt-in preset or a custom `BankProfile` built on `default_profile()`:

   ```rust
   use rs_fints::banks::{default_profile, ing};
   use rs_fints::{BankConfig, BankProfile, Blz, BookingIdSource};

   fn configure_profiles() -> rs_fints::Result<(BankConfig, BankConfig)> {
       // Apply an unverified opt-in preset:
       let ing_cfg = BankConfig::new(Blz::new("50010517")?, "https://fints.example/fints")?
           .with_profile(ing());

       // Or opt into CAMT <AcctSvcrRef> as booking_id on a bank whose reference uniqueness you verified:
       let custom_cfg = BankConfig::new(Blz::new("12030000")?, "https://fints.example/fints")?
           .with_profile(BankProfile {
               id: "custom-booking-ids",
               booking_id_source: BookingIdSource::CamtEntryAcctSvcrRef,
               ..default_profile()
           });

       Ok((ing_cfg, custom_cfg))
   }
   ```

2. **Wire framing anomalies** (stray control bytes, BOM prefixes, malformed bank-specific syntax): implement the `Quirk` trait (`fix_outgoing_request`, `fix_raw_response`, `fix_unwrapped_response`), append it to `QuirkPipeline::default_tolerant().with_quirk(...)`, and pass it to `BankClientBuilder::with_quirks(...)`.
