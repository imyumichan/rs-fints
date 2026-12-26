# Strong Customer Authentication (SCA) & Session Lifecycle

FinTS 3.0 Strong Customer Authentication (PSD2) requires callers to handle manual TAN challenges, optical/matrix media (`HHD_UC`), decoupled pushTAN polling, retryable TAN rejections (`9941`), dynamic SCA upgrades (`9075`), and stateless suspension across HTTP requests.

`rs-fints` models all of these explicitly with a **caller-driven state machine** (`Step<T>`): the library never sleeps internally, reads stdin, or invokes hidden UI callbacks.

## State Machine Overview

```mermaid
stateDiagram-v2
    [*] --> Unsynced: SessionState::new
    Unsynced --> Synced: synchronise() [HKSYN:3 + HKEND:1]
    Synced --> OpenPendingSca: open() -> Step::NeedTan
    Synced --> OpenReady: open() -> Step::Done (3076 / PIN-only)

    OpenPendingSca --> OpenPendingSca: submit_tan() [9941 retryable] / poll() [3956/3957]
    OpenPendingSca --> OpenReady: submit_tan() / poll() -> Step::Done
    OpenPendingSca --> Frozen: dialog.freeze() -> PausedDialog
    Frozen --> OpenPendingSca: Dialog::thaw() -> PendingResume::Open

    OpenReady --> JobPendingSca: balance() / transactions() / fetch_sepa_accounts() -> Step::NeedTan
    OpenReady --> OpenReady: job -> Step::Done
    JobPendingSca --> JobPendingSca: submit_tan() [9941] / poll() [3956/3957]
    JobPendingSca --> OpenReady: submit_tan() / poll() -> Step::Done / cancel()
    JobPendingSca --> FrozenJob: dialog.freeze() -> PausedDialog
    FrozenJob --> JobPendingSca: Dialog::thaw() -> PendingResume::*

    OpenReady --> Ended: dialog.end() [HKEND:1]
    Ended --> [*]
```

## How `HKTAN` Attachment Is Decided

For every dialog init or business order, `rs-fints` decides whether to attach `HKTAN` process `4` using strict precedence:

1. **PIN-only (`"999"`):** never attaches `HKTAN`.
2. **Dialog init (`HKIDN`):**
   - `InitMode::DirectPinOnly` (e.g., the opt-in `ing` preset) → never attaches `HKTAN`. With `"999"` (as in `ing`), the whole dialog is PIN-only, so rule 1 also applies to every business order.
   - `BankProfile::tan_overrides` for `"HKIDN"` set to `TanOverride::Never` → suppresses `HKTAN`.
   - `TanOverride::Always` or no override → attaches `HKTAN` process `4` only when BPD advertises `HKTAN >= 6`; `open()` negotiates the `HKTAN` version per selected `SecurityFunction` (and returns `FinTSError::NoBpd` when cached BPD is missing).
3. **Business orders (`HKSAL`, `HKCAZ`, `HKKAZ`, `HKSPA`):**
   1. `BankProfile::tan_overrides` (e.g., the opt-in `consorsbank` preset forces `HKTAN` on `HKSAL`/`HKKAZ`).
   2. `SessionState::tan_required_learned` (order codes learned from prior `9075` responses).
   3. `Bpd::tan_required_by_hipins(order_code)` from the bank's `HIPINS:1` segment.
4. **TAN media discovery (`HKTAB` via `fetch_tan_media`):**
   - Unconditionally attaches `HKTAN` process `4` (with `order_code = "HKTAB"` and no `tan_medium_name` in DE 11) whenever the requested `security_function` is not PIN-only (`"999"`).
   - Does not call `should_attach_hktan`, does not consult `BankProfile::tan_overrides`, `SessionState::tan_required_learned`, or `HIPINS:1`, and does not perform `9075` retry or learning.

### Automatic `9075` Single Retry & Learning

If an order was sent without `HKTAN` process `4` and the bank responds with `9075` (*SCA required*):
- `rs-fints` immediately records the order code in `SessionState::tan_required_learned`.
- If the bank did **not** also terminate the dialog with `9800`, `rs-fints` automatically retries the exact order once with `HKTAN` process `4` attached in the same dialog.
- If the bank sent `9075` + `9800`, the dialog is marked ended (`dialog.is_ended() == true`); persist `dialog.session_state()` and reopen a new dialog — subsequent calls will attach `HKTAN` process `4` immediately thanks to `tan_required_learned`.
- In PIN-only (`"999"`) dialogs, including those opened with the `ing` preset, `9075` is neither learned nor retried; the response is returned as-is.

### SCA Exemptions (`3076`)

When the bank responds with return code `3076` (*SCA not required*), `rs-fints` completes the operation immediately and returns `Step::Done` without issuing a `Step::NeedTan` pause.

### Multi-Page `3040` Continuations

When `Dialog::transactions` follows `3040` touchdown pagination (`Aufsetzpunkt`), `HKTAN` process `4` attachment is re-evaluated on **every** continuation page using the same precedence rules (`BankProfile::tan_overrides` → `SessionState::tan_required_learned` → `HIPINS:1`). This satisfies banks that require `HKTAN` process `4` on every continuation page (otherwise rejecting with `9370`), while seamlessly accepting `3076` exemptions on follow-up pages.

- Return code `9370` (*insufficient authorization / signature*) is **never** auto-retried or learned into `tan_required_learned`.
- If a bank sends `3040` with a missing or empty touchdown token, or if a continuation page fails (bank error, transport error, missing `HITAN` on `0030`/`3955`, or malformed BPD/UPD update), `rs-fints` returns `FetchCompleteness::PartialFailure` preserving every previously fetched page instead of reporting a false `Complete`.

## Handling `Step::NeedTan`

When `Step::NeedTan { challenge, resume }` is returned, inspect `challenge`:

### 1. Manual TAN (`!challenge.decoupled`)

- Show `challenge.challenge_text` to the user. If `challenge.challenge_markup` is `true`, the text contains FinTS HTML-like markup (`<b>`, `<br>`, etc.) — sanitize before rendering in HTML contexts.
- If `challenge.media` is `Some(TanMedia::Image { mime_type, data })`, render the matrix/photoTAN/QR image.
- If `challenge.media` is `Some(TanMedia::Flicker(hex))`, drive an optical chipTAN flicker widget.
- If `challenge.media` is `None` but `challenge.raw_hhduc` is `Some(bytes)`, callers still have verbatim access to the bank's `HHD_UC` payload.
- Submit the user's TAN with `dialog.submit_tan(resume, &tan).await?`.

#### Retryable Invalid TAN (`9941`)

If the user mistypes the TAN and the bank returns `9941` without a fatal code (`9800`, `9210`, `9931`, `9943`, `9951`), `dialog.submit_tan` keeps the order alive and returns `Ok(Step::NeedTan { challenge, resume })` with:
- `challenge.rejected = Some(TanRejection { code, text, attempts_left })`
- Any updated `task_reference` / `challenge_text` / `valid_until` merged cleanly (preserving previous fields if the bank sent a minimal retry `HITAN`).

Prompt the user again using the **new** `resume` handle.

### 2. Decoupled pushTAN (`challenge.decoupled`)

Decoupled mode is detected strictly from bank return code `3955` (never guessed from `HITANS` alone, because decoupled TAN methods can fall back to manual TANs).

- Respect `challenge.not_before`: sleep or schedule your next poll at or after `not_before` (computed from `HITANS:7` `wait_before_first_poll` and `wait_before_next_poll`).
- Check `challenge.auto_polling_allowed`: if `Some(false)`, wait for explicit user confirmation ("I approved in my banking app") before polling.
- Call `dialog.poll(resume).await?`:
  - Sends `HKTAN:7` process `S` (or `HKTAN:6` process `2` for v6).
  - If the bank replies `3956` or `3957` (without `0020`), returns `Step::NeedTan` with updated `not_before`, `polls_remaining`, and a fresh `resume` token.
  - Enforces `HITANS` `max_polls` **before** sending a request, returning `FinTSError::DecoupledMaxPolls { max_polls }` without hitting the bank again.
  - Once approved, completes the underlying job (including continuing remaining `3040` transaction pages if paused mid-pagination) and returns `Step::Done`.

### 3. Cancelling a Pending Challenge

Call `dialog.cancel(resume).await?` to abort an active TAN challenge:
- `CancelOutcome::Cancelled` — bank acknowledged `HKTAN` `DE 7 = J`; dialog remains open for further orders.
- `CancelOutcome::NotSupportedByBank` — `HITANS` `cancel_allowed` is `false`; pending state is cleared locally without sending an unsupported cancellation segment.
- `CancelOutcome::DialogEnded` — bank ended the dialog (`9800`) during cancellation or it was already ended.

## Cross-Process Suspension (`freeze` / `thaw`)

Stateless web servers, background workers, and mobile apps can suspend an open dialog between requests:

1. Call `let paused: PausedDialog = dialog.freeze()?;`
   - Consumes `dialog` by value so the old process cannot reuse `next_message_number`.
   - Drops in-memory `Credentials`, zeroizing `Pin`.
   - Computes an advisory `paused.expires_at` strictly from bank `HIBPA` timeout metadata (`min_timeout.or(max_timeout)`) relative to `last_activity_at` — it does **not** incorporate `TanChallenge::valid_until`.
   - Preserves `Dialog::accounts()` (including `HKSPA`-enriched and dialog-only UPD v0 accounts) and any mid-pagination `PendingTransactionsState` (already-fetched pages and seen touchdown tokens).
   - Never serializes UPD v0 wire data into `paused.session_state.upd_wire`.
2. Serialize with `paused.to_json()?`, encrypt + authenticate the blob (AEAD / HMAC bound to user and tenant ID), and store it in your session store (Redis, database, keychain).
3. On the follow-up request, verify and decrypt the blob, deserialize with `PausedDialog::from_json(&json)?`, and restore via:
   ```rust
   use rs_fints::{BankClient, Credentials, Dialog, PausedDialog, PendingResume};

   fn restore_paused(
       json: &str,
       client: &BankClient,
       creds: &Credentials,
   ) -> rs_fints::Result<(Dialog, Option<PendingResume>)> {
       let paused = PausedDialog::from_json(json)?;
       let (dialog, pending) = Dialog::thaw(paused, client, creds)?;
       Ok((dialog, pending))
   }
   ```
   - `Dialog::thaw` rejects mismatched `blz`, `url`, or `user_id` with `FinTSError::ThawMismatch`. It does **not** enforce expiry: callers should check both `paused.expires_at` and `paused.pending_job.as_ref().and_then(|j| j.challenge().valid_until)` before resuming, and still handle bank-side `9951` (`ErrorCategory::TanExpired`) rejections.
   - `pending` is `Option<PendingResume>` (`Open`, `SepaAccounts`, `Balance`, or `Transactions`), carrying the exact typed `Resume<T>` token needed for `submit_tan`, `poll`, or `cancel`. `PendingResume::TanMedia` (and `PendingJobState::TanMedia`) is reserved: `fetch_tan_media` currently does not pause for interactive TAN and instead returns `FinTSError::UnsupportedOperation` if a bank challenges `HKTAB`.

### Security Contract for Persisted State

Both `SessionState` and `PausedDialog` are guaranteed **never** to contain a `Pin` or `Tan`. However, they contain `user_id`, `system_id`, `dialog_id`, account metadata, and (for paused transaction jobs) accumulated raw statement pages. Therefore:

- **Always encrypt and authenticate** serialized JSON blobs at rest using AEAD (e.g., AES-256-GCM or ChaCha20-Poly1305) with Associated Data bound to the authenticated user/tenant ID.
- **Never deserialize untrusted client-supplied JSON** directly into `SessionState::from_json` or `PausedDialog::from_json`.
- **Enforce single-use semantics** on stored `PausedDialog` records (delete or atomically consume on thaw) so concurrent requests cannot transmit duplicate FinTS `message_number` values.
