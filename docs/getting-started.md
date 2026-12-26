# Getting Started with `rs-fints`

This guide walks through integrating `rs-fints` into a Rust application from initial bank configuration to persisted session state, balance retrieval, and paginated transaction fetching.

## 1. Prerequisites

1. **Rust 1.88+** (Edition 2024).
2. **DK FinTS Product ID:** Every FinTS 3.0 client must identify itself in `HKVVB:3` using a Product ID (`ProductId`, 1–25 characters) and version (`ProductVersion`, 1–5 characters) registered with Deutsche Kreditwirtschaft (DK).
3. **Bank Endpoint URL & BLZ:** Obtain the 8-digit German Bankleitzahl (`Blz`) and HTTPS FinTS PIN/TAN URL from your own bank list or a DK `fints_institute.csv` export.

## 2. Adding the Dependency

> **Pre-release note:** `v0.1.0` is currently `[Unreleased]` and not yet published on crates.io. Until it is published, depend on the Git repository instead: `rs-fints = { git = "https://github.com/imyumichan/rs-fints" }` (add `, default-features = false` for a sans-I/O build).

Default build with built-in pure-Rust HTTPS (`reqwest` + `rustls`):

```toml
[dependencies]
rs-fints = "0.1"
```

Sans-I/O build (bring your own `Transport`):

```toml
[dependencies]
rs-fints = { version = "0.1", default-features = false }
```

## 3. Resolving Bank Endpoints and Building `BankClient`

You can configure a bank directly or look it up from a semicolon-delimited CSV directory (`CsvBankDirectory` accepts both a 4-column `blz;bic;name;url` format and DK `fints_institute.csv` exports):

```rust
use rs_fints::{
    BankClient, BankConfig, BankDirectory, Blz, CsvBankDirectory, ProductId, ProductVersion,
};

fn build_client_from_csv(csv_bytes: &[u8], raw_blz: &str) -> rs_fints::Result<BankClient> {
    let dir = CsvBankDirectory::from_reader(csv_bytes)?;
    let blz = Blz::new(raw_blz)?;
    let entry = dir.lookup(&blz).ok_or_else(|| {
        rs_fints::FinTSError::InvalidConfig(format!("unknown BLZ {blz}"))
    })?;

    let bank = BankConfig::new(entry.blz.clone(), entry.fints_url.clone())?;
    BankClient::builder(
        ProductId::new("MYAPP0001")?,
        ProductVersion::new("1.0")?,
        bank,
    )
    .build()
}
```

`BankClient::builder` uses the generic `default_profile()` unless you set one with `.with_profile(...)` (for example the unverified opt-in presets `ing()`, `consorsbank()`, or `dkb()`), and installs `QuirkPipeline::default_tolerant()`. The BLZ never selects a profile. `default_profile()` carries `ProfileMaturity::Verified` (verified in live read-only runs against 1822direkt, norisbank, and comdirect), while opt-in presets remain `ProfileMaturity::Provisional`; inspect the effective profile via `client.profile()`. You can override the remaining defaults with `.with_quirks(...)`, `.with_transport(...)`, or `.with_clock(...)`.

## 4. Synchronising Once (`synchronise`)

Before opening a normal two-step dialog for a new user/bank pair, call `synchronise`:

```rust
use rs_fints::{BankClient, Credentials, SessionState, synchronise};

async fn ensure_synced(
    client: &BankClient,
    creds: &Credentials,
    mut state: SessionState,
) -> rs_fints::Result<SessionState> {
    if !state.can_skip_sync() {
        let completed = synchronise(client, creds, &state).await?;
        state = completed.value;
        // Surface or log any non-fatal 3xxx notices in `completed.notices`.
    }
    Ok(state)
}
```

What `synchronise` does:
- Opens a temporary PIN-only (`"999"`) dialog sending `HKIDN:2` + `HKVVB:3` + `HKSYN:3`.
- Captures the bank-assigned `SystemId` (`HISYN:4`), caches BPD and UPD (excluding dialog-only UPD v0 per Formals C.3.2.3), records `3920` allowed security functions, and updates `user_id` (saving `previous_user_id`) if the bank reports `3072`.
- Always closes the temporary dialog with `HKEND:1`.

> **Important:** Persist `SessionState` (`state.to_json()`) after synchronisation and after every dialog closes so you reuse the same `system_id` and cached BPD/UPD on subsequent runs. Encrypt and authenticate the JSON blob before storing it (see [SCA & Session Lifecycle](sca-and-session-lifecycle.md)).

## 5. Selecting a TAN Method and TAN Medium

After `synchronise`, inspect `state.allowed_security_functions` (from `3920`) and the parsed `Bpd` (`state.bpd()?`) to present the user's available two-step TAN methods:

```rust
use rs_fints::{BankClient, Credentials, SessionState, fetch_tan_media};

async fn configure_tan(
    client: &BankClient,
    creds: &Credentials,
    mut state: SessionState,
) -> rs_fints::Result<SessionState> {
    let Some(sf) = state.allowed_security_functions.first().cloned() else {
        return Ok(state);
    };

    let bpd = state.bpd()?;
    let needs_medium = bpd
        .as_ref()
        .and_then(|b| b.tan_method(&sf))
        .is_some_and(|m| m.needs_tan_medium());

    if needs_medium && state.tan_medium.is_none() {
        let completed = fetch_tan_media(client, creds, &state, &sf).await?;
        let (media, updated_state) = completed.value;
        state = updated_state;
        // Let the user choose among `media` (each has `.name`, `.class`, `.status`, `.mobile_masked`).
        state.tan_medium = media.first().map(|m| m.name.clone());
    }

    state.tan_method = Some(sf);
    Ok(state)
}
```

Note: `fetch_tan_media` runs in its own short-lived dialog (`HKTAB:4/5` + `HKTAN` process `4` without `tan_medium_name` in DE 11) and closes cleanly with `HKEND:1`.

## 6. Opening a Dialog and Running Jobs

1. Call `open(&client, &creds, &state)` → returns `(Dialog, Step<Opened>)`.
2. If `Step::NeedTan` is returned, complete login SCA via `dialog.submit_tan` or `dialog.poll` (see [SCA & Session Lifecycle](sca-and-session-lifecycle.md)).
3. Optionally call `dialog.fetch_sepa_accounts()` (`HKSPA:1–3`) if `opened.accounts` lacks IBANs or BICs (for example on banks that only return national accounts in `HIUPD`).
4. Call `dialog.balance(&account)` (`HKSAL:5–7`) and `dialog.transactions(&account, range, FetchOptions::default())` (`HKCAZ:1` preferred, falling back to `HKKAZ:5–7`).
5. Always inspect `StatementResult::completeness`:
   - `FetchCompleteness::Complete` — all pages fetched within the bank's history window.
   - `FetchCompleteness::TruncatedByBankHistory { days_stored }` — requested `DateRange::from` predates the bank's advertised retention window.
   - `FetchCompleteness::PartialFailure { pages_fetched, error }` — page $k > 1$ failed (network, bank error, cycle, `max_pages` cap, malformed continuation response, or a `3040` without a touchdown token); all previously fetched transactions and raw documents are preserved.
6. Close cleanly with `let updated_state = dialog.end().await?;` and persist `updated_state`.

## 7. Working with Statement Results

- Every `Transaction::amount` is a signed exact `rust_decimal::Decimal` (negative = debit, positive = credit) with original decimal scale preserved.
- `Transaction::currency` is `Option<Currency>` — `rs-fints` never guesses `"EUR"` when omitted by the bank.
- `Transaction::booking_date` and `value_date` remain `Option<Date>`. For pending CAMT entries missing both dates, `<Rpt><CreDtTm>` is placed in `report_date_fallback` rather than overwriting `booking_date`.
- CAMT.052 XML documents declaring non-UTF-8 charsets (such as `ISO-8859-1`, `Windows-1252`, `ISO-8859-15`, or UTF-16) are transcoded strictly to UTF-8 during parsing, while `StatementResult::raw_documents` always retains the bank's verbatim wire bytes for auditing or archival.
- Multi-`<TxDtls>` CAMT batch entries preserve every child detail in `Transaction::batch_details`.
- `Transaction::booking_id` defaults to `None` under `default_profile()` (`BookingIdSource::None`). When you opt into `BookingIdSource::CamtEntryAcctSvcrRef` (for example via the unverified `dkb()` preset or a custom `BankProfile`), `booking_id` is populated **only** for `TransactionStatus::Booked` CAMT entries (pending entries and MT940 entries stay `None`), and any colliding `booking_id` values within a single fetch are cleared to `None`. `Transaction::bank_reference` always retains the raw CAMT `<AcctSvcrRef>` or MT940 `:61:` bank reference.
