# rs-fints

[![crates.io](https://img.shields.io/crates/v/rs-fints.svg)](https://crates.io/crates/rs-fints)
[![docs.rs](https://docs.rs/rs-fints/badge.svg)](https://docs.rs/rs-fints)
[![CI](https://github.com/imyumichan/rs-fints/actions/workflows/ci.yml/badge.svg)](https://github.com/imyumichan/rs-fints/actions/workflows/ci.yml)
[![Docs](https://github.com/imyumichan/rs-fints/actions/workflows/docs.yml/badge.svg)](https://github.com/imyumichan/rs-fints/actions/workflows/docs.yml)
[![codecov](https://codecov.io/gh/imyumichan/rs-fints/graph/badge.svg)](https://codecov.io/gh/imyumichan/rs-fints)
[![MSRV: 1.88](https://img.shields.io/badge/MSRV-1.88-blue.svg)](Cargo.toml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-green.svg)](#license)

Clean-room, pure-Rust **FinTS 3.0 PIN/TAN** client library for German banks — **default to read-only by design**, **cross-platform**, **sans-I/O**, **zero `unsafe`**, and **dual-licensed `MIT OR Apache-2.0`**.

Built for **cross-platform desktop** (Linux, macOS, Windows), **mobile** (iOS/Android via FFI), **multi-tenant SaaS backends**, **local-first finance apps**, and **AI / accounting automation** that need exact German banking data without copyleft restrictions, C/OpenSSL build toolchains, or unintended money-moving capability.

---

## Why `rs-fints`?

- **Read-only by construction:** The default implementation supports account discovery, balances, and transaction retrieval, but contains no payment or state-changing segments. The outgoing message allowlist rejects any operation outside this read-only surface before transport or network I/O.
- **Cross-platform and permissive with a sans-I/O core:** The library is usable from desktop, mobile, server, and cloud applications. It uses pure-Rust `rustls` networking by default, has no C or OpenSSL dependency, and exposes a minimal transport interface for custom runtimes under `default-features = false`.
- **Stateless SCA across restarts with `freeze` / `thaw`:** Authentication and pagination advance through an explicit `Step<T>` state machine. An active dialog can be suspended as a serializable `PausedDialog` and resumed by another process or after mobile OS suspension, while the PIN is not retained in paused state.
- **Exact parsing with explicit completeness:** Financial amounts use exact decimal arithmetic rather than floating-point values. Statement formats preserve transaction structure and encoded text across supported character sets, while `FetchCompleteness` distinguishes complete results from bank-history truncation and partial failures instead of silently dropping data.
- **Hardened secret and transport hygiene:** `Pin` and `Tan` are zeroized on drop and redacted in `Debug`/`Display` output. The default transport requires HTTPS, rejects HTTP redirects, and blocks non-loopback or otherwise insecure endpoints rather than forwarding credentials to an unintended destination.
- **Clear licensing and operational boundaries:** The crate is dual-licensed under MIT or Apache-2.0 and does not bundle a Deutsche Kreditwirtschaft Product ID or a protected bank-directory export. Applications must register and supply their own product identity and may optionally load a bank directory.

---

## Features

- Synchronisation (`HKSYN:3` / `HISYN:4`) and BPD/UPD caching (`SessionState`)
- Two-step TAN method negotiation (`HITANS:5–7`, `HKTAN:6–7`) and TAN media discovery (`HKTAB:4–5`)
- Dialog initialization (`HKIDN:2`, `HKVVB:3`) with login SCA, `3076` exemptions, and `9075` auto-learning
- SEPA account discovery and enrichment (`HKSPA:1–3` / `HISPA:1–3`)
- Account balances (`HKSAL:5–7` / `HISAL:5–7`)
- Booked and pending transactions via ISO 20022 `CAMT.052.001.02`–`.08` (`HKCAZ:1`) or SWIFT `MT940`/`MT942` (`HKKAZ:5–7`) with `3040` pagination, cycle detection, and partial-failure preservation
- Cross-process dialog suspension and resumption (`Dialog::freeze` / `Dialog::thaw`)
- Best-effort structurally masked trace recording and deterministic offline replay (`trace` feature)

---

## Supported Segments & Statement Formats

| Area | FinTS Segments | Details |
|---|---|---|
| Dialog & Sync | `HKIDN:2`, `HKVVB:3`, `HKSYN:3`/`HISYN:4`, `HKEND:1` | Automatic BPD/UPD version tracking; UPD v0 is never persisted to disk |
| SCA / TAN | `HKTAN:6–7`/`HITAN:6–7`, `HKTAB:4–5`/`HITAB:4–5`, `HITANS:5–7` | Manual TAN, matrix/photoTAN & chipTAN flicker (`HHD_UC`), decoupled pushTAN polling, `9941` retries, `9075` single retry + learning, `3076` exemptions |
| Accounts | `HIUPD:6`, `HKSPA:1–3`/`HISPA:1–3` | Canonical `AccountKey` preserving subaccounts (`Unterkontomerkmal`) |
| Balances | `HKSAL:5–7`/`HISAL:5–7` | Exact `Decimal` booked, pending, credit line, and available amounts |
| Statements (CAMT) | `HKCAZ:1`/`HICAZ:1` | Streaming ISO 20022 `camt.052.001.02`–`.08`, UTF-8/UTF-16/ISO-8859-1/Windows-1252/ISO-8859-15 XML charset transcoding (verbatim `RawDocument` bytes), batch `<TxDtls>` preservation, opt-in collision-checked `booking_id` |
| Statements (MT940) | `HKKAZ:5–7`/`HIKAZ:5–7` | Windows-1252 `MT940`/`MT942`, cross-page chunk concatenation, DK `:86:` SEPA subtags (`EREF+`, `MREF+`, `CRED+`, `SVWZ+`, etc.) |

**Scope notes:** Write/payment operations are not yet implemented and will require explicit opt-in configuration when added. Legacy HBCI 2.x chipcard/RDH keyfiles, GUI/prompt widgets, credential vaults, and shipping a DK Product ID are out of scope.

---

## Installation & Prerequisites

Minimum Supported Rust Version (MSRV): **Rust 1.88** (Edition 2024).

```toml
[dependencies]
# Default: includes pure-Rust HTTPS transport (reqwest + rustls)
rs-fints = "0.1"
```

For a pure sans-I/O build (supplying your own `Transport`, e.g. for mobile FFI or custom runtimes):

```toml
[dependencies]
rs-fints = { version = "0.1", default-features = false }
```

### Cargo Features

| Feature | Default | Description |
|---|---|---|
| `http` | **Yes** | Built-in `HttpTransport` (`reqwest` + `rustls`, Base64 framing, redirect blocking, strict `https://`). |
| `trace` | No | Enables `rs_fints::trace`: best-effort structural trace masker (`mask_fints_message`, `TraceMasker`), `RecordingTransport`, and `ReplayTransport`. |
| `tooling` | No | Exposes low-level `protocol`, `segments`, and `wire` modules for diagnostics, custom codecs, and test harnesses. |

### Prerequisite: DK FinTS Product ID

German FinTS 3.0 servers require every end-user application to send a **Deutsche Kreditwirtschaft (DK)** registered Product ID (`ProductId`, 1–25 chars) and version (`ProductVersion`, 1–5 chars) in `HKVVB:3`. Register your application with the DK FinTS registration service before connecting to production bank endpoints — `rs-fints` requires callers to pass their own `ProductId` and never hardcodes one.

---

## Quick Start

`rs-fints` never sleeps internally, reads stdin, or invokes hidden callbacks. Every job that can require Strong Customer Authentication returns `Step<T>` (`Step::Done` or `Step::NeedTan`).

```rust
use std::time::Duration;
use rs_fints::{
    BankClient, BankConfig, Blz, Credentials, DateRange, FetchOptions, Pin,
    ProductId, ProductVersion, SessionState, Step, Tan, UserId, fetch_tan_media,
    open, synchronise,
};

async fn fetch_account_data() -> rs_fints::Result<SessionState> {
    let blz = Blz::new("12030000")?;
    let bank = BankConfig::new(blz.clone(), "https://fints.example/fints")?;

    // With the default `http` feature, `build()` uses a hardened rustls HttpTransport.
    let client = BankClient::builder(
        ProductId::new("MYAPP0001")?,
        ProductVersion::new("1.0")?,
        bank,
    )
    .build()?;

    let creds = Credentials::new(UserId::new("alice")?, Pin::new("12345")?);

    // 1. Load persisted SessionState or create a fresh one, then synchronise if needed.
    let mut state = SessionState::new(blz, creds.user_id.clone());
    if !state.can_skip_sync() {
        state = synchronise(&client, &creds, &state).await?.value;
    }

    // 2. Pick a two-step TAN method (from 3920) and discover a TAN medium if required.
    if state.tan_method.is_none() {
        if let Some(sf) = state.allowed_security_functions.first().cloned() {
            let needs_medium = state
                .bpd()?
                .and_then(|b| b.tan_method(&sf).map(|m| m.needs_tan_medium()))
                .unwrap_or(false);

            if needs_medium {
                let (media, updated) = fetch_tan_media(&client, &creds, &state, &sf).await?.value;
                state = updated;
                state.tan_medium = media.first().map(|m| m.name.clone());
            }
            state.tan_method = Some(sf);
        }
    }

    // 3. Open a normal dialog and drive any login SCA challenge.
    let (mut dialog, mut open_step) = open(&client, &creds, &state).await?;
    let opened = loop {
        match open_step {
            Step::Done(done) => break done.value,
            Step::NeedTan { challenge, resume } => {
                if challenge.decoupled {
                    // Wait until `challenge.not_before` (if set) before polling.
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    open_step = dialog.poll(resume).await?;
                } else {
                    // Prompt the user with `challenge.challenge_text` / `challenge.media`.
                    let tan = Tan::new("123456")?;
                    open_step = dialog.submit_tan(resume, &tan).await?;
                }
            }
            _ => return dialog.end().await,
        }
    };

    // 4. Query balances and transactions on the first discovered account.
    if let Some(account) = opened.accounts.first().cloned() {
        if let Step::Done(balance) = dialog.balance(&account).await? {
            println!("Booked: {} {}", balance.value.booked.money.amount, balance.value.booked.money.currency);
        }

        if let Step::Done(stmt) = dialog
            .transactions(&account, DateRange::unbounded(), FetchOptions::default())
            .await?
        {
            println!(
                "Fetched {} transactions ({:?})",
                stmt.value.transactions.len(),
                stmt.value.completeness
            );
        }
    }

    // 5. Always close cleanly with HKEND:1 and persist the returned SessionState.
    dialog.end().await
}
```

### Stateless / Cross-Process Resume (`freeze` / `thaw`)

For web APIs, serverless functions, or mobile apps where the process cannot stay open while waiting for a user TAN or pushTAN approval:

```rust
use rs_fints::{
    BankClient, Credentials, Dialog, FinTSError, PausedDialog, PendingResume, ResumableJob,
    Resume, Step, Tan,
};

// Request 1: freeze the open dialog when Step::NeedTan is returned.
fn pause_for_user(dialog: Dialog) -> rs_fints::Result<String> {
    let paused = dialog.freeze()?;
    // SECURITY: encrypt & authenticate this JSON (AEAD bound to user/tenant ID) before storing.
    paused.to_json()
}

async fn advance<T: ResumableJob>(
    dialog: &mut Dialog,
    resume: Resume<T>,
    tan: Option<&Tan>,
) -> rs_fints::Result<bool> {
    let step = match tan {
        Some(tan) => dialog.submit_tan(resume, tan).await?,
        None => dialog.poll(resume).await?,
    };
    Ok(matches!(step, Step::NeedTan { .. }))
}

// Request 2: thaw on another worker, submit the user's TAN (Some) or poll decoupled status (None).
// Returns Ok(Some(re_frozen_json)) if another TAN / poll round is still needed, or Ok(None) once closed.
async fn resume_after_user_input(
    paused_json: &str,
    client: &BankClient,
    creds: &Credentials,
    tan: Option<&Tan>,
) -> rs_fints::Result<Option<String>> {
    let paused = PausedDialog::from_json(paused_json)?;
    let (mut dialog, pending) = Dialog::thaw(paused, client, creds)?;

    let still_pending = match pending {
        // After Open completes, callers can also run jobs (e.g., balance/transactions) before closing.
        Some(PendingResume::Open(resume)) => advance(&mut dialog, resume, tan).await?,
        Some(PendingResume::SepaAccounts(resume)) => advance(&mut dialog, resume, tan).await?,
        Some(PendingResume::Balance(resume)) => advance(&mut dialog, resume, tan).await?,
        Some(PendingResume::Transactions(resume)) => advance(&mut dialog, resume, tan).await?,
        None => false,
        _ => {
            return Err(FinTSError::UnsupportedOperation(
                "unsupported pending resume variant".into(),
            ));
        }
    };

    if still_pending {
        return Ok(Some(dialog.freeze()?.to_json()?));
    }
    let _updated_session = dialog.end().await?;
    Ok(None)
}
```

`Dialog::freeze` consumes `Dialog` by value (preventing FinTS message-number reuse) and drops `Credentials` (zeroizing `Pin`). `Dialog::thaw` strictly verifies format tags plus `blz`, `url`, and `user_id`.

---

## Developer & Testing Tools

The workspace ships three unpublished companion crates (`publish = false`) covering debugging, testing, and documentation maintenance — keeping the published `rs-fints` crate a pure protocol library with zero CLI, test-server, or maintenance-script dependencies:

| Tool | Role | Use Case | Guide |
|---|---|---|---|
| **`fints-diagnose`** (`crates/diagnose`) | Client-side probe & replay CLI | Inspect a real bank's BPD/UPD capabilities, test `accounts`/`balance`/`fetch`, record masked traces, and replay traces offline without credentials | [crates/diagnose/README.md](crates/diagnose/README.md) |
| **`dummybank`** (`crates/dummybank`) | Server-side synthetic FinTS 3.0 bank | Run deterministic, 100% offline integration tests in memory covering SCA, `9075`/`9370`/`9941`/`9800`, `3040` pagination, and strict wire validation | [crates/dummybank/README.md](crates/dummybank/README.md) |
| **`xtask`** (`crates/xtask`) | Workspace maintenance tasks | Refresh generated Markdown documentation sections (`cargo xtask update-docs`) and check doc synchronization in CI | [crates/xtask/README.md](crates/xtask/README.md) |

### Client-Side Debugging: Diagnostic CLI (`fints-diagnose`)

Probe bank capabilities, export versioned `"fints-diagnose/1"` JSON, capture best-effort structurally masked traces (`0600` on Unix, flushed even on error), and replay them offline. Run from the workspace root with your own bank settings and registered Product ID (on Unix terminals, the CLI prompts for the PIN without echoing it via `stty`; on Windows interactive terminals, set `FINTS_PIN`):

```bash
# Inspect capabilities and save a masked trace (0600 on Unix).
cargo run -p fints-diagnose -- \
  --blz 12030000 --url https://fints.example/fints \
  --user alice --product-id MYAPP0001 \
  --trace-out masked-trace.json \
  diagnose

# Fetch transactions as versioned JSON ("fints-diagnose/1").
cargo run -p fints-diagnose -- \
  --blz 12030000 --directory fints_institute.csv \
  --user alice --product-id MYAPP0001 --json \
  fetch --from 2026-01-01 --to 2026-03-31

# Replay a captured masked trace offline without credentials.
cargo run -p fints-diagnose -- --blz 12030000 --replay masked-trace.json diagnose
```

See the [diagnostic CLI guide](crates/diagnose/README.md) for all subcommands, options, exit codes, and privacy guidance, or run `cargo run -p fints-diagnose -- --help`.

### Server-Side Testing: Synthetic Bank (`dummybank`)

[`crates/dummybank`](crates/dummybank/README.md) implements `rs_fints::Transport` in memory so you can test dialog flows, SCA transitions (`0030`, `3076`, `3955`/`3956`, `9075`, `9370`, `9941`, `9800`), `freeze`/`thaw`, and multi-page `3040` CAMT/MT940 pagination offline with zero network calls or real bank credentials. It also strictly validates outgoing `HNHBK` lengths, `HNVSK`/`HNVSD` envelopes, sequential segment numbering, `HNSHK`/`HNSHA` control references, and `HNHBS` message numbers.

```bash
# Run the offline verification suite (including dummybank-backed integration tests)
cargo fmt --all -- --check
cargo clippy -p rs-fints --no-default-features -- -D warnings
cargo clippy -p fints-diagnose --all-targets --no-default-features -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc -p rs-fints --no-deps --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc -p fints-diagnose --no-deps --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo test -p rs-fints --no-default-features
cargo test -p rs-fints
cargo test -p rs-fints --no-default-features --features trace
cargo test -p fints-diagnose --no-default-features
cargo test --workspace --all-features
cargo test --workspace --all-features --tests doc_check_
```

See the [dummybank guide](crates/dummybank/README.md) for configuration builders, default fixtures, and assertion helpers (`recorded_requests()`, `all_dialogs_ended()`), and [CONTRIBUTING.md](CONTRIBUTING.md#running-the-full-ci-verification-suite-locally) for the full split CI matrix.

---

## Bank Profiles, Directory Lookup & Quirks

- **Declarative opt-in profiles (`rs_fints::banks`):** The generic `default_profile()` is always used unless you set a profile explicitly; the BLZ never selects one. `default_profile()` carries `ProfileMaturity::Verified` (verified in live read-only runs against 1822direkt, norisbank, and comdirect), while `ing`, `consorsbank`, and `dkb` are unverified `ProfileMaturity::Provisional` opt-in presets applied only via `BankConfig::with_profile` or `BankClientBuilder::with_profile`.
- **Bank directory (`CsvBankDirectory`):** Load either a simple 4-column `blz;bic;name;url` CSV or a DK `fints_institute.csv` export.
- **3-stage `QuirkPipeline`:** Hook outgoing requests, raw responses, and unwrapped `HNVSD` payloads without modifying the strict wire tokenizer.

---

## Security & Reliability Guarantees

- `#![forbid(unsafe_code)]` across the workspace
- `#![deny(clippy::unwrap_used, clippy::expect_used)]` in all library code
- **Read-only protocol allowlist:** `DialogCore` rejects any outgoing segment outside the read-only FinTS allowlist (`FinTSError::ReadOnlyViolation`) before envelope wrapping or network I/O
- **Zeroized secrets:** `Pin` and `Tan` wipe memory on drop, redact `Debug`/`Display`, and do not implement `serde::Serialize`
- **PIN/TAN in transit:** The default `HttpTransport` encrypts FinTS requests with HTTPS and verifies the server certificate. Verify the bank endpoint independently; a trusted TLS-intercepting proxy can read requests. Custom transports must provide their own equivalent protection.
- **Pure-Rust TLS only:** `reqwest` with `rustls-tls`; `openssl`, `openssl-sys`, and `native-tls` are denied via `deny.toml` and CI
- **Redirect blocking:** `HttpTransport` unconditionally rejects all `3xx` redirects (`TransportErrorKind::RedirectBlocked`) so PIN-bearing POST bodies are never re-sent
- **Strict HTTPS:** non-`https://` URLs are rejected before any bytes are transmitted (non-HTTP(S) schemes and non-loopback `http://` are unconditionally blocked; plaintext `http://` to loopback `127.0.0.1`, `[::1]`, or `localhost` requires explicit opt-in via `HttpTransport::allow_insecure_loopback_for_tests`)
- **Exact decimal arithmetic:** all monetary values use `rust_decimal::Decimal` with zero floating-point conversion and no silently invented currencies or dates

---

## Tested Banks

| Bank / affiliation | Profile | Sync & `HKTAB` | Login SCA | Accounts | Balance | Transactions | Last Tested |
|---|---|---|---|---|---|---|---|
| **1822direkt (Frankfurter Sparkasse)** | `default` | ✅ | ✅ | ✅ | ✅ | ✅ | 2026-12 |
| **norisbank (Deutsche Bank Group)** | `default` | ✅ | ✅ | ✅ | ✅ | ✅ | 2026-12 |
| **comdirect (Commerzbank brand)** | `default` | ✅ | ✅ | ✅ | ✅ | ✅ | 2026-12 |

`✅` indicates a live read-only run using `default_profile()` covering synchronisation and TAN media discovery (`HKSYN`/`HKTAB`), login SCA (`open`), account discovery (`HIUPD`/`HKSPA`), balances (`HKSAL`), and statement retrieval (`HKCAZ`/`HKKAZ`).

Other German FinTS 3.0 PIN/TAN banks often work out of the box through dynamic BPD/UPD negotiation. If you test `rs-fints` with another bank, please share your result using the [live bank testing guide](CONTRIBUTING.md#testing-with-your-bank).

---

## Documentation

- **API Reference:** [docs.rs/rs-fints](https://docs.rs/rs-fints) (local preview: `cargo doc --no-deps --all-features --open`)
- **Crate:** [crates.io/crates/rs-fints](https://crates.io/crates/rs-fints)
- **Developer Guides:**
  - [Getting Started](docs/getting-started.md) — end-to-end integration walkthrough
  - [SCA & Session Lifecycle](docs/sca-and-session-lifecycle.md) — TAN state machine, decoupled polling, `9075`/`9941` handling, and `freeze`/`thaw`
  - [Architecture](docs/architecture.md) — 6-layer crate topology, sans-I/O boundary, wire/envelope framing, and statement parsers
  - [Troubleshooting `rs-fints` Integrations](docs/troubleshooting.md) — selected return-code handling, integration errors, masked trace recording, and bank quirks
- **Tools:**
  - [Diagnostic CLI (`fints-diagnose`)](crates/diagnose/README.md) — client-side bank probing, masked traces, and offline replay
  - [Synthetic Bank (`dummybank`)](crates/dummybank/README.md) — server-side in-process FinTS 3.0 test harness
  - [Workspace Maintenance (`xtask`)](crates/xtask/README.md) — generated documentation refresh (`cargo xtask update-docs`)
- **Changelog:** see [CHANGELOG.md](CHANGELOG.md)
- **Contributing:** see [CONTRIBUTING.md](CONTRIBUTING.md)

---

## License

Licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT License ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `rs-fints` by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
