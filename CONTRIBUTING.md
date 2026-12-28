# Contributing to `rs-fints`

Thank you for contributing to `rs-fints`. This guide covers local setup, coding standards, testing with `dummybank` and trace replay, and verification checks expected by CI.

## Prerequisites

- **Rust 1.88+** (Edition 2024) with `rustfmt` and `clippy` components installed
- Git (note: this repository uses Git SHA-256 object format)

## Workspace Layout

```text
rs-fints/
├── src/                  # Core library crate
│   ├── lib.rs            # Crate root: public API re-exports, feature gates, and Markdown doctests
│   ├── types.rs          # Shared validated domain types (Blz, Iban, Bic, Money, Account, Credentials, Clock)
│   ├── wire/             # Layer 1: FinTS 3.0 tokenizer, serializer, ISO-8859-1/CP1252, PIN/TAN envelope
│   ├── segments/         # Layer 2: Typed FinTS segment codecs
│   ├── protocol/         # Layer 3: BankClient, DialogCore, BPD/UPD, SessionState, TAN decision engine
│   ├── jobs/             # Layer 3: High-level caller API (synchronise, open, Dialog, Step<T>)
│   ├── formats/          # Layer 4: Exact-decimal CAMT.052, MT940/MT942, and DK :86: parsers
│   ├── banks/            # Layer 5: Declarative BankProfile, CsvBankDirectory, QuirkPipeline
│   ├── return_code.rs    # Layer 5: HIRMG/HIRMS parsing and priority selection
│   ├── error.rs          # Layer 5: FinTSError, BankError, ErrorCategory, TransportError
│   ├── secret.rs         # Layer 6: Zeroized Pin and Tan wrappers
│   ├── transport.rs      # Layer 6: Transport trait and rustls HttpTransport
│   └── trace.rs          # Layer 6: Structural trace masker, RecordingTransport, ReplayTransport
├── crates/
│   ├── diagnose/         # Unpublished read-only masked diagnostic CLI (fints-diagnose)
│   ├── dummybank/        # Unpublished in-process synthetic FinTS 3.0 server for tests
│   └── xtask/            # Unpublished workspace maintenance tasks (cargo xtask ...)
├── tests/                # Integration, E2E HTTP, format, replay, and property tests
└── docs/                 # Developer guides
```

## Engineering & Security Rules

All contributions must uphold the crate's non-negotiable invariants:

1. **No `unsafe` code:** `#![forbid(unsafe_code)]` is enabled crate-wide.
2. **No panics in library code:** `#![deny(clippy::unwrap_used, clippy::expect_used)]` applies to all non-test code. Return structured `FinTSError` variants instead.
3. **Pure-Rust TLS only:** Never introduce dependencies on `openssl`, `openssl-sys`, or `native-tls` (enforced by `deny.toml` and CI).
4. **Secret hygiene:**
   - Never log, format, or serialize `Pin`, `Tan`, or unmasked wire buffers containing credentials.
   - Redact sensitive identifiers (`Iban`, `UserId`, `SystemId`, `dialog_id`) in `Debug` implementations.
   - Never commit real banking credentials, IBANs, or unmasked traces.
5. **Exact financial values:**
   - Always use `rust_decimal::Decimal` for amounts — never `f32`/`f64`.
   - Never silently invent missing currencies or dates.
6. **Declarative bank quirks:**
   - Add bank-specific behavior through `BankProfile` (`src/banks/mod.rs`) or a composable `Quirk` (`src/banks/quirks.rs`), not ad-hoc `if blz == ...` checks inside protocol code.
7. **Public API & Markdown documentation:**
   - `#![warn(missing_docs)]` is enabled, and the `Docs` workflow runs rustdoc with `RUSTDOCFLAGS="-D warnings"` under `--no-default-features` and `--workspace --all-features`.
   - Avoid intra-doc links to feature-gated items (`HttpTransport`, `trace`, `protocol`, `segments`, `wire`) from always-compiled modules so `--no-default-features` rustdoc remains warning-free.
   - Rust code blocks in `README.md`, `docs/getting-started.md`, `docs/sca-and-session-lifecycle.md`, `docs/troubleshooting.md`, and `crates/dummybank/README.md` are compiled as doctests via `#[cfg(doctest)]`.
   - Keep generated documentation synchronized whenever profiles or CLI flags change:
     - `cargo xtask update-docs` refreshes both the built-in bank profiles table in [docs/troubleshooting.md](docs/troubleshooting.md) and the generated `--help` block in [crates/diagnose/README.md](crates/diagnose/README.md).
   - Name documentation synchronization and integrity tests with the `doc_check_` prefix so CI separates them into `.github/workflows/docs.yml` while local `cargo test` runs everything.

### Code-to-Documentation Checklist

When changing public APIs or protocol behavior, review the matching guides:

| Changed Area | Docs to Review / Refresh |
|---|---|
| `src/banks/` (profiles, quirks, directory) | Run `cargo xtask update-docs`; review [src/banks/mod.rs](src/banks/mod.rs), [docs/troubleshooting.md](docs/troubleshooting.md), [docs/getting-started.md](docs/getting-started.md), [README.md](README.md) |
| `src/protocol/`, `src/jobs/` (SCA, TAN, `freeze`/`thaw`) | [docs/sca-and-session-lifecycle.md](docs/sca-and-session-lifecycle.md), [docs/getting-started.md](docs/getting-started.md), [docs/architecture.md](docs/architecture.md) |
| `src/formats/` (CAMT.052, MT940, `:86:`) | [docs/getting-started.md](docs/getting-started.md), [docs/architecture.md](docs/architecture.md), [README.md](README.md) |
| `src/return_code.rs`, `src/error.rs` | [docs/troubleshooting.md](docs/troubleshooting.md), [docs/sca-and-session-lifecycle.md](docs/sca-and-session-lifecycle.md) |
| `crates/diagnose/` (CLI flags, subcommands, output) | Run `cargo xtask update-docs`; review [crates/diagnose/README.md](crates/diagnose/README.md) |
| `crates/dummybank/` (defaults, fixtures, helpers) | [crates/dummybank/README.md](crates/dummybank/README.md) |

## Running the Full CI Verification Suite Locally

GitHub Actions splits verification into two workflows — **CI** (`.github/workflows/ci.yml` for workspace formatting, Clippy, `deny.toml` policy/TLS bans, and cross-platform tests across `rs-fints`, `dummybank`, `fints-diagnose`, and `xtask`) and **Docs** (`.github/workflows/docs.yml` for rustdoc, doctests, and `doc_check_*` sync/link checks).

Run these commands from the `rs-fints/` directory before opening a pull request:

### Enable the Local Pre-commit Hook

The repository hook checks workspace dependency policies before each commit.
Install `cargo-deny` and enable the hook path once per clone:

```bash
cargo install cargo-deny --locked
git config core.hooksPath .githooks
```

The hook fails closed if `cargo-deny` is missing. To run its check manually:

```bash
cargo deny --all-features check
```

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. Clippy across core library and auxiliary crates
cargo clippy -p rs-fints --no-default-features -- -D warnings
cargo clippy -p fints-diagnose --all-targets --no-default-features -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 3. Pure-Rust TLS & dependency policy checks (entire workspace)
! cargo tree --workspace --all-features | grep -E '\b(openssl|openssl-sys|native-tls)\b'
# Dependency policy (also enforced by the local pre-commit hook and CI):
cargo deny --all-features check

# 4. Functional tests (core library + auxiliary crates)
cargo test -p rs-fints --lib --tests --no-default-features -- --skip doc_check_
cargo test -p rs-fints --lib --tests -- --skip doc_check_
cargo test -p rs-fints --lib --tests --no-default-features --features trace -- --skip doc_check_
cargo test -p rs-fints --lib --tests --all-features -- --skip doc_check_
cargo test -p dummybank --lib --tests --all-features -- --skip doc_check_
cargo test -p fints-diagnose --lib --bins --tests --no-default-features -- --skip doc_check_
cargo test -p fints-diagnose --lib --bins --tests --all-features -- --skip doc_check_
cargo test -p xtask --lib --bins --tests --all-features -- --skip doc_check_

# 5. Documentation checks (rustdoc, doctests including Markdown guides, doc_check_* sync tests)
RUSTDOCFLAGS="-D warnings" cargo doc -p rs-fints --no-deps --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc -p fints-diagnose --no-deps --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo test --doc -p rs-fints --no-default-features
cargo test --doc -p rs-fints
cargo test --doc -p rs-fints --no-default-features --features trace
cargo test --doc --workspace --all-features
cargo test --workspace --all-features --tests doc_check_

# 6. Packaged-crate verification (exercises true tooling-disabled unit & doc tests)
cargo package -p rs-fints --locked
# Unpack target/package/rs-fints-*.crate into a temp directory and run:
#   cargo test --manifest-path "$pkg_dir"/rs-fints-*/Cargo.toml --locked --no-default-features
#   cargo test --manifest-path "$pkg_dir"/rs-fints-*/Cargo.toml --locked --all-features
```

## Testing Patterns

- **Synthetic bank tests ([`crates/dummybank`](crates/dummybank/README.md)):** Prefer adding integration tests against `dummybank::DummyBank` for dialog flows, SCA states (`0030`, `3076`, `3955`, `3956`, `9075`, `9370`, `9941`, `9800`), pagination (`3040`), and `freeze`/`thaw`.
- **Masked trace replay (`trace` feature):** When fixing a real-bank parsing or protocol bug, capture a structurally masked trace via `RecordingTransport`, manually inspect the JSON (and Base64 payloads if needed) for any unexpected bank-specific PII before sharing or committing, and add an offline regression test using `ReplayTransport::from_json` (asserting `replay.remaining() == 0`). Note that `RecordingTransport` only records completed transport responses (not HTTP/TLS/network errors), and offline replay verifies protocol flow, canonical request structure, and statement parser structure — not exact financial arithmetic or live bank acceptance.
- **Property/fuzz tests (`proptest`):** Add property tests for wire tokenization, statement parsers, and trace masking edge cases (UTF-8 boundaries, escape sequences, malformed binary lengths).

## Testing with Your Bank

Real German FinTS 3.0 servers vary across banking backends in ways the specification does not always capture. Live read-only test reports — both working confirmations and failure reports — are one of the most valuable contributions you can make.

Reports are especially welcome for bank backends that are not yet live-verified, including:

- **Atruvia** (Volks- und Raiffeisenbanken, GLS Bank, Sparda-Banken, PSD Banken)
- **ING-DiBa** (including testing the opt-in `ing` preset)
- **Consorsbank** (including testing the opt-in `consorsbank` preset)
- **DKB** (including cross-fetch stability checks for the opt-in `dkb` preset)
- **Sparkassen** (Finanz Informatik), **Commerzbank**, and **HypoVereinsbank**

### Safety & Prerequisites

- **Strictly read-only:** `rs-fints` contains no payment or state-changing segments, and `DialogCore` enforces a wire-level read-only segment allowlist (`FinTSError::ReadOnlyViolation`) before network I/O.
- **Product ID policy:** `rs-fints` does not ship a FinTS Product ID. Only run live tests if you already have an authorized DK-registered Product ID (for example, for your own application or script) or your bank permits testing without one. Please **do not** file throwaway DK product registrations named `rs-fints`.

### How to Run a Read-Only Bank Probe

Use the workspace [`fints-diagnose`](crates/diagnose/README.md) CLI from the `rs-fints/` directory (on Unix terminals it prompts for your PIN without echoing it via `stty`; on Windows interactive terminals, set `FINTS_PIN`):

```bash
# 1. Probe BPD/UPD capabilities, TAN methods, and dialog open while saving a masked trace (0600 on Unix).
cargo run -p fints-diagnose -- \
  --blz <8-DIGIT-BLZ> --url <HTTPS-FINTS-URL> \
  --user <USER-ID> --product-id <YOUR-PRODUCT-ID> \
  --trace-out masked-trace.json \
  diagnose

# 2. Optional: also check accounts, balances, and a short transaction window.
cargo run -p fints-diagnose -- \
  --blz <8-DIGIT-BLZ> --url <HTTPS-FINTS-URL> \
  --user <USER-ID> --product-id <YOUR-PRODUCT-ID> \
  balance

cargo run -p fints-diagnose -- \
  --blz <8-DIGIT-BLZ> --url <HTTPS-FINTS-URL> \
  --user <USER-ID> --product-id <YOUR-PRODUCT-ID> \
  fetch --from 2026-12-01 --to 2026-12-26

# 3. Verify any saved masked trace replays cleanly offline without credentials.
cargo run -p fints-diagnose -- \
  --blz <8-DIGIT-BLZ> --replay masked-trace.json diagnose
```

### Privacy Check & Submitting Your Report

Before sharing anything publicly, inspect both the terminal output and any `masked-trace.json` file (see [docs/troubleshooting.md](docs/troubleshooting.md) for trace masking details):

- Confirm **no** PIN, TAN, user ID, IBAN, account number, personal name, or financial amounts remain.
- Review user-chosen **TAN device names** (such as `"Max's iPhone"`) and **bank free-text notices**, and redact them manually if they identify you.
- Do not intentionally test wrong PINs or wrong TANs against a real account (repeated failures can lock your online banking access).

Open a [Bank Compatibility Report](.github/ISSUE_TEMPLATE/bank-compatibility.yml) issue in either tier:

1. **Summary report (no trace file):** Bank name and BLZ, profile used, TAN/SCA method, which operations succeeded or failed, and sanitized `fints-diagnose diagnose` output / return codes.
2. **Reviewed masked trace (for offline CI replay):** Attach a manually inspected `masked-trace.json` that passes `--replay`. Promoting a built-in `BankProfile` from `ProfileMaturity::Provisional` to `ProfileMaturity::Verified` requires a reviewed offline replay fixture in CI.

## Commit Message Style

- Keep one logical change per commit.
- Use an imperative, capitalized subject line under 100 characters with no trailing period (e.g., `Add HITANS v7 decoupled polling timeout check`).
- Add a concise bulleted body (`- ...`, lines ≤ 80 chars) when explaining *why* or summarizing multi-file changes.

## License

`rs-fints` is dual-licensed under `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `rs-fints` by you, as defined in Section 5 of the Apache License, Version 2.0, shall be dual-licensed as above, without any additional terms or conditions.
