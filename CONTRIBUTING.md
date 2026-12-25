# Contributing to `rs-fints`

Thank you for contributing to `rs-fints`. This guide covers local setup, coding standards, testing with `dummybank` and trace replay, and verification checks expected by CI.

## Prerequisites

- **Rust 1.88+** (Edition 2024) with `rustfmt` and `clippy` components installed
- Git (note: this repository uses Git SHA-256 object format)

## Workspace Layout

```text
rs-fints/
├── src/                  # Core library crate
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
   - Rust code blocks in `README.md`, `docs/getting-started.md`, `docs/troubleshooting.md`, and `crates/dummybank/README.md` are compiled as doctests via `#[cfg(doctest)]`.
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

GitHub Actions splits verification into three workflows — **CI** (`.github/workflows/ci.yml` for core `rs-fints`), **Crates** (`.github/workflows/crates.yml` for `dummybank`, `fints-diagnose`, and `xtask`), and **Docs** (`.github/workflows/docs.yml` for rustdoc, doctests, and `doc_check_*` sync/link checks).

Run these commands from the `rs-fints/` directory before opening a pull request:

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. Clippy across core library and auxiliary crates
cargo clippy -p rs-fints --no-default-features -- -D warnings
cargo clippy -p fints-diagnose --all-targets --no-default-features -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings

# 3. Pure-Rust TLS check (entire workspace)
! cargo tree --workspace --all-features | grep -E '\b(openssl|openssl-sys|native-tls)\b'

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
```

## Testing Patterns

- **Synthetic bank tests ([`crates/dummybank`](crates/dummybank/README.md)):** Prefer adding integration tests against `dummybank::DummyBank` for dialog flows, SCA states (`0030`, `3076`, `3955`, `3956`, `9075`, `9370`, `9941`, `9800`), pagination (`3040`), and `freeze`/`thaw`.
- **Masked trace replay (`trace` feature):** When fixing a real-bank parsing or protocol bug, capture a structurally masked trace via `RecordingTransport`, manually inspect the JSON (and Base64 payloads if needed) for any unexpected bank-specific PII before sharing or committing, and add an offline regression test using `ReplayTransport::from_json` (asserting `replay.remaining() == 0`). Note that `RecordingTransport` only records completed transport responses (not HTTP/TLS/network errors), and offline replay verifies protocol flow, canonical request structure, and statement parser structure — not exact financial arithmetic or live bank acceptance.
- **Property/fuzz tests (`proptest`):** Add property tests for wire tokenization, statement parsers, and trace masking edge cases (UTF-8 boundaries, escape sequences, malformed binary lengths).

## Commit Message Style

- Keep one logical change per commit.
- Use an imperative, capitalized subject line under 100 characters with no trailing period (e.g., `Add HITANS v7 decoupled polling timeout check`).
- Add a concise bulleted body (`- ...`, lines ≤ 80 chars) when explaining *why* or summarizing multi-file changes.

## License

`rs-fints` is dual-licensed under `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in `rs-fints` by you, as defined in Section 5 of the Apache License, Version 2.0, shall be dual-licensed as above, without any additional terms or conditions.
