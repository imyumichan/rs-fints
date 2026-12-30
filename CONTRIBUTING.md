# Contributing to `rs-fints`

Thank you for contributing to `rs-fints`. This guide covers local setup, coding standards, local CI verification, testing with `dummybank` and trace replay, and live bank compatibility reports.

## Prerequisites

- **Rust 1.88+** (Edition 2024) with `rustfmt` and `clippy` components installed
- **Git** (note: this repository uses Git SHA-256 object format)
- **[`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny)** (`cargo install cargo-deny --locked`), required by the local pre-commit hook and `cargo xtask ci`

## Codebase Navigation

See [docs/architecture.md](docs/architecture.md) for the 6-layer sans-I/O topology, module codemap, and architectural invariants.

At the top level, the workspace consists of the publishable core library in `src/`, unpublished workspace tools in `crates/{diagnose,dummybank,xtask}` (`publish = false`), integration/format/replay/property test suites in `tests/`, and published developer guides in `docs/`.

## Engineering & Security Rules

All contributions must uphold the crate's non-negotiable invariants:

1. **Compiler & lint invariants:** `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]` in non-test code (return structured `FinTSError` variants instead), and `#![warn(missing_docs)]` are enforced crate-wide.
2. **Pure-Rust TLS & dependency policy:** Never introduce dependencies on `openssl`, `openssl-sys`, or `native-tls`; all dependencies and licenses must satisfy [deny.toml](deny.toml) (enforced by [.githooks/pre-commit](.githooks/pre-commit) and CI).
3. **Architectural & protocol invariants:** Keep the core sans-I/O, preserve the `DialogCore` wire-level read-only segment allowlist, use exact `rust_decimal::Decimal` for amounts (never `f32`/`f64`, and never silently invent missing currencies or dates), and express bank deviations through declarative `BankProfile` / `Quirk` rules rather than ad-hoc BLZ branches. See [docs/architecture.md](docs/architecture.md) for the full specification.
4. **Secret hygiene & vulnerability reporting:** Never log, format, or serialize `Pin`, `Tan`, or unmasked wire buffers; redact sensitive identifiers (`Iban`, `UserId`, `SystemId`, `dialog_id`) in `Debug` implementations; and never commit real credentials, IBANs, or unmasked traces (checked by `cargo test -p xtask --test hygiene` and the pre-commit hook). See [SECURITY.md](SECURITY.md) for the full security policy and vulnerability disclosure process.
5. **Public API & Markdown documentation:**
   - Rustdoc must build warning-free (`RUSTDOCFLAGS="-D warnings"`) under both `--no-default-features` and `--workspace --all-features`. Avoid intra-doc links to feature-gated items (`HttpTransport`, `trace`, `protocol`, `segments`, `wire`) from always-compiled modules so `--no-default-features` stays warning-free.
   - Rust code blocks in [README.md](README.md), [docs/getting-started.md](docs/getting-started.md), [docs/sca-and-session-lifecycle.md](docs/sca-and-session-lifecycle.md), [docs/troubleshooting.md](docs/troubleshooting.md), and [crates/dummybank/README.md](crates/dummybank/README.md) are compiled as doctests via `#[cfg(doctest)]`.
   - Keep generated documentation synchronized with `cargo xtask update-docs` and verify with `cargo xtask check-docs` whenever built-in profiles or CLI flags change.
   - Name documentation synchronization and integrity tests with the `doc_check_` prefix so CI isolates them into [.github/workflows/docs.yml](.github/workflows/docs.yml) while local `cargo test` runs everything.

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

GitHub Actions defines the canonical CI matrix across two workflows:

- **CI** ([.github/workflows/ci.yml](.github/workflows/ci.yml)): workspace formatting, Clippy feature matrix, [deny.toml](deny.toml) policy and pure-Rust TLS bans, cross-platform tests across `rs-fints`, `dummybank`, `fints-diagnose`, and `xtask`, coverage, and packaged-crate verification.
- **Docs** ([.github/workflows/docs.yml](.github/workflows/docs.yml)): rustdoc (`-D warnings`), doctests across feature permutations, and `doc_check_*` synchronization and link-integrity checks.

### Enable the Local Pre-commit Hook

The repository hook at [.githooks/pre-commit](.githooks/pre-commit) runs `cargo deny --all-features check` and `cargo test -p xtask --test hygiene` before each commit. Install `cargo-deny` and enable the hook path once per clone:

```bash
cargo install cargo-deny --locked
git config core.hooksPath .githooks
```

The hook fails closed if `cargo-deny` is missing.

### Run Local CI Verification

Run the unified local verification command from the `rs-fints/` directory before opening a pull request:

```bash
cargo xtask ci
```

`cargo xtask ci` runs formatting, the Clippy feature matrix, `cargo deny`, the pure-Rust TLS check, workspace and hygiene tests across feature permutations, `cargo xtask check-docs`, rustdoc (`-D warnings`), doctests, `doc_check_*`, and `cargo package`.

To also exercise true `tooling`-off packaging (unpacking `target/package/rs-fints-*.crate` into a temporary directory and running unit and doc tests under `--no-default-features` and `--all-features`), follow the `package` job in [.github/workflows/ci.yml](.github/workflows/ci.yml). For running any individual check in isolation, refer to [.github/workflows/ci.yml](.github/workflows/ci.yml) and [.github/workflows/docs.yml](.github/workflows/docs.yml).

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
