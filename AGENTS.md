# AGENTS.md

## Project overview
- **Vision:** Clean-room, standalone, pure-Rust FinTS 3.0 PIN/TAN library for German banking data across desktop, mobile, and servers. Prioritize financial correctness, privacy, interoperability, and maintainability over feature count; stay read-only by default, with any future payments strictly opt-in.
- **Open decisions:** Evaluate options against this vision: safety & financial fidelity → consumer needs → portability → evidence → maintenance cost. Recommend the best fit with trade-offs, verify against current code/tests (unverified ≠ broken), and ask before changing scope, safety guarantees, public API, or ownership.

## Dev environment tips
- Enable the pre-commit `cargo-deny` hook once per clone: `git config core.hooksPath .githooks`.
- `crates/{dummybank,diagnose,xtask}` are unpublished (`publish = false`). Keep `dummybank` as a path-only dev-dependency in `Cargo.toml` so `cargo package` strips it (RFC 2052), and keep `*.json` excluded.
- Run `cargo xtask update-docs` after changing built-in bank profiles or `fints-diagnose` CLI help; prefix doc-sync tests with `doc_check_`.
- Avoid intra-doc links to feature-gated items (`HttpTransport`, `trace`, `protocol`, `segments`, `wire`) from always-compiled modules (`--no-default-features` rustdoc builds with `-D warnings`).

## FinTS guardrails
- Keep the core sans-I/O with no internal sleeps, stdin prompts, or hardcoded DK Product ID.
- Preserve the `DialogCore` read-only segment allowlist, exact `rust_decimal::Decimal` amounts, `FetchCompleteness::PartialFailure`, and never persist UPD v0.
- Put bank deviations in declarative `BankProfile` / `Quirk` rules, never BLZ branches; `default_profile()` applies to all BLZs and specialized presets stay opt-in.

## Testing instructions
Full CI matrix: `.github/workflows/{ci,docs}.yml` and [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
# Lint & policy
cargo fmt --all -- --check
cargo clippy -p rs-fints --no-default-features -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo deny --all-features check

# Tests
cargo test -p rs-fints --lib --tests --no-default-features -- --skip doc_check_
cargo test -p rs-fints --lib --tests --no-default-features --features trace -- --skip doc_check_
cargo test --workspace --all-features
cargo test -p rs-fints <test_name>

# Docs & packaging
cargo xtask update-docs
RUSTDOCFLAGS="-D warnings" cargo doc -p rs-fints --no-deps --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo test --doc --workspace --all-features
cargo test --workspace --all-features --tests doc_check_
cargo package -p rs-fints --list
cargo package -p rs-fints --locked
```

## Security considerations
- `TraceMasker` is best effort: manually inspect masked traces (including Base64 payloads and free text like TAN device names) before sharing; never commit `*.json` traces.
- `SessionState` and `PausedDialog` JSON omit PIN/TAN, but callers must apply AEAD encryption, tenant isolation, and never deserialize untrusted client-supplied snapshots.
- Live bank tests require authorization and a caller-supplied DK Product ID; never deliberately test wrong PINs or TANs.
- Any future write/payment API must stay opt-in and never auto-retry uncertain outcomes.

## PR & release instructions
- Keep `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) between releases.
- For releases, remove `## [Unreleased]` and its reference link in a release-prep PR merged to `main` before tagging.
