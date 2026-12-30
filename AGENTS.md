# AGENTS.md

## Vision & open decisions
- **Vision:** Clean-room, standalone, pure-Rust FinTS 3.0 PIN/TAN library, read-only by default (any future payments strictly opt-in). Prioritize financial correctness, privacy, interoperability, and maintainability over feature count.
- **Open-decision heuristic:** Evaluate options as safety & financial fidelity → consumer needs → portability → evidence → maintenance cost. Verify against current code/tests (unverified ≠ broken), recommend the best fit with trade-offs, and ask before changing scope, safety guarantees, public API, or ownership.

## FinTS guardrails
- Architecture reference: [docs/architecture.md](docs/architecture.md).
- **Sans-I/O core:** Keep the core free of internal sleeps, stdin prompts, and hardcoded DK Product IDs.
- **Safety & financial fidelity:** Preserve the `DialogCore` read-only segment allowlist, exact `rust_decimal::Decimal` amounts, and `FetchCompleteness::PartialFailure`; never persist UPD v0.
- **Declarative bank profiles:** Express bank deviations in declarative `BankProfile` / `Quirk` rules — never BLZ branches. `default_profile()` applies to all BLZs; specialized presets stay opt-in.

## Packaging & doc traps
- Enable the local pre-commit hook once per clone: `git config core.hooksPath .githooks`.
- `crates/{dummybank,diagnose,xtask}` are unpublished (`publish = false`); keep `dummybank` as a path-only dev-dependency in [Cargo.toml](Cargo.toml) so `cargo package` strips it (RFC 2052), and keep `*.json` excluded.
- Run `cargo xtask update-docs && cargo xtask check-docs` after changing built-in bank profiles or `fints-diagnose` CLI help; prefix doc-sync tests with `doc_check_`.
- Avoid intra-doc links to feature-gated items (`HttpTransport`, `trace`, `protocol`, `segments`, `wire`) from always-compiled modules (`--no-default-features` rustdoc runs with `-D warnings`).

## Testing instructions
Full CI matrix: [.github/workflows/ci.yml](.github/workflows/ci.yml), [.github/workflows/docs.yml](.github/workflows/docs.yml), and [CONTRIBUTING.md](CONTRIBUTING.md).

- `cargo xtask ci` — full local CI, docs, hygiene, and packaging suite
- `cargo xtask update-docs && cargo xtask check-docs` — regenerate and verify synced docs
- `cargo test -p xtask --test hygiene` — secret-exposure, IBAN, and HNSHA hygiene checks
- `cargo test -p rs-fints <test_name>` — run a targeted library or integration test

## Security redlines
- Disclosure policy and threat model: [SECURITY.md](SECURITY.md).
- **Secret exposure:** Confine `.expose()` to [src/wire/envelope.rs](src/wire/envelope.rs) (enforced by `cargo test -p xtask --test hygiene`).
- **Trace masking:** `TraceMasker` is best-effort — manually inspect masked traces (including Base64 payloads and TAN device names) before sharing, and never commit `*.json` traces.
- **Snapshot persistence:** `SessionState` and `PausedDialog` JSON omit PIN/TAN, but callers must AEAD-encrypt snapshots with tenant isolation and never deserialize untrusted client-supplied snapshots.
- **Live banks & future writes:** Live bank tests require authorization and a caller-supplied DK Product ID, and must never deliberately test wrong PINs or TANs. Future write/payment APIs must stay opt-in and never auto-retry uncertain outcomes.

## PR & release instructions
- Use imperative, capitalized commit subjects (<100 chars, no trailing period).
- Keep `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) between releases; remove `## [Unreleased]` and its reference link in a release-prep PR merged to `main` before tagging.
