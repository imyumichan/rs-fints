# Changelog

All notable changes to `rs-fints` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-31

### Changed

- Denied `clippy::print_stdout`, `clippy::print_stderr`, and `clippy::dbg_macro` in non-test library code and added `compile_fail` doctests asserting `Pin`, `Tan`, and `Credentials` cannot be serialized/deserialized (and `Credentials` does not implement `Display`).
- Redacted wire-derived values in `CodecError::InvalidField`, malformed return-code and MT940 `:61:` parse errors, and `3072` user-ID parameters in `ReturnCode` / `Notice` `Debug` output.
- Hardened session and dialog identity validation across `synchronise`, `open`, `fetch_tan_media`, `PausedDialog::from_json`, and `Dialog::thaw`, and enforced UPD v0 wire exclusion in `SessionState::upd()`, `apply_param_updates`, and `Dialog::thaw`.

### Fixed

- Aligned library, architecture, troubleshooting, and companion-crate documentation with the implementation (`freeze`/`thaw` resume examples, `HttpTransport` loopback test opt-in, advisory `PausedDialog::expires_at` semantics, and wire encoding descriptions).

## [0.1.0] - 2026-12-26

### Added

- **Sans-I/O FinTS 3.0 PIN/TAN core (`rs-fints`):**
  - FinTS 3.0 wire tokenizer, serializer, ISO-8859-1/Windows-1252 codecs, and zeroized PIN/TAN envelope framing (`HNHBK`, `HNVSK`, `HNVSD`, `HNSHK`, `HNSHA`, `HNHBS`).
  - Synchronisation (`HKSYN:3` / `HISYN:4`), strict BPD/UPD version negotiation, and versioned serializable `SessionState` (excluding dialog-only UPD v0).
  - Caller-driven non-blocking SCA state machine (`Step<T>`) supporting two-step `HKTAN:6–7`, `HKTAB:4–5` TAN media discovery, manual TAN (`0030`), `HHD_UC` photoTAN/QR and chipTAN flicker decoding, decoupled pushTAN polling (`3955`/`3956`/`3957`), `3076` exemptions, retryable `9941`, single-retry `9075` learning, and cross-process `Dialog::freeze` / `Dialog::thaw` (`PausedDialog`).
  - Read-only banking jobs: account discovery (`HIUPD:6`, `HKSPA:1–3`), balances (`HKSAL:5–7`), and paginated transactions (`HKCAZ:1` CAMT.052 primary, `HKKAZ:5–7` MT940 fallback) with `3040` continuation, cycle detection, and `FetchCompleteness::PartialFailure` preservation.
- **Exact-decimal statement parsers:**
  - Streaming ISO 20022 `CAMT.052.001.02`–`.08` parser with strict XML charset transcoding (`UTF-8`, `UTF-16`, `ISO-8859-1`, `Windows-1252`, `ISO-8859-15`), verbatim `RawDocument` bytes, multi-`<TxDtls>` batch preservation, and collision-checked opt-in `booking_id`.
  - SWIFT `MT940`/`MT942` parser with cross-page chunk concatenation and DK `:86:` SEPA subtags.
- **Security & transport hardening:**
  - `#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, zeroized/redacted `Pin` and `Tan` wrappers, read-only outgoing segment allowlist in `DialogCore`, and pure-Rust `rustls` `HttpTransport` with strict HTTPS and `3xx` redirect blocking.
  - Structural PII-masked trace recording and deterministic offline replay (`trace` feature).
- **Opt-in bank profiles, directory lookup, and quirks:**
  - Generic `default_profile()` (`ProfileMaturity::Verified`, live-tested against 1822direkt, norisbank, and comdirect) applied for every BLZ, explicit opt-in `Provisional` presets (`ing`, `consorsbank`, `dkb`), `ProfileMaturity` tagging, `CsvBankDirectory`, and 3-stage `QuirkPipeline`.
- **Workspace utilities & licensing:**
  - Three unpublished companion crates: in-process synthetic FinTS 3.0 server ([`crates/dummybank`](crates/dummybank/README.md)), read-only masked diagnostic CLI ([`crates/diagnose`](crates/diagnose/README.md), `fints-diagnose`), and workspace maintenance tasks ([`crates/xtask`](crates/xtask/README.md), `cargo xtask update-docs`).
  - Dual-licensed under `MIT OR Apache-2.0` ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

[0.1.1]: https://github.com/imyumichan/rs-fints/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/imyumichan/rs-fints/releases/tag/v0.1.0
