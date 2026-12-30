# Architecture of `rs-fints`

`rs-fints` is organized into six strictly layered modules around a **sans-I/O protocol core**. No layer above `transport` performs sockets, TLS, timers, or filesystem I/O directly.

## Layer Topology

```mermaid
flowchart TB
    ROOT["Crate Root: Public API & Feature Gates (src/lib.rs)"]
    L3J["Layer 3b: High-Level Jobs & Dialog (src/jobs/)"]
    L3P["Layer 3a: Protocol Core, BPD/UPD, Session & TAN Engine (src/protocol/)"]
    L4["Layer 4: Exact-Decimal Statement Parsers (src/formats/)"]
    L2["Layer 2: Typed FinTS Segment Codecs (src/segments/)"]
    L5["Layer 5: Bank Profiles, QuirkPipeline, Return Codes & Errors (src/banks/, src/return_code.rs, src/error.rs)"]
    L1["Layer 1: FinTS 3.0 Wire Codec & PIN/TAN Envelope (src/wire/)"]
    L6["Layer 6: Transport, Secrets & Masked Trace Recorder (src/transport.rs, src/secret.rs, src/trace.rs)"]
    TYPES["Shared Domain Types (src/types.rs)"]

    ROOT --> L3J
    L3J --> L3P
    L3J --> L4
    L3J --> L2
    L3P --> L2
    L3P --> L5
    L3P --> L1
    L3P --> L6
    L2 --> L1
    L1 --> L5
    L1 --> L6
    L1 --> TYPES
```

## Workspace Layout

### Library Modules (`src/`)

| Path | Layer | Responsibility |
| --- | --- | --- |
| `src/lib.rs` | Crate Root | Safety lints, Cargo feature gates (`http`, `trace`, `tooling`), public re-exports, and Markdown guide doctests |
| `src/types.rs` | Shared | Validated domain value types (`Blz`, `Iban`, `Bic`, `Currency`, `Money`, `DateRange`, `Account`, `Credentials`, `Clock`) |
| `src/wire/` | Layer 1 | FinTS 3.0 tokenizer/serializer (`mod.rs`), ISO-8859-1 / Windows-1252 / UTF-8-fallback encoding (`encoding.rs`), and zeroized PIN/TAN envelope (`envelope.rs`) |
| `src/segments/` | Layer 2 | Typed encoders/decoders for dialog (`dialog.rs`), BPD/UPD parameters (`params.rs`, `params/`), TAN (`tan.rs`, `tan/`), balances (`balance.rs`, `balance/`), and SEPA/statements (`transactions.rs`, `transactions/`) |
| `src/protocol/` | Layer 3a | Sans-I/O `BankClient` & `DialogCore` (`mod.rs`), BPD/UPD version negotiation (`params.rs`), versioned session/paused-dialog persistence (`session.rs`), and TAN engine (`tan.rs`) |
| `src/jobs/` | Layer 3b | Caller-facing workflows: `synchronise`, `fetch_tan_media`, `open` (`open.rs`), `balance` (`balance.rs`), `fetch_sepa_accounts`, `transactions` (`transactions.rs`), and `Step<T>` / `Resume<T>` (`mod.rs`) |
| `src/formats/` | Layer 4 | Exact-decimal CAMT.052 XML (`camt052.rs`), MT940/MT942 (`mt940.rs`), and DK structured `:86:` SEPA subtag (`tag86.rs`) statement parsers |
| `src/banks/`, `src/return_code.rs`, `src/error.rs` | Layer 5 | Declarative `BankProfile` presets (`banks/mod.rs`), 3-stage `QuirkPipeline` (`banks/quirks.rs`), optional CSV directory (`banks/directory.rs`), `HIRMG`/`HIRMS` return-code classification (`return_code.rs`), and `FinTSError` taxonomy (`error.rs`) |
| `src/transport.rs`, `src/secret.rs`, `src/trace.rs` | Layer 6 | Sans-I/O `Transport` trait & optional `rustls` `HttpTransport`, zeroized non-serializable `Pin`/`Tan` wrappers, and best-effort masked `RecordingTransport`/`ReplayTransport` |

### Companion Crates & Workspace Directories

| Path | Purpose |
| --- | --- |
| [`crates/diagnose/`](../crates/diagnose/README.md) | Strictly read-only diagnostic CLI (`fints-diagnose`) built solely on `rs-fints`'s public API (`publish = false`) |
| [`crates/dummybank/`](../crates/dummybank/README.md) | In-process synthetic FinTS 3.0 `Transport` server for deterministic offline integration tests (`publish = false`) |
| [`crates/xtask/`](../crates/xtask/README.md) | Internal workspace maintenance, doc sync, and local CI verification tasks (`publish = false`) |
| `tests/` | Offline integration test suites (wire, formats, types/banks, sync/dialog/TAN, banking jobs, trace replay, and end-to-end `dummybank` flows) |
| `docs/` | Developer guides ([getting-started.md](getting-started.md), [architecture.md](architecture.md), [sca-and-session-lifecycle.md](sca-and-session-lifecycle.md), [troubleshooting.md](troubleshooting.md)), compiled as doctests |

## Architectural Invariants & Boundaries

Every layer enforces strict negative invariants — things the library must **never** do or let cross layer boundaries:

- **Sans-I/O core above `transport`:** Zero sockets, TLS, timers/sleeps, stdin prompts, or filesystem I/O anywhere above `src/transport.rs`. Callers own polling delays, interactive TAN prompts, and snapshot storage.
- **Read-only by default:** `DialogCore` enforces `READ_ONLY_ALLOWED_SEGMENTS` (including `HKTAN` DE 2 order codes) before envelope wrapping or network I/O, rejecting disallowed segments with `FinTSError::ReadOnlyViolation`. No payment or write segments exist in default builds.
- **Strict secret confinement:** `.expose()` calls are confined strictly to `src/wire/envelope.rs` in non-test `src/` (enforced automatically by `crates/xtask/tests/hygiene.rs`). `Pin` and `Tan` wrap `Zeroizing<String>`, redact `Debug`/`Display`, and never implement `serde::Serialize`.
- **Exact financial arithmetic & fail-closed parsing:** All monetary amounts use exact `rust_decimal::Decimal` arithmetic everywhere — zero `f32`/`f64` floats, and zero silently invented currencies, dates, or booking IDs.
- **Declarative bank quirks only:** Bank deviations belong exclusively in declarative `BankProfile` and `Quirk` rules — never ad-hoc BLZ branches in protocol code. `default_profile()` applies to all BLZs unless a caller explicitly selects an override.
- **No UPD v0 persistence or hardcoded DK Product ID:** UPD version `0` is never persisted to disk (per FinTS 3.0 Formals C.3.2.3), and no Deutsche Kreditwirtschaft (DK) Product ID is ever hardcoded in the library or CLI.

## Layer-by-Layer Responsibilities

### Crate Root & Shared Domain Types (`src/lib.rs`, `src/types.rs`)

- **Crate Root (`src/lib.rs`):** Enforces crate-wide safety lints (`#![forbid(unsafe_code)]`, `#![deny(clippy::unwrap_used, clippy::expect_used)]`, `#![warn(missing_docs)]`), defines Cargo feature gates (`http`, `trace`, `tooling`), re-exports the public API surface, and compiles external Markdown guide doctests under `#[cfg(doctest)]`.
- **Shared Domain Types (`src/types.rs`):** Cross-cutting validated value types (`Blz`, `Iban`, `Bic`, `Currency`, `Money`, `DateRange`, `UserId`, `SystemId`, `SecurityFunction`, `ProductId`, `ProductVersion`, `Account`, `AccountKey`, `AccountCapabilities`, `Credentials`, `Clock`, `SystemClock`) used across all six layers, including Layer 1's envelope builder.

### Layer 1: Wire Codec & PIN/TAN Envelope (`src/wire/`)

Exposed publicly only under the `tooling` feature (with `WireError` re-exported at crate root).

- **Tokenizer & Serializer (`src/wire/mod.rs`):** Implements the FinTS 3.0 grammar (`'` segment terminator, `+` data element delimiter, `:` DEG component delimiter, `?` escape marker, `@<len>@<bytes>` binary payloads). Rejects invalid escapes, out-of-bounds binary lengths, and non-ISO-8859-1 outgoing characters. Automatically trims trailing empty DEs/DEGs per Formals H.1.5.
- **Character Encoding (`src/wire/encoding.rs`):** Strict ISO-8859-1 encoding (`encode_iso8859_1`) for outgoing wire segments; lossless ISO-8859-1 decoding (`decode_iso8859_1`) for incoming wire text and cached BPD/UPD segments; Windows-1252 decoding (`decode_windows_1252`) for MT940/MT942 statement payloads; and UTF-8-with-Windows-1252-fallback decoding (`decode_bank_text` / `decode_iso8859_1_as_bank_text`) for bank free-text notices, decoded segment text fields, and CSV bank directory lines.
- **PIN/TAN Envelope (`src/wire/envelope.rs`):** Frames outgoing business segments into `HNHBK:1:3` → `HNVSK:998:3` → `HNVSD:999:1` (`HNSHK:2:4`, business segments `3..=K`, `HNSHA:<K+1>:2`) → `HNHBS:<K+2>:1`, backpatching the exact 12-digit zero-padded `HNHBK` byte length. Wraps inner plaintext and outer wire buffers in `zeroize::Zeroizing<Vec<u8>>` so PIN/TAN bytes are wiped on drop. Depends on `src/error.rs` (`FinTSError`, `Result`), `src/types.rs` (`Blz`, `SecurityFunction`, `SystemId`, `UserId`), and `src/secret.rs` (`Pin`, `Tan`).

### Layer 2: Typed Segment Codecs (`src/segments/`)

Exposed publicly under `tooling`; selected output types (`AccountBalance`, `BalanceEntry`, `TanMedia`, `TanMedium`, `TanProcess`, `SepaAccount`) are re-exported at crate root.

- Implements encoders/decoders for dialog (`HKIDN`, `HKVVB`, `HKSYN`, `HISYN`, `HKEND`), parameter (`HIBPA`, `HIKOM`, `HIPINS`, `HITANS:5–7`, `HIUPA`, `HIUPD`, `HISPAS`, `HISALS`, `HICAZS`, `HIKAZS`, `HITABS`), TAN (`HKTAN:6–7`, `HITAN:6–7`, `HKTAB:4–5`, `HITAB:4–5`, `HHD_UC`), balance (`HKSAL:5–7`, `HISAL:5–7`), and SEPA/statement (`HKSPA`/`HISPA`, `HKCAZ:1`/`HICAZ:1`, `HKKAZ:5–7`/`HIKAZ:5–7`) segments.
- Uses a **"parse what you can, keep the rest"** pattern (`ParsedSegment<T>`) for non-critical BPD extensions so unknown bank segments never break dialog initialization, while failing closed on malformed financial fields (balances, dates, currencies, return codes).

### Layer 3: Sans-I/O Protocol Core & Caller-Facing Jobs (`src/protocol/`, `src/jobs/`)

- **`BankClient` & `BankClientBuilder` (`src/protocol/mod.rs`):** Immutable configuration holding validated `ProductId`, `ProductVersion`, `BankConfig`, effective `BankProfile` (generic default unless explicitly configured), `QuirkPipeline`, `Arc<dyn Transport>`, and injectable `Arc<dyn Clock>`.
- **`DialogCore` (`src/protocol/mod.rs`):** Tracks `dialog_id`, monotonic `next_message_number`, `security_function`, `system_id`, and `ended` state. Enforces `READ_ONLY_ALLOWED_SEGMENTS` (including `HKTAN` DE 2 order codes) before envelope wrapping or transport I/O, rejecting disallowed segments with `FinTSError::ReadOnlyViolation`. Runs every allowed round-trip through the 3-stage quirk pipeline:
  1. Stage 3 (`fix_outgoing_request`) before `Transport::exchange`
  2. Stage 1 (`fix_raw_response`) before outer `HNHBK`/`HNVSD` unwrapping
  3. Stage 2 (`fix_unwrapped_response`) before inner segment tokenization
- **BPD/UPD Negotiation (`src/protocol/params.rs`):** Strict `max(offered ∩ implemented)` version negotiation returning `FinTSError::VersionMismatch` instead of guessing; per-method `HITANS` version lookup; numeric `camt.052.001.<NN>` descriptor selection preserving the bank's verbatim URN.
- **Persistence (`src/protocol/session.rs`):** Versioned JSON (`rs-fints-session/1`, `rs-fints-paused/1`) with `#[serde(deny_unknown_fields)]` and strict UPD v0 exclusion per FinTS 3.0 Formals C.3.2.3.
- **Caller-Facing API (`src/jobs/`):** `synchronise`, `fetch_tan_media`, `open`, `Dialog`, `Step<T>`, linear `Resume<T>`, `PendingResume`, `balance`, `fetch_sepa_accounts`, and `transactions`.

### Layer 4: Exact-Decimal Financial Statement Parsers (`src/formats/`)

- **CAMT.052 (`src/formats/camt052.rs`):** Namespace-agnostic streaming `quick-xml` parser supporting `camt.052.001.02` through `.08`. Detects UTF-8/UTF-16 BOMs and `<?xml ... encoding="..."?>` declarations to strictly transcode non-UTF-8 charsets (`ISO-8859-1`, `Windows-1252`, `ISO-8859-15`, `UTF-16LE`/`BE`) via `encoding_rs` while failing closed on UTF-32 BOMs, unknown labels, BOM conflicts, and invalid UTF-8. Rejects non-CAMT.052 roots (such as `camt.053`), preserves exact `Decimal` scale, preserves all `<TxDtls>` children in `Transaction::batch_details`, and clears any duplicate `booking_id` values via `clear_colliding_booking_ids`.
- **MT940 / MT942 (`src/formats/mt940.rs` & `src/formats/tag86.rs`):** Windows-1252 decoded parser handling multi-block statements, `3040` cross-page chunk concatenation (so entries split mid-tag across pages parse intact), and DK structured `:86:` SEPA subtags (`EREF+`, `KREF+`, `MREF+`, `CRED+`, `DEBT+`, `COAM+`, `OAMT+`, `SVWZ+`, `ABWA+`, `ABWE+`, `PURP+`).

### Layer 5: Return Codes, Error Taxonomy & Bank Quirks (`src/return_code.rs`, `src/error.rs`, `src/banks/`)

- **`ResponseCodes` (`src/return_code.rs`):** Parses `HIRMG`/`HIRMS`, correlates `HIRMS` references to outgoing segment codes, classifies `0xxx`–`2xxx` as `Success`, `3xxx` as `Warning`, and `9xxx` as `Error`, and selects `primary_error()` by priority (credential errors → `9391` → specific segment `9xxx` → specific message `9xxx` → `9340` → generic `9010`/`9050`/`9800`).
- **Declarative `BankProfile` (`src/banks/mod.rs`):** Encodes `ProfileMaturity`, `InitMode`, `TanOverride`, `UserIdRule`, and `BookingIdSource` cleanly without hardcoding BLZ checks in protocol handlers. The generic `default_profile()` applies to every BLZ; `ing`, `consorsbank`, and `dkb` are unverified opt-in presets, and no profile is selected by BLZ.

### Layer 6: Transport, Secrets & Masked Tracing (`src/transport.rs`, `src/secret.rs`, `src/trace.rs`)

- **Object-safe `Transport`:** Accepts raw outgoing FinTS wire bytes and returns raw incoming wire bytes. `HttpTransport` (feature `http`) handles `rustls` HTTPS, Base64 encoding (into a `Zeroizing<String>`) and whitespace-tolerant Base64 decoding, unconditional `3xx` redirect blocking, and strict `https://` enforcement (unconditionally rejecting non-HTTP(S) schemes and non-loopback `http://`, with loopback `http://` to `127.0.0.1`, `[::1]`, or `localhost` permitted only via explicit opt-in `HttpTransport::allow_insecure_loopback_for_tests`).
- **Secrets (`src/secret.rs`):** `Pin` and `Tan` wrap `Zeroizing<String>`, redact `Debug`/`Display`, and omit `serde::Serialize`.
- **Masked Trace Recorder (`src/trace.rs`, feature `trace`):** `RecordingTransport` applies `QuirkPipeline::default_tolerant()` (customizable via `with_quirks`) to incoming responses before masking while returning original response bytes to `BankClient`. It performs best-effort structural masking across outer envelopes, inner PIN/TAN & known business segments, `HIRMG`/`HIRMS` notices and parameters, unrecognized segments (recursively redacted), allowlist-filtered CAMT.052 XML (decoding declared non-UTF-8 charsets, rewriting non-UTF-8 XML declarations to `UTF-8`, and dropping comments/PIs), and MT940 tags via a stateful `TraceMasker`, re-serializes `HNVSD`, and backpatches `HNHBK` lengths for deterministic offline replay through `ReplayTransport` (which validates segment codes, versions, canonical non-credential business elements, `HNSHK` security function, and `HNSHA` TAN presence). Failed transport exchanges are not recorded; always inspect recorded traces manually before sharing.

## Workspace Utilities (`crates/dummybank`, `crates/diagnose`, `crates/xtask`)

All companion crates are unpublished workspace members (`publish = false`) so the published `rs-fints` crate remains a pure protocol library with zero CLI, test-server, or maintenance-script dependencies:

- **[`crates/dummybank`](../crates/dummybank/README.md):** In-process synthetic FinTS 3.0 server implementing `Transport` for deterministic offline integration tests (BPD/UPD, `HITANS:6–7`, configurable `HIPINS`, `3076` exemptions, `0030` manual TAN + `HHD_UC` media, `3955`/`3956` decoupled polling, `9075` SCA upgrades, `9370` rejections, `9941` retries, `9800` dialog aborts, strict `HNHBS` message-number checks, and multi-page `3040` CAMT/MT940 pagination).
- **[`crates/diagnose`](../crates/diagnose/README.md) (`fints-diagnose`):** Strictly read-only diagnostic CLI built solely on `rs-fints`'s public API (`diagnose`, `accounts`, `balance`, `fetch`) with versioned `"fints-diagnose/1"` JSON output, structurally masked `--trace-out` recording (`0600` on Unix), and offline `--replay` support.
- **[`crates/xtask`](../crates/xtask/README.md):** Internal workspace maintenance tasks (`cargo xtask update-docs`, `cargo xtask check-docs`, `cargo xtask ci`) for refreshing generated Markdown sections, checking doc drift, and running the full local CI matrix.
