# Security Policy

`rs-fints` is a pure-Rust FinTS 3.0 PIN/TAN client library for German banks designed around strict secret hygiene, PII redaction, pure-Rust TLS, and read-only wire enforcement.

## Supported Versions

Security fixes are released for the latest minor release series:

| Version | Supported |
| --- | --- |
| `0.1.x` (latest minor release) | :white_check_mark: |
| `< 0.1.0` | :x: |

## Reporting a Vulnerability

**Please do not open a public GitHub issue, pull request, or discussion for a suspected security vulnerability.**

Report vulnerabilities privately through GitHub Security Advisories:

- <https://github.com/imyumichan/rs-fints/security/advisories/new>

To help us reproduce and assess the issue quickly, please include:

- **Affected version and Cargo feature flags** (for example, default `http`, `trace`, `tooling`, or `--no-default-features`).
- **Reproduction steps** or a minimal synthetic test case.
- **Expected vs. actual behavior** and the security impact (which boundary or invariant is violated).
- **Suggested mitigation or patch**, if you have one.

> **Important — Never include live secrets or banking data in reports:**
> Do **not** attach or paste real PINs, TANs, user IDs, IBANs, unmasked FinTS wire dumps, or unreviewed trace files. Use synthetic placeholders or manually reviewed offline fixtures instead.

## Security Scope & Threat Model Boundaries

`rs-fints` is a sans-I/O FinTS 3.0 library core with optional HTTP transport (`http`), structural trace masking/replay (`trace`), and low-level protocol codecs (`tooling`). The sections below define what is covered by this policy versus what remains the responsibility of the host application and runtime environment.

### In Scope

Vulnerabilities affecting the library's own security invariants are in scope:

- **Secret handling & zeroization:** Failure to zeroize `Pin` or `Tan` values (and outgoing PIN/TAN wire buffers) on drop, accidental `serde::Serialize` or `serde::Deserialize` implementation on `Pin` or `Tan`, or violations of `.expose()` confinement to [src/wire/envelope.rs](src/wire/envelope.rs) (enforced by workspace `hygiene` tests).
- **Credential & PII redaction:** Accidental exposure of credentials or sensitive banking identifiers in `fmt::Debug`, `fmt::Display`, error messages, or `tracing` logs — including `Pin`, `Tan`, `Iban`, `UserId`, `SystemId`, `dialog_id`, and bank-notified `3072` wire values.
- **Read-only wire boundary bypass:** Any way to transmit disallowed or write/payment FinTS business segments (or `HKTAN` referenced order codes) past the `DialogCore` read-only segment allowlist, which must reject disallowed segments with `FinTSError::ReadOnlyViolation` before envelope wrapping or transport I/O.
- **HTTP transport hardening (`http`):** Bypasses of `HttpTransport` protections — including strict `https://` URL enforcement (with non-HTTP(S) schemes and non-loopback `http://` unconditionally rejected, and plaintext loopback `http://` allowed only via explicit test opt-in), unconditional HTTP `3xx` redirect blocking (`TransportErrorKind::RedirectBlocked`, preventing PIN-bearing POST payloads from being forwarded), and pure-Rust `rustls`-only TLS.
- **Memory safety & TLS supply-chain policy:** Violations of `#![forbid(unsafe_code)]` or introduction of C/native TLS dependencies banned in [deny.toml](deny.toml) (`openssl`, `openssl-sys`, `native-tls`).
- **`TraceMasker` structural redaction defects (`trace`):** Failures of `TraceMasker` / `RecordingTransport` to mask or pseudonymize structured fields it is designed to redact. Note that `TraceMasker` is **best-effort**; see caller responsibilities below.

### Out of Scope / Caller Responsibility

The following are outside `rs-fints`'s trust boundary and must be addressed by the integrating application or deployment environment:

- **Encryption and integrity of persisted state:** `SessionState` and `PausedDialog` intentionally omit `Pin` and `Tan`, but serialize to plain JSON containing `user_id`, `system_id`, `dialog_id`, account metadata, and (for paused transaction jobs) accumulated raw statement pages. Callers must encrypt and authenticate persisted blobs at rest (using AEAD bound to the authenticated user/tenant ID), enforce single-use semantics on `PausedDialog`, and **never** deserialize untrusted client-supplied snapshots. See [docs/sca-and-session-lifecycle.md](docs/sca-and-session-lifecycle.md).
- **Manual review of masked traces:** `TraceMasker` is best-effort because banks may place customer metadata in non-standard or free-text locations. Callers must manually inspect `TraceMasker` / `RecordingTransport` output — including Base64 payloads, user-chosen TAN device names, and bank free-text notices — before sharing or attaching traces. See [docs/troubleshooting.md](docs/troubleshooting.md).
- **DK Product ID custody:** Obtaining, registering, and safeguarding a Deutsche Kreditwirtschaft (DK) Product ID is the caller's responsibility; `rs-fints` does not ship a hardcoded Product ID.
- **Host environment & trusted proxies:** Compromised host machines, memory inspection by privileged local processes, or TLS-intercepting corporate/local proxies explicitly trusted by the host OS certificate store.
- **Custom `Transport` implementations:** When replacing `HttpTransport` with a custom `Transport` implementation (or building with `--no-default-features`), callers are responsible for TLS certificate verification, `https://` enforcement, and blocking HTTP redirects so PIN-bearing requests are never forwarded.
- **Upstream bank FinTS servers:** Vulnerabilities, outages, misconfigurations, or bank-side SCA/authorization bugs in third-party bank FinTS servers. Report those directly to the respective financial institution.
