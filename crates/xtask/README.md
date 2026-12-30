# xtask

Internal, unpublished (`publish = false`) workspace maintenance and verification tasks for `rs-fints`.

## Commands

Run from the `rs-fints/` workspace root (configured via `.cargo/config.toml`):

```bash
# Show available tasks and options:
cargo xtask --help   # or -h

# Run the full local CI and documentation verification suite (fmt, clippy, cargo-deny,
# pure-Rust TLS check, feature-matrix tests, check-docs, rustdoc, doctests, doc_check_,
# and cargo package checks):
cargo xtask ci

# Refresh all generated documentation sections:
# - Built-in bank profiles table in docs/troubleshooting.md
# - Generated --help block in crates/diagnose/README.md
cargo xtask update-docs

# Verify all generated documentation sections are up to date without modifying files:
cargo xtask check-docs
```

## Generated Documentation Sections

`cargo xtask update-docs` maintains these marked sections directly from code, and `cargo xtask check-docs` fails with a remediation hint if any section drifts:

| File | Generated Section | Single Source of Truth |
| --- | --- | --- |
| `docs/troubleshooting.md` | Built-in bank profiles table | `rs_fints::banks::BUILTIN_PROFILES` |
| `crates/diagnose/README.md` | CLI `--help` output block | `fints_diagnose::usage_text()` |

The workspace documentation tests (`cargo test --workspace --all-features --tests doc_check_`) verify that these generated sections, relative links, and documentation invariants stay synchronized with the code.
