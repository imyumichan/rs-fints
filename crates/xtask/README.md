# xtask

Internal, unpublished (`publish = false`) workspace maintenance tasks for `rs-fints`.

## Commands

Run from the `rs-fints/` workspace root (configured via `.cargo/config.toml`):

```bash
# Show available tasks and options:
cargo xtask --help   # or -h

# Refresh all generated documentation sections:
# - Built-in bank profiles table in docs/troubleshooting.md
# - Generated --help block in crates/diagnose/README.md
cargo xtask update-docs
```

The workspace documentation tests (`cargo test --workspace --all-features --tests doc_check_`) verify that these generated sections stay synchronized with the code.
