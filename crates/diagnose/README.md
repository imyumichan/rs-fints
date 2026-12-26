# fints-diagnose

`fints-diagnose` is an unpublished, read-only CLI for inspecting FinTS capabilities, discovering accounts, retrieving balances and transactions, and recording or replaying masked traces. Run the examples from the `rs-fints` workspace root. After building, `./target/debug/fints-diagnose` can replace `cargo run -p fints-diagnose --`.

## Examples

Replace the example bank settings and product ID with your own. On Unix terminals, the CLI prompts for the PIN without echoing it (`stty`); on Windows interactive terminals, set `FINTS_PIN` (or pipe stdin) instead. Follow any TAN or banking-app approval prompts.

```bash
# Inspect capabilities and save a masked trace (0600 on Unix).
cargo run -p fints-diagnose -- \
  --blz 12030000 --url https://fints.example/fints \
  --user alice --product-id MYAPP0001 \
  --trace-out masked-trace.json diagnose

# Discover accounts and query balances.
cargo run -p fints-diagnose -- \
  --blz 12030000 --url https://fints.example/fints \
  --user alice --product-id MYAPP0001 accounts
cargo run -p fints-diagnose -- \
  --blz 12030000 --url https://fints.example/fints \
  --user alice --product-id MYAPP0001 balance --account DE_EXAMPLE_IBAN

# Fetch transactions as versioned JSON ("fints-diagnose/1").
cargo run -p fints-diagnose -- \
  --blz 12030000 --directory fints_institute.csv \
  --user alice --product-id MYAPP0001 --json \
  fetch --from 2026-01-01 --to 2026-03-31

# Replay a captured masked trace offline without bank credentials.
cargo run -p fints-diagnose -- --blz 12030000 --replay masked-trace.json diagnose
```

## Command Reference

The following reference is generated from `fints-diagnose --help`. Refresh it from the workspace root with `cargo xtask update-docs`. The workspace tests check that it matches the CLI output.

<!-- BEGIN GENERATED HELP -->
```text
fints-diagnose - Masked FinTS 3.0 bank diagnostic CLI

USAGE:
  fints-diagnose [GLOBAL OPTIONS] <COMMAND> [COMMAND OPTIONS]

COMMANDS:
  diagnose [--sync-only]       Synchronise, inspect BPD/profile/TAN capabilities, and open dialog
  accounts                     Discover accounts (open + optional HKSPA enrichment)
  balance [--account <id>]     Query balances for all or a single matching account
  fetch [OPTIONS]              Fetch transactions (CAMT.052 / MT940)

GLOBAL OPTIONS:
  --blz <8-digits>             Target bank BLZ [env: FINTS_BLZ]
  --url <https://...>          FinTS PIN/TAN endpoint URL [env: FINTS_URL]
  --directory <path>           Bank directory CSV (simple or DK fints_institute.csv) [env: FINTS_DIRECTORY]
  --user <id>                  Online-banking user ID [env: FINTS_USER]
  --customer-id <id>           Optional separate customer ID [env: FINTS_CUSTOMER_ID]
  --product-id <id>            DK-registered FinTS Product ID [env: FINTS_PRODUCT_ID]
  --product-version <ver>      Product version (default: 0.1) [env: FINTS_PRODUCT_VERSION]
  --tan-method <code>          Explicit two-step security function (e.g. 921) [env: FINTS_TAN_METHOD]
  --tan-medium <name>          Explicit TAN medium name [env: FINTS_TAN_MEDIUM]
  --profile <name>             Opt-in bank profile preset: default|ing|consorsbank|dkb [env: FINTS_PROFILE]
  --replay <trace.json>        Replay offline from a masked rs-fints-trace/1 JSON file
  --trace-out <path>           Record a structurally masked trace JSON (0o600 on Unix)
  --json                       Emit versioned fints-diagnose/1 JSON on stdout
  --non-interactive            Never prompt on stdin; exit 2 (action_required) if TAN needed
  -h, --help                   Show this help message

FETCH OPTIONS:
  --account <iban|num>         Filter to a single account by IBAN or account number
  --from <YYYY-MM-DD>          Inclusive start date
  --to <YYYY-MM-DD>            Inclusive end date
  --format <auto|camt|mt940>   Statement format preference (default: auto)
  --max-pages <N>              Maximum 3040 pagination pages (default: 100)
  --max-entries <N>            Optional bank-side entry limit per page
  --include-raw                Include Base64-encoded raw statement documents in JSON output

SECRETS & PRIVACY:
  Supply secrets via FINTS_PIN / FINTS_TAN environment variables or interactive stdin prompt
  (hidden TTY PIN prompts use stty on Unix; Windows interactive terminals require FINTS_PIN).
  Review user-chosen TAN device names before posting `diagnose` output publicly.

EXIT CODES:
  0  Success
  1  Error (configuration, transport, protocol, or bank error)
  2  Action required (TAN/decoupled approval in --non-interactive mode, or auto_polling_allowed=false)
  3  Partial result (some accounts failed or pagination ended with PartialFailure)
```
<!-- END GENERATED HELP -->

Global options can appear before or after the subcommand. Command-specific options follow their subcommand. Command-line options take precedence over their corresponding environment variables. A live connection requires a BLZ, endpoint or directory, user ID, and registered product ID; `--url` takes precedence over `--directory`. Replay still requires a BLZ but supplies defaults for a missing endpoint, user, product ID, and PIN.

`diagnose --sync-only` stops after synchronisation and profile analysis without fetching TAN media or opening a dialog. `--tan-method` selects a security-function code, not the one-time TAN; `--tan-medium` selects a registered TAN device when required. Bank profiles are unverified opt-ins, and the default profile is used unless another is selected.

For `fetch`, omitted date bounds are unbounded and supplied dates are inclusive. Format `auto` prefers CAMT.052 when advertised, falling back to MT940. Page and entry limits must be positive. `--include-raw` adds Base64-encoded statement payloads to JSON output.

In non-interactive mode, live connections require `FINTS_PIN`. Decoupled approval, or a manual TAN without `FINTS_TAN`, produces an `action_required` result (exit code `2`) instead of prompting. In interactive mode, decoupled challenges where the bank disallows automatic polling (`auto_polling_allowed = false`) also exit `2` (`action_required`) instead of polling automatically.

## Credentials and Privacy

On Unix terminals, prefer the interactive PIN prompt (`stty` echo suppression) over entering a PIN in a shell command: an inline `FINTS_PIN=...` assignment can be saved in shell history, and environment variables can be exposed to local processes or diagnostics. On Windows interactive terminals, TTY echo suppression is not supported and the CLI fails closed, so set `FINTS_PIN` (or pipe stdin) instead. `FINTS_PIN` and `FINTS_TAN` are supported for automation; protect their delivery and environment. If `FINTS_PIN` is already set, it is used instead of prompting. Unlike the PIN prompt, manual TAN input may be echoed by the terminal.

The default HTTP transport sends the PIN in the FinTS request over HTTPS using `rustls` with certificate verification. It rejects non-HTTPS URLs and blocks redirects. Base64 framing is not encryption. Verify the bank endpoint independently; a compromised machine or a trusted TLS-intercepting proxy can still expose credentials. The PIN is held in process memory while needed, and secret wrappers are zeroized when dropped; this is not a guarantee that every copy is erased.

Diagnostic traces are structurally masked and `diagnose` output redacts selected identifiers, but inspect traces and output before sharing, especially bank notices and TAN device names. Account, balance, and transaction output, including `--include-raw`, may contain sensitive personal and financial data. See [Troubleshooting](../../docs/troubleshooting.md) for trace guidance.