//! Zero-dependency CLI argument and environment parser for `fints-diagnose`.
//!
//! Global options may appear either before or after the subcommand.

use std::path::PathBuf;

use jiff::civil::Date;
use rs_fints::{
    BankProfile, Blz, DateRange, ProductId, ProductVersion, SecurityFunction, StatementFormat,
    UserId,
};
use thiserror::Error;

/// Default replay endpoint URL used when `--replay` is active without `--url` or `--directory`.
pub const DEFAULT_REPLAY_URL: &str = "https://replay.invalid/fints";

/// Default replay user ID used when `--replay` is active without `--user` or `FINTS_USER`.
pub const DEFAULT_REPLAY_USER: &str = "replay-user";

/// Default replay DK product ID used when `--replay` is active without `--product-id`.
pub const DEFAULT_REPLAY_PRODUCT_ID: &str = "REPLAY0000";

/// Default replay PIN used when `--replay` is active without `FINTS_PIN`.
pub const DEFAULT_REPLAY_PIN: &str = "00000";

/// Default application product version when neither `--product-version` nor `FINTS_PRODUCT_VERSION` is set.
pub const DEFAULT_PRODUCT_VERSION: &str = "0.1";

/// Default pagination page limit for `fetch`.
pub const DEFAULT_MAX_PAGES: usize = 100;

/// Opening marker for the generated `--help` block in `crates/diagnose/README.md`.
pub const README_HELP_START_MARKER: &str = "<!-- BEGIN GENERATED HELP -->\n```text\n";

/// Closing marker for the generated `--help` block in `crates/diagnose/README.md`.
pub const README_HELP_END_MARKER: &str = "\n```\n<!-- END GENERATED HELP -->";

/// Errors returned while parsing CLI flags or environment variables.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CliError {
    /// Required flag or environment variable was omitted.
    #[error("missing required option: {0}")]
    MissingRequired(String),

    /// Required subcommand was omitted.
    #[error(
        "missing subcommand: expected one of 'diagnose', 'accounts', 'balance', or 'fetch' (run with --help for usage)"
    )]
    MissingSubcommand,

    /// Unrecognized subcommand or positional argument.
    #[error("unknown subcommand or argument: '{0}' (run with --help for usage)")]
    UnknownSubcommand(String),

    /// Unrecognized option flag.
    #[error("unknown option: '{0}' (run with --help for usage)")]
    UnknownFlag(String),

    /// Flag expected a following value but reached the end of arguments.
    #[error("option '{0}' requires a value")]
    MissingValue(String),

    /// Flag value failed domain or format validation.
    #[error("invalid value for '{flag}': {reason}")]
    InvalidValue {
        /// Option name (e.g., `--blz`, `--from`).
        flag: String,
        /// Validation failure description.
        reason: String,
    },
}

/// Outcome of parsing CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    /// User requested `-h` / `--help`; print the rendered help text and exit `0`.
    Help(String),
    /// Parsed and validated CLI invocation ready to execute.
    Run(Box<CliArgs>),
}

/// Statement format selector for the `fetch` subcommand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FormatPreference {
    /// Prefer CAMT.052 when advertised by BPD, falling back to MT940.
    #[default]
    Auto,
    /// Require CAMT.052 (`HKCAZ:1`).
    Camt,
    /// Require legacy SWIFT MT940/MT942 (`HKKAZ:5-7`).
    Mt940,
}

impl FormatPreference {
    /// Convert to `rs_fints::FetchOptions::prefer_format`.
    #[must_use]
    pub const fn to_statement_format(self) -> Option<StatementFormat> {
        match self {
            Self::Auto => None,
            Self::Camt => Some(StatementFormat::Camt052),
            Self::Mt940 => Some(StatementFormat::Mt940),
        }
    }
}

/// Built-in bank profile preset selector (`--profile` / `FINTS_PROFILE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ProfilePreset {
    /// Generic FinTS 3.0 default profile (`rs_fints::banks::default_profile`).
    #[default]
    Default,
    /// Unverified opt-in preset for ING-DiBa (`rs_fints::banks::ing`).
    Ing,
    /// Unverified opt-in preset for Consorsbank (`rs_fints::banks::consorsbank`).
    Consorsbank,
    /// Unverified opt-in preset for DKB (`rs_fints::banks::dkb`).
    Dkb,
}

impl ProfilePreset {
    /// Resolve to the corresponding `rs_fints::BankProfile`.
    #[must_use]
    pub const fn to_bank_profile(self) -> BankProfile {
        match self {
            Self::Default => rs_fints::banks::default_profile(),
            Self::Ing => rs_fints::banks::ing(),
            Self::Consorsbank => rs_fints::banks::consorsbank(),
            Self::Dkb => rs_fints::banks::dkb(),
        }
    }
}

/// Options specific to the `diagnose` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiagnoseArgs {
    /// Stop after `synchronise` and BPD/profile analysis without calling `fetch_tan_media` or `open`.
    pub sync_only: bool,
}

/// Options specific to the `balance` subcommand.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BalanceArgs {
    /// Optional IBAN or national account number filter.
    pub account: Option<String>,
}

/// Options specific to the `fetch` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchArgs {
    /// Optional IBAN or national account number filter.
    pub account: Option<String>,
    /// Validated inclusive date range (`--from` / `--to`).
    pub date_range: DateRange,
    /// Statement format preference (`auto` / `camt` / `mt940`).
    pub format: FormatPreference,
    /// Maximum number of `3040` pagination pages to fetch.
    pub max_pages: usize,
    /// Optional per-page entry limit sent to the bank.
    pub max_entries: Option<u32>,
    /// Include Base64-encoded raw statement payloads in JSON output.
    pub include_raw: bool,
}

/// Parsed subcommand and its command-specific options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Inspect bank BPD, profile, TAN methods, optional TAN media, and masked login dialog.
    Diagnose(DiagnoseArgs),
    /// Discover and enrich accounts (`open` + optional `HKSPA`).
    Accounts,
    /// Query balances (`HKSAL`) across matching balance-capable accounts.
    Balance(BalanceArgs),
    /// Fetch booked and pending transactions (`HKCAZ` / `HKKAZ`).
    Fetch(FetchArgs),
}

impl Command {
    /// Canonical lowercase subcommand name used in JSON envelopes.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Diagnose(_) => "diagnose",
            Self::Accounts => "accounts",
            Self::Balance(_) => "balance",
            Self::Fetch(_) => "fetch",
        }
    }
}

/// Validated global and subcommand CLI arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    /// Target bank's 8-digit BLZ.
    pub blz: Blz,
    /// Explicit FinTS HTTPS endpoint URL (takes precedence over `directory`).
    pub url: Option<String>,
    /// Optional CSV bank directory path (`CsvBankDirectory`) used to resolve `url` from `blz`.
    pub directory: Option<PathBuf>,
    /// Online-banking user ID (`Benutzerkennung`).
    pub user: UserId,
    /// Optional separate customer ID (`Kunden-ID`).
    pub customer_id: Option<UserId>,
    /// DK-registered FinTS Product ID.
    pub product_id: ProductId,
    /// Application product version (default `"0.1"`).
    pub product_version: ProductVersion,
    /// Optional explicit two-step security function override.
    pub tan_method: Option<SecurityFunction>,
    /// Optional explicit TAN medium designation override.
    pub tan_medium: Option<String>,
    /// Built-in bank profile preset (defaults to `ProfilePreset::Default`).
    pub profile: ProfilePreset,
    /// Optional path to a recorded `"rs-fints-trace/1"` JSON trace for offline replay.
    pub replay: Option<PathBuf>,
    /// Optional output path to write a structurally masked `"rs-fints-trace/1"` trace (`0o600` on Unix).
    pub trace_out: Option<PathBuf>,
    /// Emit versioned `"fints-diagnose/1"` JSON on stdout instead of plain-text tables.
    pub json: bool,
    /// Disable interactive stdin prompts (return exit code `2` / `action_required` when TAN is needed without `FINTS_TAN`).
    pub non_interactive: bool,
    /// Selected subcommand.
    pub command: Command,
}

/// Render human-readable CLI usage documentation.
#[must_use]
pub fn usage_text() -> String {
    concat!(
        "fints-diagnose - Masked FinTS 3.0 bank diagnostic CLI\n",
        "\n",
        "USAGE:\n",
        "  fints-diagnose [GLOBAL OPTIONS] <COMMAND> [COMMAND OPTIONS]\n",
        "\n",
        "COMMANDS:\n",
        "  diagnose [--sync-only]       Synchronise, inspect BPD/profile/TAN capabilities, and open dialog\n",
        "  accounts                     Discover accounts (open + optional HKSPA enrichment)\n",
        "  balance [--account <id>]     Query balances for all or a single matching account\n",
        "  fetch [OPTIONS]              Fetch transactions (CAMT.052 / MT940)\n",
        "\n",
        "GLOBAL OPTIONS:\n",
        "  --blz <8-digits>             Target bank BLZ [env: FINTS_BLZ]\n",
        "  --url <https://...>          FinTS PIN/TAN endpoint URL [env: FINTS_URL]\n",
        "  --directory <path>           Bank directory CSV (simple or DK fints_institute.csv) [env: FINTS_DIRECTORY]\n",
        "  --user <id>                  Online-banking user ID [env: FINTS_USER]\n",
        "  --customer-id <id>           Optional separate customer ID [env: FINTS_CUSTOMER_ID]\n",
        "  --product-id <id>            DK-registered FinTS Product ID [env: FINTS_PRODUCT_ID]\n",
        "  --product-version <ver>      Product version (default: 0.1) [env: FINTS_PRODUCT_VERSION]\n",
        "  --tan-method <code>          Explicit two-step security function (e.g. 921) [env: FINTS_TAN_METHOD]\n",
        "  --tan-medium <name>          Explicit TAN medium name [env: FINTS_TAN_MEDIUM]\n",
        "  --profile <name>             Opt-in bank profile preset: default|ing|consorsbank|dkb [env: FINTS_PROFILE]\n",
        "  --replay <trace.json>        Replay offline from a masked rs-fints-trace/1 JSON file\n",
        "  --trace-out <path>           Record a structurally masked trace JSON (0o600 on Unix)\n",
        "  --json                       Emit versioned fints-diagnose/1 JSON on stdout\n",
        "  --non-interactive            Never prompt on stdin; exit 2 (action_required) if TAN needed\n",
        "  -h, --help                   Show this help message\n",
        "\n",
        "FETCH OPTIONS:\n",
        "  --account <iban|num>         Filter to a single account by IBAN or account number\n",
        "  --from <YYYY-MM-DD>          Inclusive start date\n",
        "  --to <YYYY-MM-DD>            Inclusive end date\n",
        "  --format <auto|camt|mt940>   Statement format preference (default: auto)\n",
        "  --max-pages <N>              Maximum 3040 pagination pages (default: 100)\n",
        "  --max-entries <N>            Optional bank-side entry limit per page\n",
        "  --include-raw                Include Base64-encoded raw statement documents in JSON output\n",
        "\n",
        "SECRETS & PRIVACY:\n",
        "  Supply secrets via FINTS_PIN / FINTS_TAN environment variables or interactive stdin prompt\n",
        "  (hidden TTY PIN prompts use stty on Unix; Windows interactive terminals require FINTS_PIN).\n",
        "  Review user-chosen TAN device names before posting `diagnose` output publicly.\n",
        "\n",
        "EXIT CODES:\n",
        "  0  Success\n",
        "  1  Error (configuration, transport, protocol, or bank error)\n",
        "  2  Action required (TAN/decoupled approval in --non-interactive mode, or auto_polling_allowed=false)\n",
        "  3  Partial result (some accounts failed or pagination ended with PartialFailure)\n",
    )
    .to_owned()
}

/// Detect whether `--json` was requested in raw arguments (used for formatting parse errors).
#[must_use]
pub fn wants_json(args: &[String]) -> bool {
    args.iter().any(|a| a == "--json")
}

/// Parse CLI arguments (excluding `argv[0]`) using an injectable environment lookup closure.
pub fn parse_args_from<F>(args: &[String], get_env: F) -> Result<ParseOutcome, CliError>
where
    F: Fn(&str) -> Option<String>,
{
    let mut blz: Option<String> = None;
    let mut url: Option<String> = None;
    let mut directory: Option<String> = None;
    let mut user: Option<String> = None;
    let mut customer_id: Option<String> = None;
    let mut product_id: Option<String> = None;
    let mut product_version: Option<String> = None;
    let mut tan_method: Option<String> = None;
    let mut tan_medium: Option<String> = None;
    let mut profile_raw: Option<String> = None;
    let mut replay: Option<String> = None;
    let mut trace_out: Option<String> = None;
    let mut json = false;
    let mut non_interactive = false;

    let mut subcommand: Option<String> = None;
    let mut sync_only = false;
    let mut account: Option<String> = None;
    let mut from_raw: Option<String> = None;
    let mut to_raw: Option<String> = None;
    let mut format = FormatPreference::Auto;
    let mut format_set = false;
    let mut max_pages = DEFAULT_MAX_PAGES;
    let mut max_pages_set = false;
    let mut max_entries: Option<u32> = None;
    let mut include_raw = false;

    let mut idx = 0;
    while idx < args.len() {
        let token = &args[idx];
        let (flag, inline_val) = split_flag(token);

        match flag {
            "-h" | "--help" => return Ok(ParseOutcome::Help(usage_text())),
            "--blz" => blz = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--url" => url = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--directory" => directory = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--user" => user = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--customer-id" => customer_id = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--product-id" => product_id = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--product-version" => {
                product_version = Some(take_value(args, &mut idx, flag, inline_val)?);
            }
            "--tan-method" => tan_method = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--tan-medium" => tan_medium = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--profile" => profile_raw = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--replay" => replay = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--trace-out" => trace_out = Some(take_value(args, &mut idx, flag, inline_val)?),
            "--json" => {
                reject_inline_value(flag, inline_val)?;
                json = true;
            }
            "--non-interactive" => {
                reject_inline_value(flag, inline_val)?;
                non_interactive = true;
            }
            "--sync-only" => {
                reject_inline_value(flag, inline_val)?;
                ensure_subcommand_flag(subcommand.as_deref(), &["diagnose"], flag)?;
                sync_only = true;
            }
            "--account" => {
                ensure_subcommand_flag(subcommand.as_deref(), &["balance", "fetch"], flag)?;
                account = Some(take_value(args, &mut idx, flag, inline_val)?);
            }
            "--from" => {
                ensure_subcommand_flag(subcommand.as_deref(), &["fetch"], flag)?;
                from_raw = Some(take_value(args, &mut idx, flag, inline_val)?);
            }
            "--to" => {
                ensure_subcommand_flag(subcommand.as_deref(), &["fetch"], flag)?;
                to_raw = Some(take_value(args, &mut idx, flag, inline_val)?);
            }
            "--format" => {
                ensure_subcommand_flag(subcommand.as_deref(), &["fetch"], flag)?;
                let raw = take_value(args, &mut idx, flag, inline_val)?;
                format = match raw.to_ascii_lowercase().as_str() {
                    "auto" => FormatPreference::Auto,
                    "camt" => FormatPreference::Camt,
                    "mt940" => FormatPreference::Mt940,
                    _ => {
                        return Err(CliError::InvalidValue {
                            flag: "--format".to_owned(),
                            reason: format!("expected 'auto', 'camt', or 'mt940', got '{raw}'"),
                        });
                    }
                };
                format_set = true;
            }
            "--max-pages" => {
                ensure_subcommand_flag(subcommand.as_deref(), &["fetch"], flag)?;
                let raw = take_value(args, &mut idx, flag, inline_val)?;
                let parsed = raw.parse::<usize>().map_err(|_| CliError::InvalidValue {
                    flag: "--max-pages".to_owned(),
                    reason: format!("expected a positive integer, got '{raw}'"),
                })?;
                if parsed == 0 {
                    return Err(CliError::InvalidValue {
                        flag: "--max-pages".to_owned(),
                        reason: "must be >= 1".to_owned(),
                    });
                }
                max_pages = parsed;
                max_pages_set = true;
            }
            "--max-entries" => {
                ensure_subcommand_flag(subcommand.as_deref(), &["fetch"], flag)?;
                let raw = take_value(args, &mut idx, flag, inline_val)?;
                let parsed = raw.parse::<u32>().map_err(|_| CliError::InvalidValue {
                    flag: "--max-entries".to_owned(),
                    reason: format!("expected a positive integer, got '{raw}'"),
                })?;
                if parsed == 0 {
                    return Err(CliError::InvalidValue {
                        flag: "--max-entries".to_owned(),
                        reason: "must be >= 1".to_owned(),
                    });
                }
                max_entries = Some(parsed);
            }
            "--include-raw" => {
                reject_inline_value(flag, inline_val)?;
                ensure_subcommand_flag(subcommand.as_deref(), &["fetch"], flag)?;
                include_raw = true;
            }
            other if other.starts_with('-') => {
                return Err(CliError::UnknownFlag(other.to_owned()));
            }
            other => {
                if subcommand.is_none()
                    && matches!(other, "diagnose" | "accounts" | "balance" | "fetch")
                {
                    subcommand = Some(other.to_owned());
                } else {
                    return Err(CliError::UnknownSubcommand(other.to_owned()));
                }
            }
        }

        idx += 1;
    }

    let subcommand = subcommand.ok_or(CliError::MissingSubcommand)?;
    if sync_only && subcommand != "diagnose" {
        return Err(CliError::UnknownFlag(format!(
            "--sync-only (not valid for subcommand '{subcommand}')"
        )));
    }
    if account.is_some() && !matches!(subcommand.as_str(), "balance" | "fetch") {
        return Err(CliError::UnknownFlag(format!(
            "--account (not valid for subcommand '{subcommand}')"
        )));
    }
    if subcommand != "fetch" {
        for (set, flag) in [
            (from_raw.is_some(), "--from"),
            (to_raw.is_some(), "--to"),
            (format_set, "--format"),
            (max_pages_set, "--max-pages"),
            (max_entries.is_some(), "--max-entries"),
            (include_raw, "--include-raw"),
        ] {
            if set {
                return Err(CliError::UnknownFlag(format!(
                    "{flag} (not valid for subcommand '{subcommand}')"
                )));
            }
        }
    }
    let replay_path = replay.map(PathBuf::from);
    let is_replay = replay_path.is_some();

    let env_non_empty = |key: &str| -> Option<String> {
        get_env(key).and_then(|v| {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        })
    };

    let blz_raw = blz
        .or_else(|| env_non_empty("FINTS_BLZ"))
        .ok_or_else(|| CliError::MissingRequired("--blz (or FINTS_BLZ)".to_owned()))?;
    let blz = Blz::new(blz_raw).map_err(|e| CliError::InvalidValue {
        flag: "--blz".to_owned(),
        reason: e.to_string(),
    })?;

    let directory_path = directory
        .or_else(|| env_non_empty("FINTS_DIRECTORY"))
        .map(PathBuf::from);

    let url = url.or_else(|| env_non_empty("FINTS_URL")).or_else(|| {
        if is_replay && directory_path.is_none() {
            Some(DEFAULT_REPLAY_URL.to_owned())
        } else {
            None
        }
    });

    if url.is_none() && directory_path.is_none() {
        return Err(CliError::MissingRequired(
            "--url (or FINTS_URL) or --directory (or FINTS_DIRECTORY)".to_owned(),
        ));
    }

    let user_raw = user
        .or_else(|| env_non_empty("FINTS_USER"))
        .or_else(|| is_replay.then(|| DEFAULT_REPLAY_USER.to_owned()))
        .ok_or_else(|| CliError::MissingRequired("--user (or FINTS_USER)".to_owned()))?;
    let user = UserId::new(user_raw).map_err(|e| CliError::InvalidValue {
        flag: "--user".to_owned(),
        reason: e.to_string(),
    })?;

    let customer_id = match customer_id.or_else(|| env_non_empty("FINTS_CUSTOMER_ID")) {
        Some(raw) => Some(UserId::new(raw).map_err(|e| CliError::InvalidValue {
            flag: "--customer-id".to_owned(),
            reason: e.to_string(),
        })?),
        None => None,
    };

    let product_id_raw = product_id
        .or_else(|| env_non_empty("FINTS_PRODUCT_ID"))
        .or_else(|| is_replay.then(|| DEFAULT_REPLAY_PRODUCT_ID.to_owned()))
        .ok_or_else(|| {
            CliError::MissingRequired("--product-id (or FINTS_PRODUCT_ID)".to_owned())
        })?;
    let product_id = ProductId::new(product_id_raw).map_err(|e| CliError::InvalidValue {
        flag: "--product-id".to_owned(),
        reason: e.to_string(),
    })?;

    let product_version_raw = product_version
        .or_else(|| env_non_empty("FINTS_PRODUCT_VERSION"))
        .unwrap_or_else(|| DEFAULT_PRODUCT_VERSION.to_owned());
    let product_version =
        ProductVersion::new(product_version_raw).map_err(|e| CliError::InvalidValue {
            flag: "--product-version".to_owned(),
            reason: e.to_string(),
        })?;

    let tan_method = match tan_method.or_else(|| env_non_empty("FINTS_TAN_METHOD")) {
        Some(raw) => Some(
            SecurityFunction::new(raw).map_err(|e| CliError::InvalidValue {
                flag: "--tan-method".to_owned(),
                reason: e.to_string(),
            })?,
        ),
        None => None,
    };

    let tan_medium = tan_medium
        .or_else(|| env_non_empty("FINTS_TAN_MEDIUM"))
        .and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        });

    let profile = match profile_raw.or_else(|| env_non_empty("FINTS_PROFILE")) {
        None => ProfilePreset::Default,
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "default" => ProfilePreset::Default,
            "ing" => ProfilePreset::Ing,
            "consorsbank" => ProfilePreset::Consorsbank,
            "dkb" => ProfilePreset::Dkb,
            _ => {
                return Err(CliError::InvalidValue {
                    flag: "--profile".to_owned(),
                    reason: format!(
                        "expected 'default', 'ing', 'consorsbank', or 'dkb', got '{raw}'"
                    ),
                });
            }
        },
    };

    let command = match subcommand.as_str() {
        "diagnose" => Command::Diagnose(DiagnoseArgs { sync_only }),
        "accounts" => Command::Accounts,
        "balance" => Command::Balance(BalanceArgs { account }),
        "fetch" => {
            let from = parse_opt_date(from_raw.as_deref(), "--from")?;
            let to = parse_opt_date(to_raw.as_deref(), "--to")?;
            let date_range = DateRange::new(from, to).map_err(|e| CliError::InvalidValue {
                flag: "--from/--to".to_owned(),
                reason: e.to_string(),
            })?;
            Command::Fetch(FetchArgs {
                account,
                date_range,
                format,
                max_pages,
                max_entries,
                include_raw,
            })
        }
        other => return Err(CliError::UnknownSubcommand(other.to_owned())),
    };

    Ok(ParseOutcome::Run(Box::new(CliArgs {
        blz,
        url,
        directory: directory_path,
        user,
        customer_id,
        product_id,
        product_version,
        tan_method,
        tan_medium,
        profile,
        replay: replay_path,
        trace_out: trace_out.map(PathBuf::from),
        json,
        non_interactive,
        command,
    })))
}

fn split_flag(token: &str) -> (&str, Option<&str>) {
    if token.starts_with('-')
        && let Some((flag, val)) = token.split_once('=')
    {
        return (flag, Some(val));
    }
    (token, None)
}

fn take_value(
    args: &[String],
    idx: &mut usize,
    flag: &str,
    inline_val: Option<&str>,
) -> Result<String, CliError> {
    if let Some(val) = inline_val {
        return Ok(val.to_owned());
    }
    let next = *idx + 1;
    let Some(val) = args.get(next) else {
        return Err(CliError::MissingValue(flag.to_owned()));
    };
    *idx = next;
    Ok(val.clone())
}

fn reject_inline_value(flag: &str, inline_val: Option<&str>) -> Result<(), CliError> {
    if inline_val.is_some() {
        return Err(CliError::InvalidValue {
            flag: flag.to_owned(),
            reason: "boolean flag does not accept a value".to_owned(),
        });
    }
    Ok(())
}

fn ensure_subcommand_flag(
    current: Option<&str>,
    allowed: &[&str],
    flag: &str,
) -> Result<(), CliError> {
    if let Some(sub) = current
        && !allowed.contains(&sub)
    {
        return Err(CliError::UnknownFlag(format!(
            "{flag} (not valid for subcommand '{sub}')"
        )));
    }
    Ok(())
}

fn parse_opt_date(raw: Option<&str>, flag: &str) -> Result<Option<Date>, CliError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let parsed = s.parse::<Date>().map_err(|e| CliError::InvalidValue {
        flag: flag.to_owned(),
        reason: format!("expected YYYY-MM-DD date, got '{s}': {e}"),
    })?;
    Ok(Some(parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_text_advises_reviewing_tan_device_names_before_public_sharing() {
        let text = usage_text();

        assert!(text.contains("TAN device names"));
        assert!(text.contains("diagnose"));
        assert!(text.contains("publicly"));
        assert!(text.contains("--profile"));
    }

    #[test]
    fn parses_profile_flag_and_env_var_with_generic_default() {
        let base = |extra: &[&str]| -> Vec<String> {
            let mut out: Vec<String> = [
                "--blz",
                "50010517",
                "--url",
                "https://fints.example/fints",
                "--user",
                "alice",
                "--product-id",
                "TESTPROD01",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            out.extend(extra.iter().map(|s| (*s).to_owned()));
            out.push("diagnose".to_owned());
            out
        };

        let ParseOutcome::Run(default_parsed) = parse_args_from(&base(&[]), |_| None).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(default_parsed.profile, ProfilePreset::Default);

        for (raw, expected, expected_id) in [
            ("default", ProfilePreset::Default, "default"),
            ("ing", ProfilePreset::Ing, "ing"),
            ("CONSORSBANK", ProfilePreset::Consorsbank, "consorsbank"),
            ("dkb", ProfilePreset::Dkb, "dkb"),
        ] {
            let ParseOutcome::Run(parsed) =
                parse_args_from(&base(&["--profile", raw]), |_| None).unwrap()
            else {
                panic!("expected Run");
            };
            assert_eq!(parsed.profile, expected);
            assert_eq!(parsed.profile.to_bank_profile().id, expected_id);
        }

        let ParseOutcome::Run(env_parsed) = parse_args_from(&base(&[]), |k| {
            (k == "FINTS_PROFILE").then(|| "ing".to_owned())
        })
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(env_parsed.profile, ProfilePreset::Ing);

        let err = parse_args_from(&base(&["--profile", "unknown"]), |_| None).unwrap_err();
        assert!(matches!(err, CliError::InvalidValue { flag, .. } if flag == "--profile"));
    }

    fn valid_base_args(extra: &[&str]) -> Vec<String> {
        let mut out: Vec<String> = [
            "--blz",
            "50010517",
            "--url",
            "https://fints.example/fints",
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        out.extend(extra.iter().map(|s| (*s).to_owned()));
        out
    }

    #[test]
    fn format_preference_maps_to_statement_format_and_parses_auto_camt_mt940() {
        assert_eq!(FormatPreference::Auto.to_statement_format(), None);
        assert_eq!(
            FormatPreference::Camt.to_statement_format(),
            Some(StatementFormat::Camt052)
        );
        assert_eq!(
            FormatPreference::Mt940.to_statement_format(),
            Some(StatementFormat::Mt940)
        );

        for (raw, expected) in [
            ("auto", FormatPreference::Auto),
            ("AUTO", FormatPreference::Auto),
            ("camt", FormatPreference::Camt),
            ("CAMT", FormatPreference::Camt),
            ("mt940", FormatPreference::Mt940),
        ] {
            let ParseOutcome::Run(parsed) =
                parse_args_from(&valid_base_args(&["fetch", "--format", raw]), |_| None).unwrap()
            else {
                panic!("expected Run");
            };
            let Command::Fetch(fetch) = parsed.command else {
                panic!("expected Fetch command");
            };
            assert_eq!(fetch.format, expected);
        }
    }

    #[test]
    fn rejects_invalid_max_pages_and_max_entries_values() {
        for raw in ["not-a-number", "-1", "0"] {
            let err = parse_args_from(&valid_base_args(&["fetch", "--max-pages", raw]), |_| None)
                .unwrap_err();
            assert!(
                matches!(err, CliError::InvalidValue { ref flag, .. } if flag == "--max-pages"),
                "expected InvalidValue for --max-pages={raw}, got {err:?}"
            );

            let err = parse_args_from(&valid_base_args(&["fetch", "--max-entries", raw]), |_| None)
                .unwrap_err();
            assert!(
                matches!(err, CliError::InvalidValue { ref flag, .. } if flag == "--max-entries"),
                "expected InvalidValue for --max-entries={raw}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_subcommand_restricted_flags_before_and_after_subcommand() {
        let disallowed_cases: &[(&[&str], &str)] = &[
            // --sync-only is diagnose-only
            (&["accounts", "--sync-only"], "--sync-only"),
            (&["--sync-only", "accounts"], "--sync-only"),
            (&["--sync-only", "balance"], "--sync-only"),
            (&["--sync-only", "fetch"], "--sync-only"),
            // --account is balance/fetch-only
            (&["diagnose", "--account", "1234"], "--account"),
            (&["--account", "1234", "diagnose"], "--account"),
            (&["accounts", "--account", "1234"], "--account"),
            (&["--account", "1234", "accounts"], "--account"),
            // fetch-only flags after subcommand
            (&["diagnose", "--from", "2026-01-01"], "--from"),
            (&["balance", "--to", "2026-01-31"], "--to"),
            (&["accounts", "--format", "camt"], "--format"),
            (&["diagnose", "--max-pages", "5"], "--max-pages"),
            (&["balance", "--max-entries", "10"], "--max-entries"),
            (&["accounts", "--include-raw"], "--include-raw"),
            // fetch-only flags before subcommand (post-loop validation)
            (&["--from", "2026-01-01", "diagnose"], "--from"),
            (&["--to", "2026-01-31", "accounts"], "--to"),
            (&["--format", "camt", "balance"], "--format"),
            (&["--max-pages", "5", "diagnose"], "--max-pages"),
            (&["--max-entries", "10", "accounts"], "--max-entries"),
            (&["--include-raw", "balance"], "--include-raw"),
        ];

        for &(extra, flag) in disallowed_cases {
            let err = parse_args_from(&valid_base_args(extra), |_| None).unwrap_err();
            assert!(
                matches!(err, CliError::UnknownFlag(ref msg) if msg.contains(flag)),
                "expected UnknownFlag mentioning {flag} for {extra:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_missing_or_invalid_required_options_and_unknown_subcommands() {
        let missing_cases: &[(&[&str], &[&str])] = &[
            (
                &[
                    "--url",
                    "https://fints.example/fints",
                    "--user",
                    "alice",
                    "--product-id",
                    "TESTPROD01",
                    "diagnose",
                ],
                &["--blz"],
            ),
            (
                &[
                    "--blz",
                    "50010517",
                    "--user",
                    "alice",
                    "--product-id",
                    "TESTPROD01",
                    "diagnose",
                ],
                &["--url", "--directory"],
            ),
            (
                &[
                    "--blz",
                    "50010517",
                    "--url",
                    "https://fints.example/fints",
                    "--product-id",
                    "TESTPROD01",
                    "diagnose",
                ],
                &["--user"],
            ),
            (
                &[
                    "--blz",
                    "50010517",
                    "--url",
                    "https://fints.example/fints",
                    "--user",
                    "alice",
                    "diagnose",
                ],
                &["--product-id"],
            ),
        ];

        for &(raw_args, expected_substrings) in missing_cases {
            let owned: Vec<String> = raw_args.iter().map(|s| (*s).to_owned()).collect();
            let err = parse_args_from(&owned, |_| None).unwrap_err();
            assert!(
                matches!(
                    err,
                    CliError::MissingRequired(ref msg)
                        if expected_substrings.iter().all(|s| msg.contains(s))
                ),
                "expected MissingRequired containing {expected_substrings:?} for {raw_args:?}, got {err:?}"
            );
        }

        // Invalid values (incl. empty and 26-char --product-id exceeding 25 chars)
        let invalid_cases: &[(&str, &str)] = &[
            ("--blz", "1234"),
            ("--user", "   "),
            ("--customer-id", "  "),
            ("--product-id", ""),
            ("--product-id", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"),
            ("--product-version", "123456"),
            ("--tan-method", "abc"),
        ];

        for &(expected_flag, bad_value) in invalid_cases {
            let err = parse_args_from(
                &valid_base_args(&[expected_flag, bad_value, "diagnose"]),
                |_| None,
            )
            .unwrap_err();
            assert!(
                matches!(err, CliError::InvalidValue { ref flag, .. } if flag == expected_flag),
                "expected InvalidValue for {expected_flag}={bad_value:?}, got {err:?}"
            );
        }

        // Unknown subcommand & unexpected extra positional argument
        let err = parse_args_from(&valid_base_args(&["transfer"]), |_| None).unwrap_err();
        assert_eq!(err, CliError::UnknownSubcommand("transfer".to_owned()));

        let err =
            parse_args_from(&valid_base_args(&["diagnose", "unexpected"]), |_| None).unwrap_err();
        assert_eq!(err, CliError::UnknownSubcommand("unexpected".to_owned()));

        // Whitespace-only --tan-medium normalizes to None
        let ParseOutcome::Run(parsed) = parse_args_from(
            &valid_base_args(&["--tan-medium", "   ", "diagnose"]),
            |_| None,
        )
        .unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(parsed.tan_medium, None);
    }
}
