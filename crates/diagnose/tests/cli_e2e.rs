//! End-to-end offline tests for `fints-diagnose` against `dummybank::DummyBank`
//! and `rs_fints::ReplayTransport`.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use dummybank::{
    DummyBank, DummyBankConfig, LoginScaMode, TestAccountFixture, TestBalanceFixture, TestCamtPage,
    TestMt940Page, TestSepaAccountFixture, build_matrix_hhduc,
};
use fints_diagnose::{
    AccountsReport, BalanceReport, BoxFuture, CliEnvelope, CliError, CliExitCode, Command,
    DEFAULT_MAX_PAGES, DEFAULT_PRODUCT_VERSION, DEFAULT_REPLAY_PRODUCT_ID, DEFAULT_REPLAY_URL,
    DEFAULT_REPLAY_USER, DiagnoseReport, FetchReport, FormatPreference, IoError, OUTPUT_SCHEMA,
    OutputStatus, ParseOutcome, Prompt, Sleeper, parse_args_from, run_with_env, usage_text,
};
use jiff::Timestamp;
use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{
    FetchCompleteness, MaskedTrace, Pin, StatementFormat, TRACE_FORMAT, Tan, Transport,
    TransportError,
};
use tempfile::TempDir;

#[test]
fn cli_help_flag_outputs_usage_text() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_fints-diagnose"))
        .arg("--help")
        .output()
        .expect("CLI help must run");
    assert!(output.status.success());
    let actual = String::from_utf8(output.stdout).expect("CLI help must be UTF-8");
    assert_eq!(
        actual.replace("\r\n", "\n"),
        usage_text().replace("\r\n", "\n"),
    );
}

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

fn env_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    let map: HashMap<&'a str, &'a str> = pairs.iter().copied().collect();
    move |key: &str| map.get(key).map(|v| (*v).to_owned())
}

fn empty_env(_: &str) -> Option<String> {
    None
}

#[derive(Default)]
struct MockPrompt {
    pins: VecDeque<String>,
    tans: VecDeque<String>,
    notices: Vec<String>,
    pin_prompts_seen: usize,
    tan_prompts_seen: usize,
}

impl MockPrompt {
    fn with_tans(tans: &[&str]) -> Self {
        Self {
            tans: tans.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        }
    }

    fn with_pin_and_tans(pin: &str, tans: &[&str]) -> Self {
        Self {
            pins: VecDeque::from([pin.to_owned()]),
            tans: tans.iter().map(|s| (*s).to_owned()).collect(),
            ..Default::default()
        }
    }
}

impl Prompt for MockPrompt {
    fn read_pin(&mut self, _prompt: &str) -> Result<Pin, IoError> {
        self.pin_prompts_seen += 1;
        let raw = self
            .pins
            .pop_front()
            .ok_or_else(|| IoError::InvalidSecret("no queued PIN in MockPrompt".to_owned()))?;
        Pin::new(raw).map_err(|e| IoError::InvalidSecret(e.to_string()))
    }

    fn read_tan(&mut self, _prompt: &str) -> Result<Tan, IoError> {
        self.tan_prompts_seen += 1;
        let raw = self
            .tans
            .pop_front()
            .ok_or_else(|| IoError::InvalidSecret("no queued TAN in MockPrompt".to_owned()))?;
        Tan::new(raw).map_err(|e| IoError::InvalidSecret(e.to_string()))
    }

    fn write_notice(&mut self, message: &str) {
        self.notices.push(message.to_owned());
    }
}

#[derive(Default)]
struct RecordingSleeper {
    deadlines: Mutex<Vec<Timestamp>>,
}

impl RecordingSleeper {
    fn deadlines(&self) -> Vec<Timestamp> {
        self.deadlines.lock().unwrap().clone()
    }
}

impl Sleeper for RecordingSleeper {
    fn sleep_until<'a>(&'a self, deadline: Timestamp) -> BoxFuture<'a, ()> {
        self.deadlines.lock().unwrap().push(deadline);
        Box::pin(async {})
    }
}

struct InterceptTransport<F> {
    inner: Arc<DummyBank>,
    transform: F,
}

impl<F> Transport for InterceptTransport<F>
where
    F: Fn(&[u8], Vec<u8>) -> Vec<u8> + Send + Sync,
{
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> rs_fints::BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let req = fints_message.to_vec();
        Box::pin(async move {
            let resp = self.inner.exchange(url, &req).await?;
            Ok((self.transform)(&req, resp))
        })
    }
}

fn extract_request_business_codes(raw_req: &[u8]) -> Vec<String> {
    let outer = tokenize(raw_req).unwrap();
    let Some(hnvsd) = outer.iter().find(|s| s.code == "HNVSD") else {
        return Vec::new();
    };
    let Some(inner_bytes) = hnvsd.element(0).and_then(Element::as_binary) else {
        return Vec::new();
    };
    let inner = tokenize(inner_bytes).unwrap();
    inner
        .iter()
        .filter(|s| s.code != "HNSHK" && s.code != "HNSHA")
        .map(|s| s.code.clone())
        .collect()
}

fn rewrite_response_inner_segments(raw: &[u8], f: impl FnOnce(&mut Vec<RawSegment>)) -> Vec<u8> {
    let mut outer = tokenize(raw).unwrap();
    let mut last_inner_num = 2u16;
    if let Some(hnvsd) = outer.iter_mut().find(|s| s.code == "HNVSD")
        && let Some(Element::Binary(inner_bytes)) = hnvsd.elements.get_mut(0)
    {
        let mut inner = tokenize(inner_bytes).unwrap();
        f(&mut inner);
        last_inner_num = inner.last().map_or(2, |s| s.number);
        *inner_bytes = serialize(&inner).unwrap();
    }
    if let Some(hnhbk) = outer.first_mut()
        && hnhbk.code == "HNHBK"
        && let Some(len_elem) = hnhbk.elements.get_mut(0)
    {
        *len_elem = Element::text("000000000000");
    }
    if let Some(hnhbs) = outer.last_mut()
        && hnhbs.code == "HNHBS"
    {
        hnhbs.number = last_inner_num + 1;
    }
    let mut out = serialize(&outer).unwrap();
    let len_str = format!("{:012}", out.len());
    out[10..22].copy_from_slice(len_str.as_bytes());
    out
}

fn sample_camt_xml(
    ref_id: &str,
    amount: &str,
    cdt_dbt: &str,
    counterparty: &str,
    counterparty_iban: &str,
    remittance: &str,
) -> Vec<u8> {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <GrpHdr><MsgId>MSG-{ref_id}</MsgId></GrpHdr>
    <Rpt>
      <Id>RPT-{ref_id}</Id>
      <CreDtTm>2026-03-15T10:00:00Z</CreDtTm>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">{amount}</Amt>
        <CdtDbtInd>{cdt_dbt}</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <ValDt><Dt>2026-03-14</Dt></ValDt>
        <AcctSvcrRef>{ref_id}</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <Refs><EndToEndId>E2E-{ref_id}</EndToEndId></Refs>
            <RltdPties>
              <Dbtr><Pty><Nm>{counterparty}</Nm></Pty></Dbtr>
              <Cdtr><Pty><Nm>{counterparty}</Nm></Pty></Cdtr>
              <CdtrAcct><Id><IBAN>{counterparty_iban}</IBAN></Id></CdtrAcct>
            </RltdPties>
            <RmtInf><Ustrd>{remittance}</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#
    )
    .into_bytes()
}

fn sample_mt940_bytes(counterparty: &str, remittance: &str) -> Vec<u8> {
    format!(
        ":20:STARTUMS\r\n:25:12030000/0012345678\r\n:28C:00001/001\r\n\
         :60F:C260301EUR2500,00\r\n\
         :61:2603140314D88,50NMSCEREF123//BANKMTREF1\r\n\
         :86:166?00SEPA-UEBERWEISUNG?20SVWZ+{remittance}?32{counterparty}\r\n\
         :62F:C260314EUR2411,50\r\n-\r\n"
    )
    .into_bytes()
}

fn base_cli_args(subcommand_args: &[&str]) -> Vec<String> {
    let mut out = args(&[
        "--blz",
        "12030000",
        "--url",
        "https://dummybank.invalid/fints",
        "--user",
        "alice",
        "--product-id",
        "TESTPROD01",
    ]);
    out.extend(args(subcommand_args));
    out
}

// ---------------------------------------------------------------------------
// 1. CLI argument parsing & security
// ---------------------------------------------------------------------------

#[tokio::test]
async fn unknown_flags_reject_without_echoing_inline_or_following_values_in_text_and_json_modes() {
    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["diagnose", "--pin", "TopSecretPin99"],
            "TopSecretPin99",
            "--pin",
        ),
        (
            &["diagnose", "--pin=TopSecretPin99"],
            "TopSecretPin99",
            "--pin",
        ),
        (&["diagnose", "--tan", "654321"], "654321", "--tan"),
        (&["diagnose", "--tan=654321"], "654321", "--tan"),
        (&["diagnose", "-p=TopSecretPin99"], "TopSecretPin99", "-p"),
        (
            &["diagnose", "-pin=TopSecretPin99"],
            "TopSecretPin99",
            "-pin",
        ),
        (&["diagnose", "-t=654321"], "654321", "-t"),
        (&["diagnose", "-=TopSecretPin99"], "TopSecretPin99", "-"),
        (
            &["diagnose", "--unknown=TopSecretPin99"],
            "TopSecretPin99",
            "--unknown",
        ),
    ];

    let sleeper = RecordingSleeper::default();
    for &(raw_args, secret, flag_name) in cases {
        let raw = args(raw_args);
        assert_eq!(
            parse_args_from(&raw, empty_env),
            Err(CliError::UnknownFlag(flag_name.to_owned()))
        );
        let expected_phrase = format!("unknown option: '{flag_name}'");

        // Plain-text mode
        let mut prompt = MockPrompt::default();
        let text_out = run_with_env(&raw, empty_env, None, &mut prompt, &sleeper).await;
        assert_eq!(text_out.exit_code, CliExitCode::Error);
        assert!(
            text_out.stdout.contains(&expected_phrase),
            "expected text error to contain {expected_phrase:?}, got: {}",
            text_out.stdout
        );
        assert!(
            !text_out.stdout.contains(secret),
            "secret '{secret}' leaked into text error output"
        );

        // JSON mode
        let mut json_args = raw;
        json_args.push("--json".to_owned());
        let json_out = run_with_env(&json_args, empty_env, None, &mut prompt, &sleeper).await;
        assert_eq!(json_out.exit_code, CliExitCode::Error);
        assert!(
            !json_out.stdout.contains(secret),
            "secret '{secret}' leaked into JSON error output"
        );
        let env: CliEnvelope<serde_json::Value> = serde_json::from_str(&json_out.stdout).unwrap();
        assert_eq!(env.schema, OUTPUT_SCHEMA);
        assert_eq!(env.command, "cli");
        assert_eq!(env.status, OutputStatus::Error);
        let err = env.error.unwrap();
        assert_eq!(err.kind, "cli_error");
        assert!(err.message.contains(&expected_phrase));
    }

    // Non-flag positional tokens containing '=' must not be split as flags.
    assert_eq!(
        parse_args_from(&args(&["foo=bar"]), empty_env),
        Err(CliError::UnknownSubcommand("foo=bar".to_owned()))
    );
}

#[test]
fn cli_flags_override_fints_env_vars_and_defaults_apply() {
    let env = env_from(&[
        ("FINTS_BLZ", "50010517"),
        ("FINTS_URL", "https://env.invalid/fints"),
        ("FINTS_DIRECTORY", "/env/dir.csv"),
        ("FINTS_USER", "env-user"),
        ("FINTS_CUSTOMER_ID", "env-cust"),
        ("FINTS_PRODUCT_ID", "ENVPROD001"),
        ("FINTS_PRODUCT_VERSION", "9.9"),
        ("FINTS_TAN_METHOD", "921"),
        ("FINTS_TAN_MEDIUM", "EnvPhone"),
    ]);

    // 1. Env vars fill everything when CLI flags are absent.
    let parsed_env = parse_args_from(&args(&["fetch"]), &env).unwrap();
    let ParseOutcome::Run(cli_env) = parsed_env else {
        panic!("expected Run");
    };
    assert_eq!(cli_env.blz.as_str(), "50010517");
    assert_eq!(cli_env.url.as_deref(), Some("https://env.invalid/fints"));
    assert_eq!(
        cli_env.directory.as_deref(),
        Some(std::path::Path::new("/env/dir.csv"))
    );
    assert_eq!(cli_env.user.as_str(), "env-user");
    assert_eq!(
        cli_env.customer_id.as_ref().map(|u| u.as_str()),
        Some("env-cust")
    );
    assert_eq!(cli_env.product_id.as_str(), "ENVPROD001");
    assert_eq!(cli_env.product_version.as_str(), "9.9");
    assert_eq!(cli_env.tan_method.as_ref().map(|s| s.as_str()), Some("921"));
    assert_eq!(cli_env.tan_medium.as_deref(), Some("EnvPhone"));
    if let Command::Fetch(f) = &cli_env.command {
        assert_eq!(f.format, FormatPreference::Auto);
        assert_eq!(f.max_pages, DEFAULT_MAX_PAGES);
        assert!(!f.include_raw);
    } else {
        panic!("expected Fetch");
    }

    // 2. CLI flags take precedence over FINTS_* env vars.
    let parsed_override = parse_args_from(
        &args(&[
            "--blz",
            "12030000",
            "--url=https://cli.invalid/fints",
            "--user",
            "cli-user",
            "--customer-id",
            "cli-cust",
            "--product-id",
            "CLIPROD001",
            "--product-version",
            "2.5",
            "--tan-method",
            "922",
            "--tan-medium",
            "CliReader",
            "diagnose",
            "--sync-only",
        ]),
        &env,
    )
    .unwrap();
    let ParseOutcome::Run(cli_ovr) = parsed_override else {
        panic!("expected Run");
    };
    assert_eq!(cli_ovr.blz.as_str(), "12030000");
    assert_eq!(cli_ovr.url.as_deref(), Some("https://cli.invalid/fints"));
    assert_eq!(cli_ovr.user.as_str(), "cli-user");
    assert_eq!(
        cli_ovr.customer_id.as_ref().map(|u| u.as_str()),
        Some("cli-cust")
    );
    assert_eq!(cli_ovr.product_id.as_str(), "CLIPROD001");
    assert_eq!(cli_ovr.product_version.as_str(), "2.5");
    assert_eq!(cli_ovr.tan_method.as_ref().map(|s| s.as_str()), Some("922"));
    assert_eq!(cli_ovr.tan_medium.as_deref(), Some("CliReader"));

    // 3. Default product_version = "0.1" and --replay credential-free defaults.
    let parsed_replay = parse_args_from(
        &args(&["--blz", "12030000", "--replay", "trace.json", "diagnose"]),
        empty_env,
    )
    .unwrap();
    let ParseOutcome::Run(cli_rep) = parsed_replay else {
        panic!("expected Run");
    };
    assert_eq!(cli_rep.url.as_deref(), Some(DEFAULT_REPLAY_URL));
    assert_eq!(cli_rep.user.as_str(), DEFAULT_REPLAY_USER);
    assert_eq!(cli_rep.product_id.as_str(), DEFAULT_REPLAY_PRODUCT_ID);
    assert_eq!(cli_rep.product_version.as_str(), DEFAULT_PRODUCT_VERSION);
    assert_eq!(
        cli_rep.replay.as_deref(),
        Some(std::path::Path::new("trace.json"))
    );
}

#[tokio::test]
async fn validates_invalid_flags_dates_max_pages_and_help_exit_zero() {
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // -h and --help exit 0 with usage documentation.
    for help_flag in ["-h", "--help"] {
        let out = run_with_env(&args(&[help_flag]), empty_env, None, &mut prompt, &sleeper).await;
        assert_eq!(out.exit_code, CliExitCode::Ok);
        assert!(out.stdout.contains("fints-diagnose"));
        assert!(out.stdout.contains("COMMANDS:"));
        assert!(out.stdout.contains("EXIT CODES:"));
    }

    let usage = usage_text();
    assert!(usage.contains("FINTS_PIN"));
    assert!(usage.contains("FINTS_TAN"));
    assert!(
        usage
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
            .all(|token| token != "--pin" && token != "--tan"),
        "usage_text() must not mention --pin or --tan"
    );

    // Invalid flag / missing subcommand / invalid dates / from > to / max-pages 0
    assert!(matches!(
        parse_args_from(&args(&["--bogus", "diagnose"]), empty_env),
        Err(CliError::UnknownFlag(_))
    ));
    assert!(matches!(
        parse_args_from(&args(&["--blz", "12030000"]), empty_env),
        Err(CliError::MissingSubcommand)
    ));
    assert!(matches!(
        parse_args_from(&args(&["invalid-cmd"]), empty_env),
        Err(CliError::UnknownSubcommand(_))
    ));
    assert!(matches!(
        parse_args_from(&args(&["diagnose", "--blz"]), empty_env),
        Err(CliError::MissingValue(_))
    ));
    assert!(matches!(
        parse_args_from(&args(&["diagnose", "--json=true"]), empty_env),
        Err(CliError::InvalidValue { .. })
    ));
    assert!(matches!(
        parse_args_from(
            &base_cli_args(&["accounts", "--from", "2026-03-01"]),
            empty_env
        ),
        Err(CliError::UnknownFlag(_))
    ));
    assert!(matches!(
        parse_args_from(&base_cli_args(&["balance", "--sync-only"]), empty_env),
        Err(CliError::UnknownFlag(_))
    ));
    assert!(matches!(
        parse_args_from(&base_cli_args(&["fetch", "--from", "2026-99-99"]), empty_env),
        Err(CliError::InvalidValue { ref flag, .. }) if flag == "--from"
    ));
    assert!(matches!(
        parse_args_from(&base_cli_args(&["fetch", "--to", "not-a-date"]), empty_env),
        Err(CliError::InvalidValue { ref flag, .. }) if flag == "--to"
    ));
    assert!(matches!(
        parse_args_from(
            &base_cli_args(&["fetch", "--from", "2026-03-20", "--to", "2026-03-10"]),
            empty_env,
        ),
        Err(CliError::InvalidValue { ref flag, .. }) if flag == "--from/--to"
    ));
    assert!(matches!(
        parse_args_from(&base_cli_args(&["fetch", "--max-pages", "0"]), empty_env),
        Err(CliError::InvalidValue { ref flag, .. }) if flag == "--max-pages"
    ));
    assert!(matches!(
        parse_args_from(&base_cli_args(&["fetch", "--max-entries", "0"]), empty_env),
        Err(CliError::InvalidValue { ref flag, .. }) if flag == "--max-entries"
    ));
    assert!(matches!(
        parse_args_from(&base_cli_args(&["fetch", "--format", "csv"]), empty_env),
        Err(CliError::InvalidValue { ref flag, .. }) if flag == "--format"
    ));
}

// ---------------------------------------------------------------------------
// 2. Directory lookup (--directory)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn resolves_endpoint_url_from_simple_and_dk_csv_directories_and_errors_on_missing_blz() {
    let dir = TempDir::new().unwrap();
    let csv_path = dir.path().join("banks.csv");
    std::fs::write(
        &csv_path,
        concat!(
            "blz;bic;name;url\n",
            "12030000;BYLADEM1001;DKB;https://csv-simple.dkb.invalid/fints\n",
            "1;50010517;ING-DiBa;Frankfurt;ING;INGDDEFFXXX;;;;https://csv-dk.ing.invalid/fints\n",
        ),
    )
    .unwrap();
    let csv_str = csv_path.to_str().unwrap();

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // 1. 4-column simple CSV lookup (DKB 12030000)
    let dkb_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let dkb_out = run_with_env(
        &args(&[
            "--blz",
            "12030000",
            "--directory",
            csv_str,
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
            "--json",
            "diagnose",
            "--sync-only",
        ]),
        &env,
        Some(Arc::clone(&dkb_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(dkb_out.exit_code, CliExitCode::Ok);
    let dkb_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&dkb_out.stdout).unwrap();
    let dkb_report = dkb_env.data.unwrap();
    assert_eq!(
        dkb_report.endpoint_url,
        "https://csv-simple.dkb.invalid/fints"
    );
    assert_eq!(dkb_report.profile.id, "default");
    assert!(dkb_bank.all_dialogs_ended());

    // 2. DK fints_institute.csv style row (ING 50010517) — defaults to generic profile unless --profile is passed
    let ing_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("50010517"),
    ));
    let ing_out = run_with_env(
        &args(&[
            "--blz",
            "50010517",
            "--directory",
            csv_str,
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
            "--json",
            "diagnose",
            "--sync-only",
        ]),
        &env,
        Some(Arc::clone(&ing_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(ing_out.exit_code, CliExitCode::Ok);
    let ing_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&ing_out.stdout).unwrap();
    let ing_report = ing_env.data.unwrap();
    assert_eq!(ing_report.endpoint_url, "https://csv-dk.ing.invalid/fints");
    assert_eq!(ing_report.profile.id, "default");
    assert_eq!(ing_report.profile.init_mode, "standard");
    assert!(ing_bank.all_dialogs_ended());

    // 2b. Explicit --profile ing opts into DirectPinOnly preset
    let ing_opt_in_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("50010517"),
    ));
    let ing_opt_in_out = run_with_env(
        &args(&[
            "--blz",
            "50010517",
            "--directory",
            csv_str,
            "--profile",
            "ing",
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
            "--json",
            "diagnose",
            "--sync-only",
        ]),
        &env,
        Some(Arc::clone(&ing_opt_in_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(ing_opt_in_out.exit_code, CliExitCode::Ok);
    let ing_opt_in_env: CliEnvelope<DiagnoseReport> =
        serde_json::from_str(&ing_opt_in_out.stdout).unwrap();
    let ing_opt_in_report = ing_opt_in_env.data.unwrap();
    assert_eq!(ing_opt_in_report.profile.id, "ing");
    assert_eq!(ing_opt_in_report.profile.init_mode, "direct_pin_only");
    assert!(ing_opt_in_bank.all_dialogs_ended());

    // 3. Missing BLZ returns exit code 1 with directory_error
    let miss_out = run_with_env(
        &args(&[
            "--blz",
            "99999999",
            "--directory",
            csv_str,
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
            "--json",
            "diagnose",
        ]),
        &env,
        None,
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(miss_out.exit_code, CliExitCode::Error);
    let miss_env: CliEnvelope<serde_json::Value> = serde_json::from_str(&miss_out.stdout).unwrap();
    assert_eq!(miss_env.status, OutputStatus::Error);
    let err = miss_env.error.unwrap();
    assert_eq!(err.kind, "directory_error");
    assert!(err.message.contains("99999999"));
}

// ---------------------------------------------------------------------------
// 3. diagnose command & PII redaction
// ---------------------------------------------------------------------------

#[tokio::test]
async fn diagnose_full_and_sync_only_emit_capabilities_and_redact_all_pii_canaries() {
    const CANARY_PIN: &str = "CanaryPin99887";
    const CANARY_TAN: &str = "741852";
    const CANARY_USER: &str = "canary_user_id_alice";
    const CANARY_SYS: &str = "CANARY-SYS-ID-7777";
    const CANARY_IBAN: &str = "DE89370400440532013000";
    const CANARY_ACCT: &str = "0012345678";
    const CANARY_OWNER: &str = "Canary Owner Magdalena";
    const CANARY_PARTY: &str = "Canary Counterparty GmbH";
    const CANARY_REMIT: &str = "Canary Remittance Payroll 99";

    let mut cfg = DummyBankConfig::default()
        .with_expected_pin(CANARY_PIN)
        .with_extra_notice("3050", "BPD nicht mehr aktuell")
        .with_login_sca(LoginScaMode::ManualTan {
            expected_tan: CANARY_TAN.into(),
            challenge_text: "Enter canary TAN".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        });
    cfg.assigned_system_id = CANARY_SYS.into();
    cfg.camt_descriptors = vec![
        "urn:iso:std:iso:20022:tech:xsd:camt.052.001.02".into(),
        "urn:iso:std:iso:20022:tech:xsd:camt.052.001.08".into(),
        "urn:iso:std:iso:20022:tech:xsd:camt.052.001.09".into(),
    ];
    cfg.accounts = vec![TestAccountFixture {
        account_number: CANARY_ACCT.into(),
        subaccount: Some("00".into()),
        blz: "12030000".into(),
        iban: CANARY_IBAN.into(),
        currency: "EUR".into(),
        owner_name: CANARY_OWNER.into(),
        product_name: "Girokonto".into(),
        allowed_orders: vec!["HKSAL".into(), "HKCAZ".into(), "HKKAZ".into()],
    }];
    cfg.camt_pages = vec![TestCamtPage {
        booked_xmls: vec![sample_camt_xml(
            "REF-CANARY",
            "100.00",
            "DBIT",
            CANARY_PARTY,
            "DE12500105170648489890",
            CANARY_REMIT,
        )],
        ..Default::default()
    }];

    let canaries = [
        CANARY_PIN,
        CANARY_TAN,
        CANARY_USER,
        CANARY_SYS,
        CANARY_IBAN,
        CANARY_ACCT,
        CANARY_OWNER,
        CANARY_PARTY,
        CANARY_REMIT,
    ];

    let env = env_from(&[("FINTS_PIN", CANARY_PIN), ("FINTS_TAN", CANARY_TAN)]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // Full diagnose --json
    let bank_json = Arc::new(DummyBank::new(cfg.clone()));
    let cli_json = args(&[
        "--blz",
        "12030000",
        "--url",
        "https://dummybank.invalid/fints",
        "--user",
        CANARY_USER,
        "--product-id",
        "TESTPROD01",
        "--json",
        "diagnose",
    ]);
    let out_json = run_with_env(
        &cli_json,
        &env,
        Some(Arc::clone(&bank_json) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_json.exit_code, CliExitCode::Ok);
    assert!(bank_json.all_dialogs_ended());

    for canary in canaries {
        assert!(
            !out_json.stdout.contains(canary),
            "PII/secret canary '{canary}' leaked into diagnose --json stdout"
        );
    }
    assert!(
        !out_json.stdout.contains("mobile_masked"),
        "mobile_masked field must not appear in diagnose --json stdout"
    );
    assert!(
        !out_json.stdout.contains("+49****890"),
        "masked mobile phone number leaked into diagnose --json stdout"
    );

    let parsed: CliEnvelope<DiagnoseReport> = serde_json::from_str(&out_json.stdout).unwrap();
    assert_eq!(parsed.schema, OUTPUT_SCHEMA);
    assert_eq!(parsed.command, "diagnose");
    assert_eq!(parsed.status, OutputStatus::Ok);

    let report = parsed.data.unwrap();
    assert_eq!(report.profile.id, "default");
    assert_eq!(report.profile.maturity, "verified");
    assert!(report.session.has_user_id);
    assert!(report.session.has_system_id);
    assert_eq!(
        report.session.allowed_security_functions,
        vec!["921", "922"]
    );
    assert!(
        report.sync_notices.iter().any(|n| n.code == "3050"),
        "expected 3050 sync notice"
    );

    let caps = report.capabilities.unwrap();
    let order_codes: Vec<&str> = caps.orders.iter().map(|o| o.order.as_str()).collect();
    assert_eq!(
        order_codes,
        vec!["HKSAL", "HKCAZ", "HKKAZ", "HKSPA", "HKTAB", "HKTAN"]
    );
    assert!(caps.orders.iter().all(|o| o.supported));
    assert_eq!(
        caps.camt.selected_supported_descriptor.as_deref(),
        Some("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08")
    );
    assert_eq!(
        caps.camt.highest_advertised_descriptor.as_deref(),
        Some("urn:iso:std:iso:20022:tech:xsd:camt.052.001.09")
    );
    let hipins = caps.hipins.unwrap();
    assert_eq!(hipins.job_tan_required.get("HKCAZ"), Some(&true));
    assert_eq!(hipins.job_tan_required.get("HKSAL"), Some(&false));
    assert!(
        caps.tan_methods
            .iter()
            .any(|m| m.sec_func == "921" && m.allowed_by_3920 && m.decoupled_capable)
    );
    assert!(
        caps.tan_methods
            .iter()
            .any(|m| m.sec_func == "922" && m.allowed_by_3920 && !m.decoupled_capable)
    );

    let tm = report.tan_media_discovery.unwrap();
    assert_eq!(tm.status, "ok");
    assert_eq!(tm.media.len(), 2);
    assert_eq!(tm.media[0].name, "iPhone-Push");

    let open_sum = report.dialog_open.unwrap();
    assert_eq!(open_sum.status, "ok");
    assert_eq!(open_sum.account_count, 1);
    assert_eq!(
        open_sum.accounts[0].masked_iban.as_deref(),
        Some("DE89****3000")
    );
    assert_eq!(
        open_sum.accounts[0].masked_account_number.as_deref(),
        Some("****5678")
    );

    // Full diagnose plain-text mode
    let bank_text = Arc::new(DummyBank::new(cfg.clone()));
    let cli_text = args(&[
        "--blz",
        "12030000",
        "--url",
        "https://dummybank.invalid/fints",
        "--user",
        CANARY_USER,
        "--product-id",
        "TESTPROD01",
        "diagnose",
    ]);
    let out_text = run_with_env(
        &cli_text,
        &env,
        Some(Arc::clone(&bank_text) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_text.exit_code, CliExitCode::Ok);
    assert!(bank_text.all_dialogs_ended());
    for canary in canaries {
        assert!(
            !out_text.stdout.contains(canary),
            "PII/secret canary '{canary}' leaked into diagnose plain-text stdout"
        );
    }
    assert!(out_text.stdout.contains("maturity: verified"));
    assert!(out_text.stdout.contains("Order Capabilities:"));
    assert!(out_text.stdout.contains("TAN Methods (HITANS x 3920):"));
    assert!(
        out_text
            .stdout
            .contains("Sync notices:\n  - 3050 BPD nicht mehr aktuell\n")
    );
    assert!(out_text.stdout.contains("DE89****3000"));
    assert!(out_text.stdout.contains("****5678"));

    // diagnose --sync-only --json skips TAN media and open
    let bank_sync = Arc::new(DummyBank::new(cfg));
    let cli_sync = args(&[
        "--blz",
        "12030000",
        "--url",
        "https://dummybank.invalid/fints",
        "--user",
        CANARY_USER,
        "--product-id",
        "TESTPROD01",
        "--json",
        "diagnose",
        "--sync-only",
    ]);
    let out_sync = run_with_env(
        &cli_sync,
        &env,
        Some(Arc::clone(&bank_sync) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_sync.exit_code, CliExitCode::Ok);
    assert!(bank_sync.all_dialogs_ended());
    let sync_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&out_sync.stdout).unwrap();
    let sync_report = sync_env.data.unwrap();
    assert!(sync_report.sync_only);
    assert!(sync_report.capabilities.is_some());
    assert_eq!(sync_report.tan_media_discovery.unwrap().status, "skipped");
    assert_eq!(sync_report.dialog_open.unwrap().status, "skipped");
}

#[tokio::test]
async fn diagnose_retains_bpd_and_profile_report_when_open_fails_or_hits_action_required() {
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // Case A: open() fails with bank error 9942 / 9800 after synchronise succeeded.
    let inner_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let fail_open_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&inner_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            let codes = extract_request_business_codes(req);
            let is_normal_open = codes.iter().any(|c| c == "HKIDN")
                && !codes.iter().any(|c| c == "HKSYN" || c == "HKTAB");
            if !is_normal_open {
                return resp;
            }
            rewrite_response_inner_segments(&resp, |segs| {
                *segs = vec![
                    RawSegment::new(
                        "HIRMG",
                        2,
                        2,
                        vec![
                            Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ]),
                            Element::group(vec![
                                Element::text("9800"),
                                Element::Empty,
                                Element::text("Dialog abgebrochen."),
                            ]),
                        ],
                    ),
                    RawSegment::new(
                        "HIRMS",
                        3,
                        2,
                        vec![Element::group(vec![
                            Element::text("9942"),
                            Element::Empty,
                            Element::text("PIN ungültig."),
                        ])],
                    )
                    .with_reference(3),
                ];
            })
        },
    });

    let err_out = run_with_env(
        &base_cli_args(&["--json", "diagnose"]),
        &env,
        Some(fail_open_transport),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(err_out.exit_code, CliExitCode::Error);
    let err_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&err_out.stdout).unwrap();
    assert_eq!(err_env.status, OutputStatus::Error);
    let report = err_env
        .data
        .expect("DiagnoseReport must be retained when open fails");
    assert_eq!(report.profile.maturity, "verified");
    assert!(report.capabilities.is_some());
    assert_eq!(report.dialog_open.unwrap().status, "error");
    let err = err_env.error.unwrap();
    assert_eq!(err.kind, "bank_error");
    assert_eq!(err.primary_code.as_deref(), Some("9942"));
    assert!(err.return_codes.iter().any(|rc| rc.code == "9800"));

    // Case B: open() hits --non-interactive ActionRequired (exit code 2).
    let sca_bank = Arc::new(DummyBank::new(DummyBankConfig::default().with_login_sca(
        LoginScaMode::ManualTan {
            expected_tan: "555666".into(),
            challenge_text: "Enter TAN for login".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        },
    )));
    let ar_out = run_with_env(
        &base_cli_args(&["--json", "--non-interactive", "diagnose"]),
        &env,
        Some(Arc::clone(&sca_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(ar_out.exit_code, CliExitCode::ActionRequired);
    assert!(sca_bank.all_dialogs_ended());
    let ar_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&ar_out.stdout).unwrap();
    assert_eq!(ar_env.status, OutputStatus::ActionRequired);
    let ar_report = ar_env
        .data
        .expect("DiagnoseReport must be retained on ActionRequired");
    assert!(ar_report.capabilities.is_some());
    assert_eq!(ar_report.dialog_open.unwrap().status, "action_required");
    let action = ar_env.action_required.unwrap();
    assert_eq!(action.kind, "manual_tan");
    assert!(!action.decoupled);
}

// ---------------------------------------------------------------------------
// 4. SCA & drive_step flows
// ---------------------------------------------------------------------------

#[tokio::test]
async fn manual_tan_retries_9941_and_routes_hhduc_image_and_flicker_notices_off_json_stdout() {
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();

    // 1. HHD_UC matrix image + wrong TAN (9941) -> retry with right TAN
    let png_bytes = vec![0x89, b'P', b'N', b'G', 1, 2, 3, 4];
    let img_cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::ManualTan {
        expected_tan: "334455".into(),
        challenge_text: "Scan photoTAN image".into(),
        hhduc: Some(build_matrix_hhduc("image/png", &png_bytes)),
        max_wrong_attempts: 3,
    });
    let img_bank = Arc::new(DummyBank::new(img_cfg));
    let mut img_prompt = MockPrompt::with_tans(&["000000", "334455"]);

    let img_out = run_with_env(
        &base_cli_args(&["--json", "--tan-method", "922", "diagnose"]),
        &env,
        Some(Arc::clone(&img_bank) as Arc<dyn Transport>),
        &mut img_prompt,
        &sleeper,
    )
    .await;
    assert_eq!(img_out.exit_code, CliExitCode::Ok);
    assert!(img_bank.all_dialogs_ended());
    assert_eq!(img_prompt.tan_prompts_seen, 2);

    // Stdout must remain strictly valid JSON with zero notices leaked into it.
    let parsed: CliEnvelope<DiagnoseReport> = serde_json::from_str(&img_out.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Ok);
    assert!(
        img_prompt
            .notices
            .iter()
            .any(|n| n.contains("[TAN challenge] Scan photoTAN image"))
    );
    assert!(
        img_prompt
            .notices
            .iter()
            .any(|n| n.contains("[HHD_UC media]") && n.contains("image/png"))
    );
    assert!(
        img_prompt
            .notices
            .iter()
            .any(|n| n.contains("[TAN rejected] 9941") && n.contains("attempts left: 2"))
    );

    // 2. HHD_UC flicker code routed to Prompt::write_notice
    let flicker_cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::ManualTan {
        expected_tan: "112233".into(),
        challenge_text: "Hold chipTAN reader to flicker".into(),
        hhduc: Some(b"0F8105123456041234".to_vec()),
        max_wrong_attempts: 3,
    });
    let flicker_bank = Arc::new(DummyBank::new(flicker_cfg));
    let mut flicker_prompt = MockPrompt::with_tans(&["112233"]);

    let flicker_out = run_with_env(
        &base_cli_args(&["--json", "--tan-method", "922", "diagnose"]),
        &env,
        Some(Arc::clone(&flicker_bank) as Arc<dyn Transport>),
        &mut flicker_prompt,
        &sleeper,
    )
    .await;
    assert_eq!(flicker_out.exit_code, CliExitCode::Ok);
    assert!(flicker_bank.all_dialogs_ended());
    let _: CliEnvelope<DiagnoseReport> = serde_json::from_str(&flicker_out.stdout).unwrap();
    assert!(
        flicker_prompt
            .notices
            .iter()
            .any(|n| n.contains("[HHD_UC flicker] 0F8105123456041234"))
    );
}

#[tokio::test]
async fn non_interactive_manual_tan_handles_missing_valid_and_rejected_env_tan() {
    let png_bytes = vec![0x89, b'P', b'N', b'G', 9, 8];
    let cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::ManualTan {
        expected_tan: "778899".into(),
        challenge_text: "Enter manual TAN".into(),
        hhduc: Some(build_matrix_hhduc("image/png", &png_bytes)),
        max_wrong_attempts: 3,
    });
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // 1. Without FINTS_TAN -> exit code 2 with structured action_required
    let bank_none = Arc::new(DummyBank::new(cfg.clone()));
    let out_none = run_with_env(
        &base_cli_args(&["--json", "--non-interactive", "accounts"]),
        env_from(&[("FINTS_PIN", "12345")]),
        Some(Arc::clone(&bank_none) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_none.exit_code, CliExitCode::ActionRequired);
    assert!(bank_none.all_dialogs_ended());
    assert_eq!(prompt.tan_prompts_seen, 0);
    let env_none: CliEnvelope<AccountsReport> = serde_json::from_str(&out_none.stdout).unwrap();
    assert_eq!(env_none.status, OutputStatus::ActionRequired);
    let action = env_none.action_required.unwrap();
    assert_eq!(action.kind, "manual_tan");
    assert_eq!(action.media_kind.as_deref(), Some("image"));
    assert_eq!(action.media_mime_type.as_deref(), Some("image/png"));
    assert_eq!(action.media_bytes_len, Some(png_bytes.len()));
    assert!(action.rejected.is_none());

    // 2. With valid single-use FINTS_TAN -> exit code 0
    let bank_ok = Arc::new(DummyBank::new(cfg.clone()));
    let out_ok = run_with_env(
        &base_cli_args(&["--json", "--non-interactive", "accounts"]),
        env_from(&[("FINTS_PIN", "12345"), ("FINTS_TAN", "778899")]),
        Some(Arc::clone(&bank_ok) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_ok.exit_code, CliExitCode::Ok);
    assert!(bank_ok.all_dialogs_ended());
    let env_ok: CliEnvelope<AccountsReport> = serde_json::from_str(&out_ok.stdout).unwrap();
    assert_eq!(env_ok.status, OutputStatus::Ok);

    // 3. With wrong FINTS_TAN (9941) -> single-use consumed, stops with action_required (exit 2)
    let bank_bad = Arc::new(DummyBank::new(cfg));
    let out_bad = run_with_env(
        &base_cli_args(&["--json", "--non-interactive", "accounts"]),
        env_from(&[("FINTS_PIN", "12345"), ("FINTS_TAN", "000000")]),
        Some(Arc::clone(&bank_bad) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_bad.exit_code, CliExitCode::ActionRequired);
    assert!(bank_bad.all_dialogs_ended());
    let env_bad: CliEnvelope<AccountsReport> = serde_json::from_str(&out_bad.stdout).unwrap();
    assert_eq!(env_bad.status, OutputStatus::ActionRequired);
    let rej = env_bad.action_required.unwrap().rejected.unwrap();
    assert_eq!(rej.code, "9941");
    assert_eq!(rej.attempts_left, Some(2));
}

#[tokio::test]
async fn decoupled_pushtan_polls_via_mock_sleeper_and_non_interactive_returns_action_required() {
    let cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::DecoupledPushTan {
        pending_polls: 2,
        challenge_text: "Approve in DummyBank App".into(),
    });
    let env = env_from(&[("FINTS_PIN", "12345")]);

    // 1. Interactive run polls via Sleeper::sleep_until and succeeds cleanly.
    let bank_live = Arc::new(DummyBank::new(cfg.clone()));
    let sleeper_live = RecordingSleeper::default();
    let mut prompt_live = MockPrompt::default();
    let out_live = run_with_env(
        &base_cli_args(&["--json", "--tan-method", "921", "diagnose"]),
        &env,
        Some(Arc::clone(&bank_live) as Arc<dyn Transport>),
        &mut prompt_live,
        &sleeper_live,
    )
    .await;
    assert_eq!(out_live.exit_code, CliExitCode::Ok);
    assert!(bank_live.all_dialogs_ended());
    assert_eq!(
        sleeper_live.deadlines().len(),
        3,
        "expected sleep_until for initial 3955 + two 3956 pending polls"
    );
    assert!(
        prompt_live
            .notices
            .iter()
            .any(|n| n.contains("[pushTAN] Approve in DummyBank App"))
    );
    let parsed: CliEnvelope<DiagnoseReport> = serde_json::from_str(&out_live.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Ok);

    // 2. --non-interactive returns ActionRequired (exit code 2) without sleeping.
    let bank_ni = Arc::new(DummyBank::new(cfg));
    let sleeper_ni = RecordingSleeper::default();
    let mut prompt_ni = MockPrompt::default();
    let out_ni = run_with_env(
        &base_cli_args(&[
            "--json",
            "--non-interactive",
            "--tan-method",
            "921",
            "diagnose",
        ]),
        &env,
        Some(Arc::clone(&bank_ni) as Arc<dyn Transport>),
        &mut prompt_ni,
        &sleeper_ni,
    )
    .await;
    assert_eq!(out_ni.exit_code, CliExitCode::ActionRequired);
    assert!(bank_ni.all_dialogs_ended());
    assert!(sleeper_ni.deadlines().is_empty());
    let env_ni: CliEnvelope<DiagnoseReport> = serde_json::from_str(&out_ni.stdout).unwrap();
    assert_eq!(env_ni.status, OutputStatus::ActionRequired);
    let action = env_ni.action_required.unwrap();
    assert_eq!(action.kind, "decoupled_approval");
    assert!(action.decoupled);
    assert!(action.not_before.is_some());
}

// ---------------------------------------------------------------------------
// 5. Banking subcommands & partial failures
// ---------------------------------------------------------------------------

#[tokio::test]
async fn accounts_enriches_hiupd_with_hkspa_in_json_and_text_modes() {
    let cfg = DummyBankConfig::default().with_sepa_accounts(vec![
        TestSepaAccountFixture {
            sepa_usable: true,
            iban: Some("DE89370400440532013000".into()),
            bic: Some("BYLADEM1001".into()),
            account_number: Some("0012345678".into()),
            subaccount: Some("00".into()),
            blz: Some("12030000".into()),
        },
        TestSepaAccountFixture {
            sepa_usable: true,
            iban: Some("DE02120300000000202051".into()),
            bic: Some("BYLADEM1001".into()),
            account_number: Some("0000202051".into()),
            subaccount: None,
            blz: Some("12030000".into()),
        },
    ]);
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // JSON mode
    let bank_json = Arc::new(DummyBank::new(cfg.clone()));
    let out_json = run_with_env(
        &base_cli_args(&["--json", "accounts"]),
        &env,
        Some(Arc::clone(&bank_json) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_json.exit_code, CliExitCode::Ok);
    assert!(bank_json.all_dialogs_ended());
    let parsed: CliEnvelope<AccountsReport> = serde_json::from_str(&out_json.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Ok);
    let data = parsed.data.unwrap();
    assert!(data.sepa_enriched);
    assert_eq!(data.accounts.len(), 2);
    assert_eq!(data.accounts[0].bic.as_deref(), Some("BYLADEM1001"));
    assert_eq!(
        data.accounts[1].iban.as_deref(),
        Some("DE02120300000000202051")
    );

    // Plain-text mode
    let bank_text = Arc::new(DummyBank::new(cfg));
    let out_text = run_with_env(
        &base_cli_args(&["accounts"]),
        &env,
        Some(Arc::clone(&bank_text) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_text.exit_code, CliExitCode::Ok);
    assert!(bank_text.all_dialogs_ended());
    assert!(out_text.stdout.contains("SEPA enriched: true"));
    assert!(out_text.stdout.contains("DE89370400440532013000"));
    assert!(out_text.stdout.contains("DE02120300000000202051"));
}

#[tokio::test]
async fn balance_supports_all_accounts_filtering_missing_account_and_partial_failure() {
    let mut cfg = DummyBankConfig::default().with_balance(TestBalanceFixture::default());
    cfg.accounts = vec![
        TestAccountFixture {
            account_number: "0012345678".into(),
            subaccount: Some("00".into()),
            blz: "12030000".into(),
            iban: "DE89370400440532013000".into(),
            currency: "EUR".into(),
            owner_name: "Alice".into(),
            product_name: "Girokonto".into(),
            allowed_orders: vec!["HKSAL".into(), "HKCAZ".into()],
        },
        TestAccountFixture {
            account_number: "0000202051".into(),
            subaccount: None,
            blz: "12030000".into(),
            iban: "DE02120300000000202051".into(),
            currency: "EUR".into(),
            owner_name: "Alice".into(),
            product_name: "Tagesgeld".into(),
            allowed_orders: vec!["HKSAL".into()],
        },
    ];
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // 1. All accounts (JSON + text)
    let bank_all = Arc::new(DummyBank::new(cfg.clone()));
    let out_all = run_with_env(
        &base_cli_args(&["--json", "balance"]),
        &env,
        Some(Arc::clone(&bank_all) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_all.exit_code, CliExitCode::Ok);
    assert!(bank_all.all_dialogs_ended());
    let env_all: CliEnvelope<BalanceReport> = serde_json::from_str(&out_all.stdout).unwrap();
    let rep_all = env_all.data.unwrap();
    assert_eq!(rep_all.results.len(), 2);
    assert_eq!(
        rep_all.results[0]
            .balance
            .as_ref()
            .unwrap()
            .booked
            .money
            .amount
            .to_string(),
        "1500.25"
    );

    // 2. Filter by IBAN (lowercase + spaces normalized)
    let bank_iban = Arc::new(DummyBank::new(cfg.clone()));
    let out_iban = run_with_env(
        &base_cli_args(&[
            "--json",
            "balance",
            "--account",
            "de02 1203 0000 0000 2020 51",
        ]),
        &env,
        Some(Arc::clone(&bank_iban) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_iban.exit_code, CliExitCode::Ok);
    assert!(bank_iban.all_dialogs_ended());
    let env_iban: CliEnvelope<BalanceReport> = serde_json::from_str(&out_iban.stdout).unwrap();
    let rep_iban = env_iban.data.unwrap();
    assert_eq!(rep_iban.results.len(), 1);
    assert_eq!(
        rep_iban.results[0].iban.as_deref(),
        Some("DE02120300000000202051")
    );

    // 3. Filter by zero-stripped national account number ("12345678" -> "0012345678")
    let bank_num = Arc::new(DummyBank::new(cfg.clone()));
    let out_num = run_with_env(
        &base_cli_args(&["--json", "balance", "--account", "12345678"]),
        &env,
        Some(Arc::clone(&bank_num) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_num.exit_code, CliExitCode::Ok);
    assert!(bank_num.all_dialogs_ended());
    let env_num: CliEnvelope<BalanceReport> = serde_json::from_str(&out_num.stdout).unwrap();
    let rep_num = env_num.data.unwrap();
    assert_eq!(rep_num.results.len(), 1);
    assert_eq!(
        rep_num.results[0].account_number.as_deref(),
        Some("0012345678")
    );

    // 4. Missing account -> exit code 1 (account_not_found)
    let bank_miss = Arc::new(DummyBank::new(cfg.clone()));
    let out_miss = run_with_env(
        &base_cli_args(&["--json", "balance", "--account", "9999999999"]),
        &env,
        Some(Arc::clone(&bank_miss) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_miss.exit_code, CliExitCode::Error);
    assert!(bank_miss.all_dialogs_ended());
    let env_miss: CliEnvelope<BalanceReport> = serde_json::from_str(&out_miss.stdout).unwrap();
    assert_eq!(env_miss.error.unwrap().kind, "account_not_found");

    // 5. Partial failure across accounts: 1st HKSAL succeeds, 2nd HKSAL returns 9210 -> exit code 3
    let inner_partial = Arc::new(DummyBank::new(cfg));
    let hksal_count = Arc::new(AtomicUsize::new(0));
    let hksal_counter = Arc::clone(&hksal_count);
    let partial_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&inner_partial),
        transform: move |req: &[u8], resp: Vec<u8>| {
            let codes = extract_request_business_codes(req);
            if codes.iter().any(|c| c == "HKSAL")
                && hksal_counter.fetch_add(1, Ordering::SeqCst) == 1
            {
                return rewrite_response_inner_segments(&resp, |segs| {
                    *segs = vec![
                        RawSegment::new(
                            "HIRMG",
                            2,
                            2,
                            vec![Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ])],
                        ),
                        RawSegment::new(
                            "HIRMS",
                            3,
                            2,
                            vec![Element::group(vec![
                                Element::text("9210"),
                                Element::Empty,
                                Element::text("Saldoabfrage für dieses Konto abgelehnt."),
                            ])],
                        )
                        .with_reference(3),
                    ];
                });
            }
            resp
        },
    });

    let out_partial = run_with_env(
        &base_cli_args(&["--json", "balance"]),
        &env,
        Some(partial_transport),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_partial.exit_code, CliExitCode::Partial);
    assert!(inner_partial.all_dialogs_ended());
    let env_partial: CliEnvelope<BalanceReport> =
        serde_json::from_str(&out_partial.stdout).unwrap();
    assert_eq!(env_partial.status, OutputStatus::Partial);
    let rep_partial = env_partial.data.unwrap();
    assert_eq!(rep_partial.results.len(), 2);
    assert!(rep_partial.results[0].balance.is_some());
    assert!(rep_partial.results[0].error.is_none());
    assert!(rep_partial.results[1].balance.is_none());
    assert_eq!(
        rep_partial.results[1]
            .error
            .as_ref()
            .unwrap()
            .primary_code
            .as_deref(),
        Some("9210")
    );

    // 6. Plain-text rendering of balance (ok + partial error row)
    let text_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let text_out = run_with_env(
        &base_cli_args(&["balance"]),
        &env,
        Some(Arc::clone(&text_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(text_out.exit_code, CliExitCode::Ok);
    assert!(text_bank.all_dialogs_ended());
    assert!(
        text_out
            .stdout
            .contains("Account Balances for BLZ 12030000")
    );
    assert!(text_out.stdout.contains("1500.25 EUR"));
    assert!(text_out.stdout.contains("-49.95 EUR"));
    assert!(text_out.stdout.contains("1950.30 EUR"));
}

#[tokio::test]
async fn fetch_covers_camt_pagination_include_raw_mt940_truncated_history_and_partial_failure() {
    let page1_xml = sample_camt_xml(
        "REF-P1",
        "42.50",
        "DBIT",
        "Cafe Berlin",
        "DE12500105170648489890",
        "Espresso",
    );
    let page2_xml = sample_camt_xml(
        "REF-P2",
        "1200.00",
        "CRDT",
        "Employer AG",
        "DE12500105170648489890",
        "Monthly Bonus",
    );
    let mt940_raw = sample_mt940_bytes("Baker Street Shop", "Fresh Bread");

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // 1. CAMT.052 default with 2 pages, --from/--to, --max-pages, --max-entries, --include-raw (JSON + text)
    let camt_cfg = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![page1_xml.clone()],
            next_touchdown: Some("TD-PAGE-2".into()),
            ..Default::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-PAGE-2".into()),
            booked_xmls: vec![page2_xml.clone()],
            next_touchdown: None,
            ..Default::default()
        },
    ]);
    let bank_camt = Arc::new(DummyBank::new(camt_cfg.clone()));
    let out_camt = run_with_env(
        &base_cli_args(&[
            "--json",
            "fetch",
            "--from",
            "2026-12-01",
            "--to",
            "2026-12-20",
            "--max-pages",
            "5",
            "--max-entries",
            "25",
            "--include-raw",
        ]),
        &env,
        Some(Arc::clone(&bank_camt) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_camt.exit_code, CliExitCode::Ok);
    assert!(bank_camt.all_dialogs_ended());
    let env_camt: CliEnvelope<FetchReport> = serde_json::from_str(&out_camt.stdout).unwrap();
    assert_eq!(env_camt.status, OutputStatus::Ok);
    let rep_camt = env_camt.data.unwrap();
    assert_eq!(rep_camt.date_range.from.as_deref(), Some("2026-12-01"));
    assert_eq!(rep_camt.date_range.to.as_deref(), Some("2026-12-20"));
    assert_eq!(rep_camt.results.len(), 1);
    let item = &rep_camt.results[0];
    assert_eq!(item.completeness, Some(FetchCompleteness::Complete));
    assert_eq!(item.transaction_count, 2);
    assert_eq!(item.raw_document_count, 2);
    let raw_docs = item.raw_documents.as_ref().unwrap();
    assert_eq!(raw_docs.len(), 2);
    assert_eq!(raw_docs[0].format, StatementFormat::Camt052);
    assert_eq!(STANDARD.decode(&raw_docs[0].data_b64).unwrap(), page1_xml);
    assert_eq!(STANDARD.decode(&raw_docs[1].data_b64).unwrap(), page2_xml);

    // Plain-text rendering of fetch
    let bank_text = Arc::new(DummyBank::new(camt_cfg));
    let out_text = run_with_env(
        &base_cli_args(&["fetch", "--from", "2026-12-01", "--to", "2026-12-20"]),
        &env,
        Some(Arc::clone(&bank_text) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_text.exit_code, CliExitCode::Ok);
    assert!(bank_text.all_dialogs_ended());
    assert!(out_text.stdout.contains("completeness: complete"));
    assert!(out_text.stdout.contains("Cafe Berlin"));
    assert!(out_text.stdout.contains("Employer AG"));

    // 2. --format mt940
    let mt940_cfg = DummyBankConfig::default().with_mt940_pages(vec![TestMt940Page {
        expected_touchdown: None,
        booked_mt940: Some(mt940_raw.clone()),
        ..Default::default()
    }]);
    let bank_mt = Arc::new(DummyBank::new(mt940_cfg));
    let out_mt = run_with_env(
        &base_cli_args(&["--json", "fetch", "--format", "mt940", "--include-raw"]),
        &env,
        Some(Arc::clone(&bank_mt) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_mt.exit_code, CliExitCode::Ok);
    assert!(bank_mt.all_dialogs_ended());
    let env_mt: CliEnvelope<FetchReport> = serde_json::from_str(&out_mt.stdout).unwrap();
    let mt_item = &env_mt.data.unwrap().results[0];
    assert_eq!(mt_item.transaction_count, 1);
    assert_eq!(
        mt_item.raw_documents.as_ref().unwrap()[0].format,
        StatementFormat::Mt940
    );
    assert_eq!(
        STANDARD
            .decode(&mt_item.raw_documents.as_ref().unwrap()[0].data_b64)
            .unwrap(),
        mt940_raw
    );

    // 3. TruncatedByBankHistory (from older than today - 90 days) -> exit code 0
    let trunc_cfg = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        booked_xmls: vec![page1_xml.clone()],
        ..Default::default()
    }]);
    let bank_trunc = Arc::new(DummyBank::new(trunc_cfg));
    let out_trunc = run_with_env(
        &base_cli_args(&["--json", "fetch", "--from", "2020-01-01"]),
        &env,
        Some(Arc::clone(&bank_trunc) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_trunc.exit_code, CliExitCode::Ok);
    assert!(bank_trunc.all_dialogs_ended());
    let env_trunc: CliEnvelope<FetchReport> = serde_json::from_str(&out_trunc.stdout).unwrap();
    assert_eq!(env_trunc.status, OutputStatus::Ok);
    assert_eq!(
        env_trunc.data.unwrap().results[0].completeness,
        Some(FetchCompleteness::TruncatedByBankHistory { days_stored: 90 })
    );

    // 4. PartialFailure on page 2 -> exit code 3 while preserving page 1 transactions
    let partial_cfg = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            expected_touchdown: None,
            booked_xmls: vec![page1_xml],
            next_touchdown: Some("TD-FAIL-2".into()),
            ..Default::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-FAIL-2".into()),
            fail_with_code: Some(("9010".into(), "Verarbeitung nicht möglich.".into())),
            ..Default::default()
        },
    ]);
    let bank_pf = Arc::new(DummyBank::new(partial_cfg));
    let out_pf = run_with_env(
        &base_cli_args(&["--json", "fetch"]),
        &env,
        Some(Arc::clone(&bank_pf) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_pf.exit_code, CliExitCode::Partial);
    assert!(bank_pf.all_dialogs_ended());
    let env_pf: CliEnvelope<FetchReport> = serde_json::from_str(&out_pf.stdout).unwrap();
    assert_eq!(env_pf.status, OutputStatus::Partial);
    let pf_item = &env_pf.data.unwrap().results[0];
    assert!(matches!(
        pf_item.completeness,
        Some(FetchCompleteness::PartialFailure {
            pages_fetched: 1,
            ..
        })
    ));
    assert_eq!(pf_item.transaction_count, 1);
    assert_eq!(
        pf_item.transactions[0].remittance.as_deref(),
        Some("Espresso")
    );

    // 5. Plain-text rendering for TruncatedByBankHistory
    let bank_trunc_text = Arc::new(DummyBank::new(DummyBankConfig::default().with_camt_pages(
        vec![TestCamtPage {
            booked_xmls: vec![sample_camt_xml(
                "REF-TR",
                "12.00",
                "DBIT",
                "History Cafe",
                "DE12500105170648489890",
                "Old Coffee",
            )],
            ..Default::default()
        }],
    )));
    let out_trunc_text = run_with_env(
        &base_cli_args(&["fetch", "--from", "2020-01-01"]),
        &env,
        Some(Arc::clone(&bank_trunc_text) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out_trunc_text.exit_code, CliExitCode::Ok);
    assert!(bank_trunc_text.all_dialogs_ended());
    assert!(
        out_trunc_text
            .stdout
            .contains("truncated_by_bank_history (90 days)")
    );
}

// ---------------------------------------------------------------------------
// 6. Masked trace capture (--trace-out) & deterministic offline replay (--replay)
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn assert_file_mode_0600(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode,
        0o600,
        "expected 0o600 permissions on {}, got {mode:#o}",
        path.display()
    );
}

fn assert_trace_has_no_canaries(trace_json: &str, canaries: &[&str]) {
    for secret in canaries {
        assert!(
            !trace_json.contains(secret),
            "canary '{secret}' leaked into trace JSON"
        );
    }

    let trace: MaskedTrace = serde_json::from_str(trace_json).unwrap();
    assert_eq!(trace.format, TRACE_FORMAT);
    assert!(!trace.exchanges.is_empty());

    for (idx, ex) in trace.exchanges.iter().enumerate() {
        let req_str = String::from_utf8_lossy(&ex.request_bytes().unwrap()).into_owned();
        let resp_str = String::from_utf8_lossy(&ex.response_bytes().unwrap()).into_owned();
        for secret in canaries {
            assert!(
                !req_str.contains(secret),
                "canary '{secret}' leaked into decoded exchange[{idx}].request"
            );
            assert!(
                !resp_str.contains(secret),
                "canary '{secret}' leaked into decoded exchange[{idx}].response"
            );
        }
    }
}

#[tokio::test]
async fn trace_out_masks_all_secrets_enforces_0600_and_replays_offline_with_only_blz() {
    const PIN_CANARY: &str = "TracePinSecret77";
    const TAN_CANARY: &str = "619283";
    const USER_CANARY: &str = "trace_user_secret";
    const SYS_CANARY: &str = "TRACE-SYS-9999";
    const IBAN_CANARY: &str = "DE89370400440532013000";
    const PARTY_IBAN_CANARY: &str = "DE12500105170648489890";
    const ACCT_CANARY: &str = "0012345678";
    const OWNER_CANARY: &str = "Trace Secret Owner";
    const PARTY_CANARY: &str = "Trace Secret Counterparty KG";
    const REMIT_CANARY: &str = "Trace Confidential Payroll 2026";

    let canaries = [
        PIN_CANARY,
        TAN_CANARY,
        USER_CANARY,
        SYS_CANARY,
        IBAN_CANARY,
        PARTY_IBAN_CANARY,
        ACCT_CANARY,
        OWNER_CANARY,
        PARTY_CANARY,
        REMIT_CANARY,
    ];

    let mut cfg = DummyBankConfig::default()
        .with_expected_pin(PIN_CANARY)
        .with_login_sca(LoginScaMode::ManualTan {
            expected_tan: TAN_CANARY.into(),
            challenge_text: "Enter TAN for trace recording".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        });
    cfg.assigned_system_id = SYS_CANARY.into();
    cfg.accounts = vec![TestAccountFixture {
        account_number: ACCT_CANARY.into(),
        subaccount: Some("00".into()),
        blz: "12030000".into(),
        iban: IBAN_CANARY.into(),
        currency: "EUR".into(),
        owner_name: OWNER_CANARY.into(),
        product_name: "Girokonto".into(),
        allowed_orders: vec!["HKSAL".into(), "HKCAZ".into(), "HKKAZ".into()],
    }];
    cfg.camt_pages = vec![TestCamtPage {
        booked_xmls: vec![sample_camt_xml(
            "TRACE-REF-1",
            "543.21",
            "DBIT",
            PARTY_CANARY,
            PARTY_IBAN_CANARY,
            REMIT_CANARY,
        )],
        ..Default::default()
    }];

    let tmp = TempDir::new().unwrap();
    let trace_path = tmp.path().join("fetch-trace.json");
    // Pre-create with permissive mode on Unix to verify write_private_file tightens to 0o600.
    std::fs::write(&trace_path, b"stale").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&trace_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    let bank = Arc::new(DummyBank::new(cfg.clone()));
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::with_pin_and_tans(PIN_CANARY, &[TAN_CANARY]);

    let record_out = run_with_env(
        &args(&[
            "--blz",
            "12030000",
            "--url",
            "https://dummybank.invalid/fints",
            "--user",
            USER_CANARY,
            "--product-id",
            "TESTPROD01",
            "--trace-out",
            trace_path.to_str().unwrap(),
            "--json",
            "fetch",
        ]),
        empty_env,
        Some(Arc::clone(&bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(record_out.exit_code, CliExitCode::Ok);
    assert!(bank.all_dialogs_ended());
    let record_env: CliEnvelope<FetchReport> = serde_json::from_str(&record_out.stdout).unwrap();
    assert_eq!(
        record_env.trace_written.as_deref(),
        Some(trace_path.to_str().unwrap())
    );
    assert_eq!(record_env.data.unwrap().results[0].transaction_count, 1);

    #[cfg(unix)]
    assert_file_mode_0600(&trace_path);

    let trace_json = std::fs::read_to_string(&trace_path).unwrap();
    assert_trace_has_no_canaries(&trace_json, &canaries);

    // Offline replay with ONLY --replay <trace.json> and --blz (zero real credentials/network).
    let mut replay_prompt = MockPrompt::with_tans(&["000000"]);
    let replay_out = run_with_env(
        &args(&[
            "--blz",
            "12030000",
            "--replay",
            trace_path.to_str().unwrap(),
            "--json",
            "fetch",
        ]),
        empty_env,
        None,
        &mut replay_prompt,
        &sleeper,
    )
    .await;
    assert_eq!(replay_out.exit_code, CliExitCode::Ok);
    let replay_env: CliEnvelope<FetchReport> = serde_json::from_str(&replay_out.stdout).unwrap();
    assert_eq!(replay_env.status, OutputStatus::Ok);
    assert_eq!(replay_env.data.unwrap().results[0].transaction_count, 1);

    // Record & replay a diagnose flow with zero credentials on replay.
    let diag_trace_path = tmp.path().join("diagnose-trace.json");
    let diag_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_expected_pin(PIN_CANARY),
    ));
    let mut diag_prompt = MockPrompt::default();
    let diag_rec = run_with_env(
        &args(&[
            "--blz",
            "12030000",
            "--url",
            "https://dummybank.invalid/fints",
            "--user",
            USER_CANARY,
            "--product-id",
            "TESTPROD01",
            "--trace-out",
            diag_trace_path.to_str().unwrap(),
            "--json",
            "diagnose",
        ]),
        env_from(&[("FINTS_PIN", PIN_CANARY)]),
        Some(Arc::clone(&diag_bank) as Arc<dyn Transport>),
        &mut diag_prompt,
        &sleeper,
    )
    .await;
    assert_eq!(diag_rec.exit_code, CliExitCode::Ok);
    assert!(diag_bank.all_dialogs_ended());

    let diag_replay = run_with_env(
        &args(&[
            "--blz",
            "12030000",
            "--replay",
            diag_trace_path.to_str().unwrap(),
            "--json",
            "diagnose",
        ]),
        empty_env,
        None,
        &mut diag_prompt,
        &sleeper,
    )
    .await;
    assert_eq!(diag_replay.exit_code, CliExitCode::Ok);
    let diag_replay_env: CliEnvelope<DiagnoseReport> =
        serde_json::from_str(&diag_replay.stdout).unwrap();
    let diag_replay_data = diag_replay_env.data.unwrap();
    assert!(diag_replay_data.replay_mode);
    assert!(diag_replay_data.capabilities.is_some());
}

#[tokio::test]
async fn trace_out_still_flushes_masked_0600_trace_on_error_and_action_required() {
    const WRONG_PIN_CANARY: &str = "WrongPinCanary88";
    let tmp = TempDir::new().unwrap();
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // 1. Exit code 1 (bank error 9942 on wrong PIN)
    let err_trace_path = tmp.path().join("err-trace.json");
    let err_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_expected_pin("CorrectPin11"),
    ));
    let err_out = run_with_env(
        &base_cli_args(&[
            "--json",
            "--trace-out",
            err_trace_path.to_str().unwrap(),
            "diagnose",
        ]),
        env_from(&[("FINTS_PIN", WRONG_PIN_CANARY)]),
        Some(Arc::clone(&err_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(err_out.exit_code, CliExitCode::Error);
    assert!(
        !err_out.stdout.contains(WRONG_PIN_CANARY),
        "wrong PIN leaked into error output"
    );
    let err_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&err_out.stdout).unwrap();
    assert_eq!(
        err_env.trace_written.as_deref(),
        Some(err_trace_path.to_str().unwrap())
    );
    #[cfg(unix)]
    assert_file_mode_0600(&err_trace_path);
    let err_trace_json = std::fs::read_to_string(&err_trace_path).unwrap();
    assert_trace_has_no_canaries(&err_trace_json, &[WRONG_PIN_CANARY, "CorrectPin11"]);

    // 2. Exit code 2 (ActionRequired under --non-interactive)
    let ar_trace_path = tmp.path().join("ar-trace.json");
    let ar_bank = Arc::new(DummyBank::new(DummyBankConfig::default().with_login_sca(
        LoginScaMode::ManualTan {
            expected_tan: "998877".into(),
            challenge_text: "Enter TAN".into(),
            hhduc: None,
            max_wrong_attempts: 3,
        },
    )));
    let ar_out = run_with_env(
        &base_cli_args(&[
            "--json",
            "--non-interactive",
            "--trace-out",
            ar_trace_path.to_str().unwrap(),
            "diagnose",
        ]),
        env_from(&[("FINTS_PIN", "12345")]),
        Some(Arc::clone(&ar_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(ar_out.exit_code, CliExitCode::ActionRequired);
    assert!(ar_bank.all_dialogs_ended());
    let ar_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&ar_out.stdout).unwrap();
    assert_eq!(
        ar_env.trace_written.as_deref(),
        Some(ar_trace_path.to_str().unwrap())
    );
    #[cfg(unix)]
    assert_file_mode_0600(&ar_trace_path);
    let ar_trace_json = std::fs::read_to_string(&ar_trace_path).unwrap();
    assert_trace_has_no_canaries(
        &ar_trace_json,
        &["12345", "alice", "DE89370400440532013000"],
    );
}

#[tokio::test]
async fn non_interactive_without_fints_pin_fails_closed_without_prompting() {
    let bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::with_pin_and_tans("12345", &[]);

    let out = run_with_env(
        &base_cli_args(&["--json", "--non-interactive", "diagnose"]),
        empty_env,
        Some(Arc::clone(&bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out.exit_code, CliExitCode::Error);
    assert_eq!(prompt.pin_prompts_seen, 0);
    assert!(bank.recorded_requests().is_empty());

    let parsed: CliEnvelope<serde_json::Value> = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Error);
    assert_eq!(parsed.error.unwrap().kind, "missing_secret");
}

#[tokio::test]
async fn direct_pin_only_profile_skips_tan_media_and_selects_999_unless_overridden() {
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // Opt-in ING preset uses DirectPinOnly("999"): skips HKTAB and opens directly with 999.
    let ing_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("50010517"),
    ));
    let out = run_with_env(
        &args(&[
            "--blz",
            "50010517",
            "--url",
            "https://dummybank.invalid/fints",
            "--profile",
            "ing",
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
            "--json",
            "diagnose",
        ]),
        &env,
        Some(Arc::clone(&ing_bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(out.exit_code, CliExitCode::Ok);
    assert!(ing_bank.all_dialogs_ended());

    let parsed: CliEnvelope<DiagnoseReport> = serde_json::from_str(&out.stdout).unwrap();
    let report = parsed.data.unwrap();
    assert_eq!(report.profile.id, "ing");
    assert_eq!(
        report.profile.direct_pin_only_sec_func.as_deref(),
        Some("999")
    );
    assert_eq!(report.session.selected_tan_method.as_deref(), Some("999"));
    assert_eq!(report.tan_media_discovery.unwrap().status, "skipped");
    assert_eq!(report.dialog_open.unwrap().status, "ok");
}

// ---------------------------------------------------------------------------
// 7. Phase 6a regression tests (review resolution)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn diagnose_redacts_3072_parameters_in_bank_error_json() {
    const SECRET_NEW_USER: &str = "secret-new-user";
    const SECRET_NEW_CUST: &str = "secret-new-cust";

    let inner_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&inner_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            let codes = extract_request_business_codes(req);
            let is_normal_open = codes.iter().any(|c| c == "HKIDN")
                && !codes.iter().any(|c| c == "HKSYN" || c == "HKTAB");
            if !is_normal_open {
                return resp;
            }
            rewrite_response_inner_segments(&resp, |segs| {
                *segs = vec![
                    RawSegment::new(
                        "HIRMG",
                        2,
                        2,
                        vec![
                            Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ]),
                            Element::group(vec![
                                Element::text("9800"),
                                Element::Empty,
                                Element::text("Dialog abgebrochen."),
                            ]),
                            Element::group(vec![
                                Element::text("3072"),
                                Element::Empty,
                                Element::text("Die Benutzerkennung wurde geändert."),
                                Element::text(SECRET_NEW_USER),
                                Element::text(SECRET_NEW_CUST),
                            ]),
                        ],
                    ),
                    RawSegment::new(
                        "HIRMS",
                        3,
                        2,
                        vec![Element::group(vec![
                            Element::text("9942"),
                            Element::Empty,
                            Element::text("PIN ungültig."),
                        ])],
                    )
                    .with_reference(3),
                ];
            })
        },
    });

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    let out = run_with_env(
        &base_cli_args(&["--json", "diagnose"]),
        &env,
        Some(transport),
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(out.exit_code, CliExitCode::Error);
    assert!(
        !out.stdout.contains(SECRET_NEW_USER),
        "3072 user_id leaked into diagnose --json stdout"
    );
    assert!(
        !out.stdout.contains(SECRET_NEW_CUST),
        "3072 customer_id leaked into diagnose --json stdout"
    );

    let parsed: CliEnvelope<DiagnoseReport> = serde_json::from_str(&out.stdout).unwrap();
    let err = parsed.error.unwrap();
    assert_eq!(err.kind, "bank_error");
    assert_eq!(err.primary_code.as_deref(), Some("9942"));
    let rc_3072 = err
        .return_codes
        .iter()
        .find(|rc| rc.code == "3072")
        .expect("expected 3072 entry in error.return_codes");
    assert_eq!(rc_3072.parameters, vec!["<redacted>", "<redacted>"]);
}

#[tokio::test]
async fn direct_pin_only_profile_emits_override_notice_only_when_tan_method_differs() {
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let ing_args = |extra: &[&str]| {
        let mut out = args(&[
            "--blz",
            "50010517",
            "--url",
            "https://dummybank.invalid/fints",
            "--profile",
            "ing",
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
            "--json",
        ]);
        out.extend(args(extra));
        out
    };

    // 1. diagnose with --tan-method 921 -> emits DirectPinOnly override notice
    let bank_diag_ovr = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("50010517"),
    ));
    let mut prompt_diag_ovr = MockPrompt::default();
    let out_diag_ovr = run_with_env(
        &ing_args(&["--tan-method", "921", "diagnose"]),
        &env,
        Some(Arc::clone(&bank_diag_ovr) as Arc<dyn Transport>),
        &mut prompt_diag_ovr,
        &sleeper,
    )
    .await;
    assert_eq!(out_diag_ovr.exit_code, CliExitCode::Ok);
    assert!(bank_diag_ovr.all_dialogs_ended());
    assert!(
        prompt_diag_ovr
            .notices
            .iter()
            .any(|n| n.contains("DirectPinOnly") && n.contains("999") && n.contains("921")),
        "expected DirectPinOnly override notice for diagnose --tan-method 921, got: {:?}",
        prompt_diag_ovr.notices
    );

    // 2. accounts (open_ready_dialog) with --tan-method 921 -> emits DirectPinOnly override notice
    let bank_acct_ovr = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_blz("50010517"),
    ));
    let mut prompt_acct_ovr = MockPrompt::default();
    let out_acct_ovr = run_with_env(
        &ing_args(&["--tan-method", "921", "accounts"]),
        &env,
        Some(Arc::clone(&bank_acct_ovr) as Arc<dyn Transport>),
        &mut prompt_acct_ovr,
        &sleeper,
    )
    .await;
    assert_eq!(out_acct_ovr.exit_code, CliExitCode::Ok);
    assert!(bank_acct_ovr.all_dialogs_ended());
    assert!(
        prompt_acct_ovr
            .notices
            .iter()
            .any(|n| n.contains("DirectPinOnly") && n.contains("999") && n.contains("921")),
        "expected DirectPinOnly override notice for accounts --tan-method 921, got: {:?}",
        prompt_acct_ovr.notices
    );

    // 3. --tan-method 999 (matches DirectPinOnly) -> no override notice
    for subcmd in ["diagnose", "accounts"] {
        let bank_same = Arc::new(DummyBank::new(
            DummyBankConfig::default().with_blz("50010517"),
        ));
        let mut prompt_same = MockPrompt::default();
        let out_same = run_with_env(
            &ing_args(&["--tan-method", "999", subcmd]),
            &env,
            Some(Arc::clone(&bank_same) as Arc<dyn Transport>),
            &mut prompt_same,
            &sleeper,
        )
        .await;
        assert_eq!(out_same.exit_code, CliExitCode::Ok);
        assert!(bank_same.all_dialogs_ended());
        assert!(
            !prompt_same
                .notices
                .iter()
                .any(|n| n.contains("DirectPinOnly")),
            "unexpected DirectPinOnly notice for {subcmd} --tan-method 999: {:?}",
            prompt_same.notices
        );
    }

    // 4. Omitted --tan-method -> no override notice
    for subcmd in ["diagnose", "accounts"] {
        let bank_default = Arc::new(DummyBank::new(
            DummyBankConfig::default().with_blz("50010517"),
        ));
        let mut prompt_default = MockPrompt::default();
        let out_default = run_with_env(
            &ing_args(&[subcmd]),
            &env,
            Some(Arc::clone(&bank_default) as Arc<dyn Transport>),
            &mut prompt_default,
            &sleeper,
        )
        .await;
        assert_eq!(out_default.exit_code, CliExitCode::Ok);
        assert!(bank_default.all_dialogs_ended());
        assert!(
            !prompt_default
                .notices
                .iter()
                .any(|n| n.contains("DirectPinOnly")),
            "unexpected DirectPinOnly notice for {subcmd} without --tan-method: {:?}",
            prompt_default.notices
        );
    }
}

#[tokio::test]
async fn hkspa_9800_dialog_abort_propagates_bank_error_in_balance_and_fetch() {
    let mut cfg = DummyBankConfig::default();
    // Leave IBAN empty in HIUPD so maybe_enrich_sepa_for_jobs invokes HKSPA.
    cfg.accounts[0].iban.clear();

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();

    for subcmd in ["balance", "fetch"] {
        let inner_bank = Arc::new(DummyBank::new(cfg.clone()));
        let transport = Arc::new(InterceptTransport {
            inner: Arc::clone(&inner_bank),
            transform: |req: &[u8], resp: Vec<u8>| {
                if !extract_request_business_codes(req)
                    .iter()
                    .any(|c| c == "HKSPA")
                {
                    return resp;
                }
                rewrite_response_inner_segments(&resp, |segs| {
                    *segs = vec![RawSegment::new(
                        "HIRMG",
                        2,
                        2,
                        vec![Element::group(vec![
                            Element::text("9800"),
                            Element::Empty,
                            Element::text("Dialog abgebrochen."),
                        ])],
                    )];
                })
            },
        });
        let mut prompt = MockPrompt::default();

        let out = run_with_env(
            &base_cli_args(&["--json", subcmd]),
            &env,
            Some(transport),
            &mut prompt,
            &sleeper,
        )
        .await;

        assert_eq!(out.exit_code, CliExitCode::Error);
        let parsed: CliEnvelope<serde_json::Value> = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(parsed.status, OutputStatus::Error);
        let err = parsed.error.unwrap();
        assert_eq!(err.kind, "bank_error");
        assert_eq!(err.primary_code.as_deref(), Some("9800"));
    }
}

#[tokio::test]
async fn hkspa_failure_with_empty_upd_accounts_propagates_bank_error_and_ends_dialog() {
    let mut cfg = DummyBankConfig::default();
    cfg.accounts.clear();

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();

    for subcmd in ["balance", "fetch"] {
        let inner_bank = Arc::new(DummyBank::new(cfg.clone()));
        let transport = Arc::new(InterceptTransport {
            inner: Arc::clone(&inner_bank),
            transform: |req: &[u8], resp: Vec<u8>| {
                if !extract_request_business_codes(req)
                    .iter()
                    .any(|c| c == "HKSPA")
                {
                    return resp;
                }
                rewrite_response_inner_segments(&resp, |segs| {
                    *segs = vec![
                        RawSegment::new(
                            "HIRMG",
                            2,
                            2,
                            vec![Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ])],
                        ),
                        RawSegment::new(
                            "HIRMS",
                            3,
                            2,
                            vec![Element::group(vec![
                                Element::text("9210"),
                                Element::Empty,
                                Element::text("SEPA-Kontoverbindung nicht erlaubt."),
                            ])],
                        )
                        .with_reference(3),
                    ];
                })
            },
        });
        let mut prompt = MockPrompt::default();

        let out = run_with_env(
            &base_cli_args(&["--json", subcmd]),
            &env,
            Some(transport),
            &mut prompt,
            &sleeper,
        )
        .await;

        assert_eq!(out.exit_code, CliExitCode::Error);
        assert!(
            inner_bank.all_dialogs_ended(),
            "dialog must be cleanly closed with HKEND after HKSPA failure on {subcmd}"
        );
        let parsed: CliEnvelope<serde_json::Value> = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(parsed.status, OutputStatus::Error);
        let err = parsed.error.unwrap();
        assert_eq!(err.kind, "bank_error");
        assert_eq!(err.primary_code.as_deref(), Some("9210"));
    }
}

#[tokio::test]
async fn hkspa_non_fatal_failure_with_upd_account_without_iban_logs_notice_and_continues() {
    let mut cfg = DummyBankConfig::default().with_balance(TestBalanceFixture::default());
    // HIUPD account without IBAN triggers HKSPA; stripping HISALS:7 lets HKSAL:5 succeed via KTV.
    cfg.accounts[0].iban.clear();

    let inner_bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&inner_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            let codes = extract_request_business_codes(req);
            if codes.iter().any(|c| c == "HKSYN") {
                return rewrite_response_inner_segments(&resp, |segs| {
                    segs.retain(|s| !(s.code == "HISALS" && s.version == 7));
                    for (idx, seg) in segs.iter_mut().enumerate() {
                        seg.number = (idx as u16) + 2;
                    }
                });
            }
            if codes.iter().any(|c| c == "HKSPA") {
                return rewrite_response_inner_segments(&resp, |segs| {
                    *segs = vec![
                        RawSegment::new(
                            "HIRMG",
                            2,
                            2,
                            vec![Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ])],
                        ),
                        RawSegment::new(
                            "HIRMS",
                            3,
                            2,
                            vec![Element::group(vec![
                                Element::text("9210"),
                                Element::Empty,
                                Element::text(
                                    "SEPA-Kontoverbindung vorübergehend nicht verfügbar.",
                                ),
                            ])],
                        )
                        .with_reference(3),
                    ];
                });
            }
            resp
        },
    });

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    let out = run_with_env(
        &base_cli_args(&["--json", "balance"]),
        &env,
        Some(transport),
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(out.exit_code, CliExitCode::Ok);
    assert!(inner_bank.all_dialogs_ended());
    assert!(
        prompt.notices.iter().any(|n| {
            n.contains("SEPA account enrichment failed (continuing with UPD accounts)")
                && n.contains("9210")
        }),
        "expected non-fatal SEPA enrichment notice, got: {:?}",
        prompt.notices
    );

    let parsed: CliEnvelope<BalanceReport> = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Ok);
    let report = parsed.data.unwrap();
    assert_eq!(report.results.len(), 1);
    assert_eq!(
        report.results[0].account_number.as_deref(),
        Some("0012345678")
    );
    assert_eq!(
        report.results[0]
            .balance
            .as_ref()
            .unwrap()
            .booked
            .money
            .amount
            .to_string(),
        "1500.25"
    );
}

// ---------------------------------------------------------------------------
// 8. Phase 6b review-resolution tests
// ---------------------------------------------------------------------------

fn rewrite_hitans7_921_field(
    segs: &mut [RawSegment],
    tuple_offset: usize,
    expected_old: &str,
    new_val: &str,
) {
    let mut updated = false;
    for seg in segs.iter_mut() {
        if seg.code == "HITANS"
            && seg.version == 7
            && let Some(Element::Group(comps)) = seg.elements.get_mut(3)
        {
            assert_eq!(
                comps.get(3).and_then(Element::as_text),
                Some("921"),
                "expected method 921 at HITANS:7 tuple start"
            );
            let idx = 3 + tuple_offset;
            assert_eq!(
                comps.get(idx).and_then(Element::as_text),
                Some(expected_old),
                "unexpected original HITANS:7 field at tuple offset {tuple_offset}"
            );
            comps[idx] = Element::text(new_val);
            updated = true;
        }
    }
    assert!(updated, "expected HITANS:7 segment in response");
}

#[tokio::test]
async fn decoupled_pushtan_with_auto_polling_disallowed_returns_action_required_even_interactively()
{
    let cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::DecoupledPushTan {
        pending_polls: 2,
        challenge_text: "Approve manually in DummyBank App".into(),
    });
    let inner_bank = Arc::new(DummyBank::new(cfg));
    let transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&inner_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            if !extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKSYN")
            {
                return resp;
            }
            rewrite_response_inner_segments(&resp, |segs| {
                // HITANS:7 method 921 tuple offset 25 is `auto_polling_allowed`.
                rewrite_hitans7_921_field(segs, 25, "J", "N");
            })
        },
    });

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    // Interactive mode (no --non-interactive flag): must still stop without sleeping or polling.
    let out = run_with_env(
        &base_cli_args(&["--json", "--tan-method", "921", "diagnose"]),
        &env,
        Some(transport),
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(out.exit_code, CliExitCode::ActionRequired);
    assert!(
        sleeper.deadlines().is_empty(),
        "Sleeper must record zero sleep calls when auto_polling_allowed=false, got: {:?}",
        sleeper.deadlines()
    );
    assert!(
        !inner_bank
            .recorded_requests()
            .iter()
            .any(|r| r.hktan_process.as_deref() == Some("S")),
        "DummyBank must receive zero decoupled poll (HKTAN process S) requests"
    );
    assert!(
        inner_bank.all_dialogs_ended(),
        "all dialogs must be closed cleanly with HKEND"
    );
    assert!(
        prompt
            .notices
            .iter()
            .any(|n| n.contains("auto_polling_allowed=false")),
        "expected interactive notice about auto_polling_allowed=false, got: {:?}",
        prompt.notices
    );

    let parsed: CliEnvelope<DiagnoseReport> = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::ActionRequired);
    let action = parsed.action_required.unwrap();
    assert_eq!(action.kind, "decoupled_approval");
    assert!(action.decoupled);
    assert_eq!(action.auto_polling_allowed, Some(false));

    let report = parsed.data.unwrap();
    assert_eq!(report.dialog_open.unwrap().status, "action_required");
    let caps = report.capabilities.unwrap();
    assert!(
        caps.tan_methods
            .iter()
            .any(|m| m.sec_func == "921" && m.auto_polling_allowed == Some(false)),
        "expected BPD capability matrix to report auto_polling_allowed=Some(false) for 921"
    );
}

#[tokio::test]
async fn diagnose_preserves_bpd_and_profile_when_tan_media_discovery_fails_for_required_and_optional_methods()
 {
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();

    // Branch A: Required TAN medium (tan_medium_req == 2, method 921) -> exit code 1 (Error),
    // dialog_open skipped, tan_media_discovery.error populated, full profile + BPD retained.
    let req_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let req_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&req_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            if !extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKTAB")
            {
                return resp;
            }
            rewrite_response_inner_segments(&resp, |segs| {
                *segs = vec![
                    RawSegment::new(
                        "HIRMG",
                        2,
                        2,
                        vec![Element::group(vec![
                            Element::text("9050"),
                            Element::Empty,
                            Element::text("Die Nachricht enthält Fehler."),
                        ])],
                    ),
                    RawSegment::new(
                        "HIRMS",
                        3,
                        2,
                        vec![Element::group(vec![
                            Element::text("9210"),
                            Element::Empty,
                            Element::text("TAN-Medien-Liste nicht verfügbar."),
                        ])],
                    )
                    .with_reference(5),
                ];
            })
        },
    });
    let mut req_prompt = MockPrompt::default();

    let req_out = run_with_env(
        &base_cli_args(&["--json", "--tan-method", "921", "diagnose"]),
        &env,
        Some(req_transport),
        &mut req_prompt,
        &sleeper,
    )
    .await;

    assert_eq!(req_out.exit_code, CliExitCode::Error);
    assert!(req_bank.all_dialogs_ended());
    assert!(
        !req_bank.recorded_requests().iter().any(|r| {
            r.business_segments.iter().any(|c| c == "HKIDN")
                && !r
                    .business_segments
                    .iter()
                    .any(|c| c == "HKSYN" || c == "HKTAB")
        }),
        "diagnose must not attempt normal dialog open when required HKTAB fails"
    );

    let req_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&req_out.stdout).unwrap();
    assert_eq!(req_env.status, OutputStatus::Error);
    assert_eq!(
        req_env.error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );
    let req_report = req_env
        .data
        .expect("DiagnoseReport must be retained when required HKTAB fails");
    assert_eq!(req_report.profile.id, "default");
    assert_eq!(req_report.profile.maturity, "verified");
    let req_caps = req_report
        .capabilities
        .expect("BPD capability matrix must be retained when required HKTAB fails");
    assert_eq!(req_caps.orders.len(), 6);
    assert!(
        req_caps
            .tan_methods
            .iter()
            .any(|m| m.sec_func == "921" && m.tan_medium_req == 2 && m.needs_tan_medium)
    );
    let req_tm = req_report.tan_media_discovery.unwrap();
    assert_eq!(req_tm.status, "error");
    assert_eq!(
        req_tm.error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );
    let req_open = req_report.dialog_open.unwrap();
    assert_eq!(req_open.status, "skipped");
    assert!(
        req_open
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("required TAN media discovery failed"))
    );

    // Branch B: Optional TAN medium (tan_medium_req == 1, method 921 rewritten) -> proceeds to
    // open, returns exit code 3 (Partial), retains full profile + BPD + dialog_open + tan_media.error.
    let opt_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let opt_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&opt_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            let codes = extract_request_business_codes(req);
            if codes.iter().any(|c| c == "HKSYN") {
                return rewrite_response_inner_segments(&resp, |segs| {
                    // HITANS:7 method 921 tuple offset 18 is `tan_medium_req`.
                    rewrite_hitans7_921_field(segs, 18, "2", "1");
                });
            }
            if codes.iter().any(|c| c == "HKTAB") {
                return rewrite_response_inner_segments(&resp, |segs| {
                    *segs = vec![
                        RawSegment::new(
                            "HIRMG",
                            2,
                            2,
                            vec![Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ])],
                        ),
                        RawSegment::new(
                            "HIRMS",
                            3,
                            2,
                            vec![Element::group(vec![
                                Element::text("9210"),
                                Element::Empty,
                                Element::text("TAN-Medien-Liste vorübergehend nicht verfügbar."),
                            ])],
                        )
                        .with_reference(5),
                    ];
                });
            }
            resp
        },
    });
    let mut opt_prompt = MockPrompt::default();

    let opt_out = run_with_env(
        &base_cli_args(&["--json", "--tan-method", "921", "diagnose"]),
        &env,
        Some(opt_transport),
        &mut opt_prompt,
        &sleeper,
    )
    .await;

    assert_eq!(opt_out.exit_code, CliExitCode::Partial);
    assert!(opt_bank.all_dialogs_ended());

    let opt_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&opt_out.stdout).unwrap();
    assert_eq!(opt_env.status, OutputStatus::Partial);
    assert_eq!(
        opt_env.error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );
    let opt_report = opt_env
        .data
        .expect("DiagnoseReport must be retained when optional HKTAB fails");
    assert_eq!(opt_report.profile.id, "default");
    let opt_caps = opt_report
        .capabilities
        .expect("BPD capability matrix must be retained when optional HKTAB fails");
    assert_eq!(opt_caps.orders.len(), 6);
    assert!(
        opt_caps
            .tan_methods
            .iter()
            .any(|m| m.sec_func == "921" && m.tan_medium_req == 1 && !m.needs_tan_medium)
    );
    let opt_tm = opt_report.tan_media_discovery.unwrap();
    assert_eq!(opt_tm.status, "error");
    assert_eq!(
        opt_tm.error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );
    let opt_open = opt_report.dialog_open.unwrap();
    assert_eq!(opt_open.status, "ok");
    assert_eq!(opt_open.account_count, 1);
    assert_eq!(
        opt_open.accounts[0].masked_iban.as_deref(),
        Some("DE89****3000")
    );
}

#[tokio::test]
async fn diagnose_plain_text_renders_both_sync_and_open_notices() {
    let cfg = DummyBankConfig::default()
        .with_extra_notice("3060", "Bitte beachten Sie die enthaltenen Warnungen.");
    let bank = Arc::new(DummyBank::new(cfg));
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    let out = run_with_env(
        &base_cli_args(&["diagnose"]),
        &env,
        Some(Arc::clone(&bank) as Arc<dyn Transport>),
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(out.exit_code, CliExitCode::Ok);
    assert!(bank.all_dialogs_ended());
    assert!(
        out.stdout
            .contains("Sync notices:\n  - 3060 Bitte beachten Sie die enthaltenen Warnungen.\n"),
        "expected Sync notices section in plain-text diagnose, got:\n{}",
        out.stdout
    );
    assert!(
        out.stdout.contains(
            "  Open notices:\n    - 3060 Bitte beachten Sie die enthaltenen Warnungen.\n"
        ),
        "expected Open notices section in plain-text diagnose, got:\n{}",
        out.stdout
    );
}

#[tokio::test]
async fn accounts_hkspa_failure_returns_partial_preserving_hiupd_accounts() {
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    let make_transport = || {
        let inner = Arc::new(DummyBank::new(DummyBankConfig::default()));
        let transport = Arc::new(InterceptTransport {
            inner: Arc::clone(&inner),
            transform: |req: &[u8], resp: Vec<u8>| {
                if !extract_request_business_codes(req)
                    .iter()
                    .any(|c| c == "HKSPA")
                {
                    return resp;
                }
                rewrite_response_inner_segments(&resp, |segs| {
                    *segs = vec![
                        RawSegment::new(
                            "HIRMG",
                            2,
                            2,
                            vec![Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ])],
                        ),
                        RawSegment::new(
                            "HIRMS",
                            3,
                            2,
                            vec![Element::group(vec![
                                Element::text("9210"),
                                Element::Empty,
                                Element::text("SEPA-Kontoverbindung nicht verfügbar."),
                            ])],
                        )
                        .with_reference(3),
                    ];
                })
            },
        });
        (inner, transport)
    };

    // JSON mode
    let (json_bank, json_transport) = make_transport();
    let json_out = run_with_env(
        &base_cli_args(&["--json", "accounts"]),
        &env,
        Some(json_transport),
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(json_out.exit_code, CliExitCode::Partial);
    assert!(json_bank.all_dialogs_ended());
    let parsed: CliEnvelope<AccountsReport> = serde_json::from_str(&json_out.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Partial);
    assert_eq!(
        parsed.error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );
    let data = parsed.data.unwrap();
    assert!(!data.sepa_enriched);
    assert_eq!(data.accounts.len(), 1);
    assert_eq!(
        data.accounts[0].iban.as_deref(),
        Some("DE89370400440532013000")
    );
    assert_eq!(
        data.sepa_error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );

    // Plain-text mode
    let (text_bank, text_transport) = make_transport();
    let text_out = run_with_env(
        &base_cli_args(&["accounts"]),
        &env,
        Some(text_transport),
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(text_out.exit_code, CliExitCode::Partial);
    assert!(text_bank.all_dialogs_ended());
    assert!(text_out.stdout.contains("SEPA enriched: false"));
    assert!(text_out.stdout.contains("DE89370400440532013000"));
    assert!(text_out.stdout.contains("SEPA enrichment warning:"));
}

#[tokio::test]
async fn fetch_multi_account_partial_failure_preserves_succeeded_account_transactions() {
    let acct1_xml = sample_camt_xml(
        "REF-MULTI-1",
        "19.90",
        "DBIT",
        "Bookstore GmbH",
        "DE12500105170648489890",
        "Multi-Account Book",
    );
    let cfg = two_account_config().with_camt_pages(vec![TestCamtPage {
        expected_touchdown: None,
        booked_xmls: vec![acct1_xml],
        next_touchdown: None,
        ..Default::default()
    }]);

    let inner_bank = Arc::new(DummyBank::new(cfg));
    let hkcaz_count = Arc::new(AtomicUsize::new(0));
    let hkcaz_counter = Arc::clone(&hkcaz_count);
    let transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&inner_bank),
        transform: move |req: &[u8], resp: Vec<u8>| {
            if extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKCAZ")
                && hkcaz_counter.fetch_add(1, Ordering::SeqCst) == 1
            {
                return rewrite_response_inner_segments(&resp, |segs| {
                    *segs = vec![
                        RawSegment::new(
                            "HIRMG",
                            2,
                            2,
                            vec![Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ])],
                        ),
                        RawSegment::new(
                            "HIRMS",
                            3,
                            2,
                            vec![Element::group(vec![
                                Element::text("9210"),
                                Element::Empty,
                                Element::text("Umsatzabfrage für dieses Konto abgelehnt."),
                            ])],
                        )
                        .with_reference(3),
                    ];
                });
            }
            resp
        },
    });

    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    let out = run_with_env(
        &base_cli_args(&["--json", "fetch"]),
        &env,
        Some(transport),
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(out.exit_code, CliExitCode::Partial);
    assert!(inner_bank.all_dialogs_ended());

    let parsed: CliEnvelope<FetchReport> = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Partial);
    let top_err = parsed.error.unwrap();
    assert_eq!(top_err.kind, "partial_failure");
    assert!(top_err.message.contains("1 of 2"));

    let results = parsed.data.unwrap().results;
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].iban.as_deref(), Some("DE89370400440532013000"));
    assert_eq!(results[0].completeness, Some(FetchCompleteness::Complete));
    assert_eq!(results[0].transaction_count, 1);
    assert_eq!(
        results[0].transactions[0].remittance.as_deref(),
        Some("Multi-Account Book")
    );
    assert!(results[0].error.is_none());

    assert_eq!(results[1].iban.as_deref(), Some("DE02120300000000202051"));
    assert!(results[1].completeness.is_none());
    assert_eq!(results[1].transaction_count, 0);
    assert_eq!(
        results[1].error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );
}

#[tokio::test]
async fn replay_consumption_check_fails_on_unconsumed_ok_and_preserves_non_ok_statuses() {
    let tmp = TempDir::new().unwrap();
    let sleeper = RecordingSleeper::default();
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let mut prompt = MockPrompt::default();

    let append_trailing = |path: &std::path::Path| {
        let mut trace = MaskedTrace::from_json(&std::fs::read_to_string(path).unwrap()).unwrap();
        trace.exchanges.push(trace.exchanges[0].clone());
        std::fs::write(path, trace.to_json().unwrap()).unwrap();
    };
    let replay_args = |path: &std::path::Path, extra: &[&str]| {
        let mut a = args(&[
            "--blz",
            "12030000",
            "--replay",
            path.to_str().unwrap(),
            "--json",
        ]);
        a.extend(args(extra));
        a
    };

    // 1. Unconsumed trailing exchanges on an otherwise Ok replay -> exit 1 + replay_error.
    let diag_trace = tmp.path().join("full-diagnose.json");
    let rec_diag = run_with_env(
        &base_cli_args(&[
            "--json",
            "--trace-out",
            diag_trace.to_str().unwrap(),
            "diagnose",
        ]),
        &env,
        Some(Arc::new(DummyBank::new(DummyBankConfig::default()))),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(rec_diag.exit_code, CliExitCode::Ok);

    let unconsumed = run_with_env(
        &replay_args(&diag_trace, &["diagnose", "--sync-only"]),
        empty_env,
        None,
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(unconsumed.exit_code, CliExitCode::Error);
    let unconsumed_env: CliEnvelope<DiagnoseReport> =
        serde_json::from_str(&unconsumed.stdout).unwrap();
    assert_eq!(unconsumed_env.status, OutputStatus::Error);
    let err = unconsumed_env.error.unwrap();
    assert_eq!(err.kind, "replay_error");
    assert!(err.message.contains("remaining"), "got: {}", err.message);

    // 2. Stopping early with ActionRequired (exit 2) preserves ActionRequired without replay_error.
    let sca_trace = tmp.path().join("sca-diagnose.json");
    let sca_cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::ManualTan {
        expected_tan: "554433".into(),
        challenge_text: "Enter TAN".into(),
        hhduc: None,
        max_wrong_attempts: 3,
    });
    let rec_sca = run_with_env(
        &base_cli_args(&[
            "--json",
            "--trace-out",
            sca_trace.to_str().unwrap(),
            "diagnose",
        ]),
        env_from(&[("FINTS_PIN", "12345"), ("FINTS_TAN", "554433")]),
        Some(Arc::new(DummyBank::new(sca_cfg))),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(rec_sca.exit_code, CliExitCode::Ok);

    let ar = run_with_env(
        &replay_args(&sca_trace, &["--non-interactive", "diagnose"]),
        empty_env,
        None,
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(ar.exit_code, CliExitCode::ActionRequired);
    let ar_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&ar.stdout).unwrap();
    assert_eq!(ar_env.status, OutputStatus::ActionRequired);
    assert!(ar_env.error.is_none() && ar_env.action_required.is_some());

    // 3. Stopping early with Error (exit 1) preserves original error kind (bank_error 9942).
    let err_trace = tmp.path().join("bank-error.json");
    let rec_err = run_with_env(
        &base_cli_args(&[
            "--json",
            "--trace-out",
            err_trace.to_str().unwrap(),
            "diagnose",
        ]),
        env_from(&[("FINTS_PIN", "WrongPin")]),
        Some(Arc::new(DummyBank::new(
            DummyBankConfig::default().with_expected_pin("CorrectPin"),
        ))),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(rec_err.exit_code, CliExitCode::Error);
    append_trailing(&err_trace);

    let err_out = run_with_env(
        &replay_args(&err_trace, &["diagnose"]),
        empty_env,
        None,
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(err_out.exit_code, CliExitCode::Error);
    let err_env: CliEnvelope<DiagnoseReport> = serde_json::from_str(&err_out.stdout).unwrap();
    assert_eq!(err_env.status, OutputStatus::Error);
    let bank_err = err_env.error.unwrap();
    assert_eq!(bank_err.kind, "bank_error");
    assert_eq!(bank_err.primary_code.as_deref(), Some("9942"));

    // 4. Stopping early with Partial (exit 3) preserves Partial without overwriting with replay_error.
    let partial_trace = tmp.path().join("partial-fetch.json");
    let p1 = sample_camt_xml(
        "REF-PF",
        "15.00",
        "DBIT",
        "Shop GmbH",
        "DE12500105170648489890",
        "Partial",
    );
    let partial_cfg = DummyBankConfig::default().with_camt_pages(vec![
        TestCamtPage {
            booked_xmls: vec![p1],
            next_touchdown: Some("TD-PF-2".into()),
            ..Default::default()
        },
        TestCamtPage {
            expected_touchdown: Some("TD-PF-2".into()),
            fail_with_code: Some(("9010".into(), "Fehler".into())),
            ..Default::default()
        },
    ]);
    let rec_partial = run_with_env(
        &base_cli_args(&[
            "--json",
            "--trace-out",
            partial_trace.to_str().unwrap(),
            "fetch",
        ]),
        &env,
        Some(Arc::new(DummyBank::new(partial_cfg))),
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(rec_partial.exit_code, CliExitCode::Partial);
    append_trailing(&partial_trace);

    let partial_out = run_with_env(
        &replay_args(&partial_trace, &["fetch"]),
        empty_env,
        None,
        &mut prompt,
        &sleeper,
    )
    .await;
    assert_eq!(partial_out.exit_code, CliExitCode::Partial);
    let partial_env: CliEnvelope<FetchReport> = serde_json::from_str(&partial_out.stdout).unwrap();
    assert_eq!(partial_env.status, OutputStatus::Partial);
    assert!(
        partial_env
            .error
            .as_ref()
            .is_none_or(|e| e.kind != "replay_error")
    );
}

#[cfg(not(feature = "http"))]
#[tokio::test]
async fn without_http_feature_omitting_replay_returns_invalid_config() {
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let mut prompt = MockPrompt::default();

    let out = run_with_env(
        &base_cli_args(&["--json", "diagnose"]),
        &env,
        None,
        &mut prompt,
        &sleeper,
    )
    .await;

    assert_eq!(out.exit_code, CliExitCode::Error);
    let parsed: CliEnvelope<serde_json::Value> = serde_json::from_str(&out.stdout).unwrap();
    assert_eq!(parsed.status, OutputStatus::Error);
    let err = parsed.error.unwrap();
    assert_eq!(err.kind, "invalid_config");
    assert!(
        err.message.contains("--replay"),
        "expected error message to instruct passing --replay, got: {}",
        err.message
    );
}

// ---------------------------------------------------------------------------
// 9. Focused runner/subcommand error & edge-case tests
// ---------------------------------------------------------------------------

fn request_has_hktan_process(req: &[u8], process: &str) -> bool {
    let outer = tokenize(req).unwrap();
    outer
        .iter()
        .find(|s| s.code == "HNVSD")
        .and_then(|s| s.element(0))
        .and_then(Element::as_binary)
        .and_then(|b| tokenize(b).ok())
        .is_some_and(|inner| {
            inner.iter().any(|seg| {
                seg.code == "HKTAN" && seg.element(0).and_then(Element::as_text) == Some(process)
            })
        })
}

fn manual_tan(expected: &str, challenge: &str, max_attempts: u32) -> LoginScaMode {
    LoginScaMode::ManualTan {
        expected_tan: expected.into(),
        challenge_text: challenge.into(),
        hhduc: None,
        max_wrong_attempts: max_attempts,
    }
}

fn two_account_config() -> DummyBankConfig {
    DummyBankConfig {
        accounts: vec![
            TestAccountFixture {
                account_number: "0012345678".into(),
                subaccount: Some("00".into()),
                blz: "12030000".into(),
                iban: "DE89370400440532013000".into(),
                currency: "EUR".into(),
                owner_name: "Alice".into(),
                product_name: "Girokonto".into(),
                allowed_orders: vec!["HKSAL".into(), "HKCAZ".into()],
            },
            TestAccountFixture {
                account_number: "0000202051".into(),
                subaccount: None,
                blz: "12030000".into(),
                iban: "DE02120300000000202051".into(),
                currency: "EUR".into(),
                owner_name: "Alice".into(),
                product_name: "Tagesgeld".into(),
                allowed_orders: vec!["HKSAL".into(), "HKCAZ".into()],
            },
        ],
        ..DummyBankConfig::default()
    }
}

async fn run_json<T: serde::de::DeserializeOwned>(
    extra_args: &[&str],
    transport: Arc<dyn Transport>,
    prompt: &mut MockPrompt,
) -> (CliExitCode, CliEnvelope<T>) {
    let mut full_args = Vec::with_capacity(extra_args.len() + 1);
    full_args.push("--json");
    full_args.extend_from_slice(extra_args);
    let env = env_from(&[("FINTS_PIN", "12345")]);
    let sleeper = RecordingSleeper::default();
    let out = run_with_env(
        &base_cli_args(&full_args),
        &env,
        Some(transport),
        prompt,
        &sleeper,
    )
    .await;
    let parsed = serde_json::from_str(&out.stdout)
        .unwrap_or_else(|e| panic!("failed to parse JSON output ({e}): {}", out.stdout));
    (out.exit_code, parsed)
}

fn rewrite_bank_error_9210(resp: &[u8], seg_ref: u16, msg: &str) -> Vec<u8> {
    rewrite_response_inner_segments(resp, |segs| {
        *segs = vec![
            RawSegment::new(
                "HIRMG",
                2,
                2,
                vec![Element::group(vec![
                    Element::text("9050"),
                    Element::Empty,
                    Element::text("Die Nachricht enthält Fehler."),
                ])],
            ),
            RawSegment::new(
                "HIRMS",
                3,
                2,
                vec![Element::group(vec![
                    Element::text("9210"),
                    Element::Empty,
                    Element::text(msg),
                ])],
            )
            .with_reference(seg_ref),
        ];
    })
}

fn rewrite_bank_abort_9800(resp: &[u8]) -> Vec<u8> {
    rewrite_response_inner_segments(resp, |segs| {
        *segs = vec![RawSegment::new(
            "HIRMG",
            2,
            2,
            vec![Element::group(vec![
                Element::text("9800"),
                Element::Empty,
                Element::text("Dialog abgebrochen."),
            ])],
        )];
    })
}

#[tokio::test]
async fn run_with_env_handles_trace_flush_failure_customer_id_tan_medium_and_format_camt() {
    let tmp = TempDir::new().unwrap();

    // 1. Trace flush failure on an otherwise Ok run -> set_error_if_ok upgrades status to Error.
    let bad_trace_path = tmp.path().join("nonexistent-dir").join("trace.json");
    let flush_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let mut flush_prompt = MockPrompt::default();
    let (flush_code, flush_env) = run_json::<DiagnoseReport>(
        &[
            "--trace-out",
            bad_trace_path.to_str().unwrap(),
            "diagnose",
            "--sync-only",
        ],
        flush_bank.clone(),
        &mut flush_prompt,
    )
    .await;
    assert_eq!(flush_code, CliExitCode::Error);
    assert!(flush_bank.all_dialogs_ended());
    assert!(
        flush_prompt
            .notices
            .iter()
            .any(|n| n.contains("Failed to write masked trace")),
        "expected trace write failure notice, got: {:?}",
        flush_prompt.notices
    );
    assert_eq!(flush_env.status, OutputStatus::Error);
    assert!(flush_env.trace_written.is_none());
    assert_eq!(flush_env.error.unwrap().kind, "trace_io_error");

    // 2. --customer-id + --tan-medium + --format camt end-to-end
    let camt_xml = sample_camt_xml(
        "REF-CAMT-ONLY",
        "77.00",
        "DBIT",
        "CAMT Shop",
        "DE12500105170648489890",
        "CAMT Explicit",
    );
    let fetch_cfg = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        booked_xmls: vec![camt_xml],
        ..Default::default()
    }]);
    let fetch_bank = Arc::new(DummyBank::new(fetch_cfg));
    let mut fetch_prompt = MockPrompt::default();
    let (fetch_code, fetch_env) = run_json::<FetchReport>(
        &[
            "--customer-id",
            "cust-42",
            "--tan-medium",
            "ExplicitPhone",
            "fetch",
            "--format",
            "camt",
            "--include-raw",
        ],
        fetch_bank.clone(),
        &mut fetch_prompt,
    )
    .await;
    assert_eq!(fetch_code, CliExitCode::Ok);
    assert!(fetch_bank.all_dialogs_ended());
    assert!(
        !fetch_bank
            .recorded_requests()
            .iter()
            .any(|r| r.business_segments.iter().any(|c| c == "HKTAB")),
        "explicit --tan-medium should skip HKTAB in open_ready_dialog"
    );
    let item = &fetch_env.data.unwrap().results[0];
    assert_eq!(item.transaction_count, 1);
    assert_eq!(
        item.raw_documents.as_ref().unwrap()[0].format,
        StatementFormat::Camt052
    );

    // 3. --tan-medium preserved in diagnose report
    let diag_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let mut diag_prompt = MockPrompt::default();
    let (diag_code, diag_env) = run_json::<DiagnoseReport>(
        &[
            "--customer-id",
            "cust-42",
            "--tan-medium",
            "ExplicitPhone",
            "diagnose",
        ],
        diag_bank.clone(),
        &mut diag_prompt,
    )
    .await;
    assert_eq!(diag_code, CliExitCode::Ok);
    assert!(diag_bank.all_dialogs_ended());
    assert_eq!(
        diag_env
            .data
            .unwrap()
            .session
            .selected_tan_medium
            .as_deref(),
        Some("ExplicitPhone")
    );
}

#[tokio::test]
async fn run_diagnose_covers_sync_error_open_drive_error_and_dialog_end_partial() {
    let mut prompt = MockPrompt::default();

    // 1. Sync error (HKSYN fails with 9942) -> exit 1, data is None
    let sync_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_expected_pin("DifferentPin"),
    ));
    let (sync_code, sync_env) =
        run_json::<DiagnoseReport>(&["diagnose", "--sync-only"], sync_bank, &mut prompt).await;
    assert_eq!(sync_code, CliExitCode::Error);
    assert_eq!(sync_env.status, OutputStatus::Error);
    assert!(sync_env.data.is_none());
    assert_eq!(
        sync_env.error.unwrap().primary_code.as_deref(),
        Some("9942")
    );

    // 2. Open drive_step error (manual TAN rejected fatally after max_wrong_attempts=1) -> exit 1, report retained
    let open_err_cfg =
        DummyBankConfig::default().with_login_sca(manual_tan("999999", "Enter TAN", 1));
    let open_err_bank = Arc::new(DummyBank::new(open_err_cfg));
    let mut open_err_prompt = MockPrompt::with_tans(&["000000"]);
    let (open_err_code, open_err_env) = run_json::<DiagnoseReport>(
        &["--tan-method", "922", "diagnose"],
        open_err_bank,
        &mut open_err_prompt,
    )
    .await;
    assert_eq!(open_err_code, CliExitCode::Error);
    assert_eq!(open_err_env.status, OutputStatus::Error);
    let open_err_report = open_err_env
        .data
        .expect("DiagnoseReport must be retained on drive_step error during open");
    assert_eq!(open_err_report.dialog_open.unwrap().status, "error");
    assert_eq!(open_err_env.error.unwrap().kind, "bank_error");

    // 3. dialog.end() failure on normal open -> exit 3 (Partial), report retained
    let end_inner = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let hkend_seen = Arc::new(AtomicUsize::new(0));
    let hkend_counter = Arc::clone(&hkend_seen);
    let end_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&end_inner),
        transform: move |req: &[u8], resp: Vec<u8>| {
            if extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKEND")
            {
                // 0 = sync HKEND, 1 = HKTAB HKEND, 2 = normal open HKEND
                if hkend_counter.fetch_add(1, Ordering::SeqCst) == 2 {
                    return b"MALFORMED-HKEND-RESPONSE".to_vec();
                }
            }
            resp
        },
    });
    let (end_code, end_env) =
        run_json::<DiagnoseReport>(&["diagnose"], end_transport, &mut prompt).await;
    assert_eq!(end_code, CliExitCode::Partial);
    assert_eq!(end_env.status, OutputStatus::Partial);
    assert_eq!(end_env.error.unwrap().kind, "wire_error");
    assert_eq!(end_env.data.unwrap().dialog_open.unwrap().status, "ok");
}

#[tokio::test]
async fn open_ready_dialog_distinguishes_optional_and_required_tan_media_failures() {
    // 1. Optional TAN media (tan_medium_req == 1) failure -> notice logged, dialog opens cleanly (Ok)
    let opt_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let opt_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&opt_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            let codes = extract_request_business_codes(req);
            if codes.iter().any(|c| c == "HKSYN") {
                return rewrite_response_inner_segments(&resp, |segs| {
                    rewrite_hitans7_921_field(segs, 18, "2", "1");
                });
            }
            if codes.iter().any(|c| c == "HKTAB") {
                return rewrite_bank_error_9210(&resp, 5, "HKTAB optional error");
            }
            resp
        },
    });
    let mut opt_prompt = MockPrompt::default();
    let (opt_code, _) = run_json::<AccountsReport>(
        &["--tan-method", "921", "accounts"],
        opt_transport,
        &mut opt_prompt,
    )
    .await;
    assert_eq!(opt_code, CliExitCode::Ok);
    assert!(opt_bank.all_dialogs_ended());
    assert!(
        opt_prompt
            .notices
            .iter()
            .any(|n| n.contains("Optional TAN media discovery skipped after error:")),
        "expected optional TAN media skip notice, got: {:?}",
        opt_prompt.notices
    );

    // 2. Required TAN media (tan_medium_req == 2) failure -> Error without opening normal dialog
    let req_bank = Arc::new(DummyBank::new(DummyBankConfig::default()));
    let req_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&req_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            if extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKTAB")
            {
                return rewrite_bank_error_9210(&resp, 5, "HKTAB required error");
            }
            resp
        },
    });
    let mut req_prompt = MockPrompt::default();
    let (req_code, req_env) = run_json::<AccountsReport>(
        &["--tan-method", "921", "accounts"],
        req_transport,
        &mut req_prompt,
    )
    .await;
    assert_eq!(req_code, CliExitCode::Error);
    assert!(req_bank.all_dialogs_ended());
    assert_eq!(req_env.status, OutputStatus::Error);
    assert!(req_env.data.is_none());
    assert_eq!(req_env.error.unwrap().primary_code.as_deref(), Some("9210"));
}

#[tokio::test]
async fn maybe_enrich_sepa_for_jobs_handles_sepa_tan_action_required_and_drive_step_errors() {
    let mut cfg = DummyBankConfig::default().with_balance(TestBalanceFixture::default());
    cfg.accounts[0].iban.clear();
    cfg.hipins_tan_required.push(("HKSPA".into(), true));
    cfg.hkspa_require_tan = Some(manual_tan("112233", "Approve SEPA lookup", 3));

    // 1. SEPA TAN ActionRequired in --non-interactive for both balance and fetch
    for subcmd in ["balance", "fetch"] {
        let bank = Arc::new(DummyBank::new(cfg.clone()));
        let mut prompt = MockPrompt::default();
        let (code, parsed) = run_json::<serde_json::Value>(
            &["--non-interactive", subcmd],
            bank.clone(),
            &mut prompt,
        )
        .await;
        assert_eq!(code, CliExitCode::ActionRequired);
        assert!(bank.all_dialogs_ended());
        assert_eq!(parsed.status, OutputStatus::ActionRequired);
        assert_eq!(
            parsed.action_required.unwrap().challenge_text.as_deref(),
            Some("Approve SEPA lookup")
        );
    }

    // 2. SEPA drive_step non-fatal bank error (9210 on TAN submission) with UPD account -> logs notice & continues
    let cont_bank = Arc::new(DummyBank::new(cfg.clone()));
    let cont_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&cont_bank),
        transform: |req: &[u8], resp: Vec<u8>| {
            if extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKSYN")
            {
                return rewrite_response_inner_segments(&resp, |segs| {
                    segs.retain(|s| !(s.code == "HISALS" && s.version == 7));
                    for (idx, seg) in segs.iter_mut().enumerate() {
                        seg.number = (idx as u16) + 2;
                    }
                });
            }
            if request_has_hktan_process(req, "2") {
                return rewrite_bank_error_9210(&resp, 3, "HKSPA TAN rejected");
            }
            resp
        },
    });
    let mut cont_prompt = MockPrompt::with_tans(&["112233"]);
    let (cont_code, _) =
        run_json::<BalanceReport>(&["balance"], cont_transport, &mut cont_prompt).await;
    assert_eq!(cont_code, CliExitCode::Ok);
    assert!(cont_bank.all_dialogs_ended());
    assert!(
        cont_prompt
            .notices
            .iter()
            .any(|n| n.contains("SEPA account enrichment failed (continuing with UPD accounts):")),
        "expected SEPA enrichment warning notice, got: {:?}",
        cont_prompt.notices
    );

    // 3. SEPA drive_step error when UPD accounts are empty -> Error
    let mut empty_cfg = cfg;
    empty_cfg.accounts.clear();
    let empty_bank = Arc::new(DummyBank::new(empty_cfg));
    let mut empty_prompt = MockPrompt::default(); // no queued TAN -> prompt_error
    let (empty_code, empty_env) =
        run_json::<BalanceReport>(&["balance"], empty_bank.clone(), &mut empty_prompt).await;
    assert_eq!(empty_code, CliExitCode::Error);
    assert!(empty_bank.all_dialogs_ended());
    assert_eq!(empty_env.error.unwrap().kind, "prompt_error");
}

#[tokio::test]
async fn run_accounts_covers_open_error_sepa_action_required_and_sepa_error_without_upd_accounts() {
    let mut prompt = MockPrompt::default();

    // 1. Open error (wrong PIN on sync) -> Error, data is None
    let open_err_bank = Arc::new(DummyBank::new(
        DummyBankConfig::default().with_expected_pin("OtherPin"),
    ));
    let (open_err_code, open_err_env) =
        run_json::<AccountsReport>(&["accounts"], open_err_bank, &mut prompt).await;
    assert_eq!(open_err_code, CliExitCode::Error);
    assert_eq!(open_err_env.status, OutputStatus::Error);
    assert!(open_err_env.data.is_none());
    assert_eq!(
        open_err_env.error.unwrap().primary_code.as_deref(),
        Some("9942")
    );

    // 2. SEPA TAN ActionRequired -> exit 2, HIUPD accounts preserved with sepa_enriched=false
    let mut sepa_tan_cfg = DummyBankConfig::default();
    sepa_tan_cfg
        .hipins_tan_required
        .push(("HKSPA".into(), true));
    sepa_tan_cfg.hkspa_require_tan = Some(manual_tan("445566", "TAN for HKSPA", 3));
    let sepa_tan_bank = Arc::new(DummyBank::new(sepa_tan_cfg));
    let (sepa_tan_code, sepa_tan_env) = run_json::<AccountsReport>(
        &["--non-interactive", "accounts"],
        sepa_tan_bank.clone(),
        &mut prompt,
    )
    .await;
    assert_eq!(sepa_tan_code, CliExitCode::ActionRequired);
    assert!(sepa_tan_bank.all_dialogs_ended());
    assert_eq!(sepa_tan_env.status, OutputStatus::ActionRequired);
    let sepa_tan_data = sepa_tan_env.data.unwrap();
    assert!(!sepa_tan_data.sepa_enriched);
    assert_eq!(sepa_tan_data.accounts.len(), 1);
    assert_eq!(
        sepa_tan_env
            .action_required
            .unwrap()
            .challenge_text
            .as_deref(),
        Some("TAN for HKSPA")
    );

    // 3. SEPA error when HIUPD returned 0 accounts -> Error (not Partial)
    let mut empty_upd_cfg = DummyBankConfig::default();
    empty_upd_cfg.accounts.clear();
    let empty_inner = Arc::new(DummyBank::new(empty_upd_cfg));
    let empty_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&empty_inner),
        transform: |req: &[u8], resp: Vec<u8>| {
            if extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKSPA")
            {
                return rewrite_bank_error_9210(&resp, 3, "HKSPA rejected");
            }
            resp
        },
    });
    let (empty_code, empty_env) =
        run_json::<AccountsReport>(&["accounts"], empty_transport, &mut prompt).await;
    assert_eq!(empty_code, CliExitCode::Error);
    assert!(empty_inner.all_dialogs_ended());
    assert_eq!(empty_env.status, OutputStatus::Error);
    assert_eq!(
        empty_env.error.as_ref().unwrap().primary_code.as_deref(),
        Some("9210")
    );
    let empty_data = empty_env.data.unwrap();
    assert!(empty_data.accounts.is_empty());
    assert_eq!(
        empty_data.sepa_error.unwrap().primary_code.as_deref(),
        Some("9210")
    );
}

#[tokio::test]
async fn run_balance_and_fetch_cover_action_required_all_failed_dialog_ended_and_no_capable_accounts()
 {
    let mut prompt = MockPrompt::default();

    // 1. ActionRequired at open for both balance and fetch
    let open_sca_cfg =
        DummyBankConfig::default().with_login_sca(manual_tan("123456", "Login TAN", 3));
    for subcmd in ["balance", "fetch"] {
        let bank = Arc::new(DummyBank::new(open_sca_cfg.clone()));
        let (code, parsed) = run_json::<serde_json::Value>(
            &["--non-interactive", subcmd],
            bank.clone(),
            &mut prompt,
        )
        .await;
        assert_eq!(code, CliExitCode::ActionRequired);
        assert!(bank.all_dialogs_ended());
        assert_eq!(parsed.status, OutputStatus::ActionRequired);
        assert!(parsed.data.is_none());
    }

    // 2. Per-account ActionRequired on balance (HKSAL) and fetch (HKCAZ)
    let mut bal_sca_cfg = DummyBankConfig::default();
    bal_sca_cfg.hipins_tan_required.push(("HKSAL".into(), true));
    bal_sca_cfg.hksal_require_tan = Some(manual_tan("223344", "Balance TAN", 3));
    let bal_sca_bank = Arc::new(DummyBank::new(bal_sca_cfg));
    let (bal_sca_code, bal_sca_env) = run_json::<BalanceReport>(
        &["--non-interactive", "balance"],
        bal_sca_bank.clone(),
        &mut prompt,
    )
    .await;
    assert_eq!(bal_sca_code, CliExitCode::ActionRequired);
    assert!(bal_sca_bank.all_dialogs_ended());
    assert_eq!(bal_sca_env.status, OutputStatus::ActionRequired);
    assert!(bal_sca_env.data.is_some());
    assert_eq!(
        bal_sca_env
            .action_required
            .unwrap()
            .challenge_text
            .as_deref(),
        Some("Balance TAN")
    );

    let fetch_sca_cfg = DummyBankConfig::default().with_camt_pages(vec![TestCamtPage {
        require_tan: Some(manual_tan("334455", "Fetch TAN", 3)),
        ..Default::default()
    }]);
    let fetch_sca_bank = Arc::new(DummyBank::new(fetch_sca_cfg));
    let (fetch_sca_code, fetch_sca_env) = run_json::<FetchReport>(
        &["--non-interactive", "fetch"],
        fetch_sca_bank.clone(),
        &mut prompt,
    )
    .await;
    assert_eq!(fetch_sca_code, CliExitCode::ActionRequired);
    assert!(fetch_sca_bank.all_dialogs_ended());
    assert_eq!(fetch_sca_env.status, OutputStatus::ActionRequired);
    assert!(fetch_sca_env.data.is_some());
    assert_eq!(
        fetch_sca_env
            .action_required
            .unwrap()
            .challenge_text
            .as_deref(),
        Some("Fetch TAN")
    );

    // 3. All accounts failed (1st account aborts dialog with 9800 -> 2nd records dialog_ended) -> Error
    let two_acct_cfg = two_account_config();

    for (subcmd, target_code) in [("balance", "HKSAL"), ("fetch", "HKCAZ")] {
        let inner = Arc::new(DummyBank::new(two_acct_cfg.clone()));
        let transport = Arc::new(InterceptTransport {
            inner: Arc::clone(&inner),
            transform: move |req: &[u8], resp: Vec<u8>| {
                if extract_request_business_codes(req)
                    .iter()
                    .any(|c| c == target_code)
                {
                    return rewrite_bank_abort_9800(&resp);
                }
                resp
            },
        });
        let (code, parsed) = run_json::<serde_json::Value>(&[subcmd], transport, &mut prompt).await;
        assert_eq!(code, CliExitCode::Error);
        assert_eq!(parsed.status, OutputStatus::Error);
        assert_eq!(
            parsed.error.as_ref().unwrap().primary_code.as_deref(),
            Some("9800")
        );
        let results = parsed.data.unwrap()["results"].as_array().unwrap().clone();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["error"]["primary_code"].as_str(), Some("9800"));
        assert_eq!(results[1]["error"]["kind"].as_str(), Some("dialog_ended"));
    }

    // 4. no_capable_accounts for balance and fetch
    let mut no_cap_cfg = DummyBankConfig::default();
    no_cap_cfg.accounts[0].allowed_orders.clear();
    for subcmd in ["balance", "fetch"] {
        let bank = Arc::new(DummyBank::new(no_cap_cfg.clone()));
        let (code, parsed) =
            run_json::<serde_json::Value>(&[subcmd], bank.clone(), &mut prompt).await;
        assert_eq!(code, CliExitCode::Error);
        assert!(bank.all_dialogs_ended());
        assert_eq!(parsed.error.unwrap().kind, "no_capable_accounts");
    }
}

#[tokio::test]
async fn drive_step_covers_prompt_error_poll_error_submit_error_and_decoupled_without_polls_remaining()
 {
    // 1. Prompt error on manual TAN read_tan -> prompt_error (exit 1)
    let prompt_err_cfg =
        DummyBankConfig::default().with_login_sca(manual_tan("123456", "Enter TAN", 3));
    let prompt_err_bank = Arc::new(DummyBank::new(prompt_err_cfg));
    let mut empty_prompt = MockPrompt::default();
    let (prompt_err_code, prompt_err_env) = run_json::<AccountsReport>(
        &["--tan-method", "922", "accounts"],
        prompt_err_bank.clone(),
        &mut empty_prompt,
    )
    .await;
    assert_eq!(prompt_err_code, CliExitCode::Error);
    assert!(prompt_err_bank.all_dialogs_ended());
    assert_eq!(prompt_err_env.error.unwrap().kind, "prompt_error");

    // 2. Decoupled poll error (HKTAN process S returns 9210) -> bank_error (exit 1)
    let poll_cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::DecoupledPushTan {
        pending_polls: 1,
        challenge_text: "Approve in app".into(),
    });
    let poll_inner = Arc::new(DummyBank::new(poll_cfg));
    let poll_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&poll_inner),
        transform: |req: &[u8], resp: Vec<u8>| {
            if request_has_hktan_process(req, "S") {
                return rewrite_bank_error_9210(&resp, 3, "Freigabe abgelehnt.");
            }
            resp
        },
    });
    let mut poll_prompt = MockPrompt::default();
    let (poll_code, poll_env) = run_json::<AccountsReport>(
        &["--tan-method", "921", "accounts"],
        poll_transport,
        &mut poll_prompt,
    )
    .await;
    assert_eq!(poll_code, CliExitCode::Error);
    assert!(poll_inner.all_dialogs_ended());
    assert_eq!(
        poll_env.error.unwrap().primary_code.as_deref(),
        Some("9210")
    );

    // 3. submit_tan error on accounts (max_wrong_attempts=1 -> fatal 9931/9800) -> bank_error (exit 1)
    let submit_cfg =
        DummyBankConfig::default().with_login_sca(manual_tan("654321", "Enter TAN", 1));
    let submit_bank = Arc::new(DummyBank::new(submit_cfg));
    let mut submit_prompt = MockPrompt::with_tans(&["000000"]);
    let (submit_code, submit_env) = run_json::<AccountsReport>(
        &["--tan-method", "922", "accounts"],
        submit_bank,
        &mut submit_prompt,
    )
    .await;
    assert_eq!(submit_code, CliExitCode::Error);
    assert_eq!(submit_env.error.unwrap().kind, "bank_error");

    // 4. Decoupled notice without polls_remaining (HITANS:7 max_polls cleared to empty)
    let unbounded_cfg = DummyBankConfig::default().with_login_sca(LoginScaMode::DecoupledPushTan {
        pending_polls: 1,
        challenge_text: "Approve without poll cap".into(),
    });
    let unbounded_inner = Arc::new(DummyBank::new(unbounded_cfg));
    let unbounded_transport = Arc::new(InterceptTransport {
        inner: Arc::clone(&unbounded_inner),
        transform: |req: &[u8], resp: Vec<u8>| {
            if extract_request_business_codes(req)
                .iter()
                .any(|c| c == "HKSYN")
            {
                return rewrite_response_inner_segments(&resp, |segs| {
                    // HITANS:7 method 921 tuple offset 21 is `max_polls` (default "30").
                    rewrite_hitans7_921_field(segs, 21, "30", "");
                });
            }
            resp
        },
    });
    let mut unbounded_prompt = MockPrompt::default();
    let (unbounded_code, _) = run_json::<DiagnoseReport>(
        &["--tan-method", "921", "diagnose"],
        unbounded_transport,
        &mut unbounded_prompt,
    )
    .await;
    assert_eq!(unbounded_code, CliExitCode::Ok);
    assert!(unbounded_inner.all_dialogs_ended());
    assert!(
        unbounded_prompt
            .notices
            .iter()
            .any(|n| n == "[pushTAN] Approve without poll cap"),
        "expected [pushTAN] notice without '(polls remaining: ...)', got: {:?}",
        unbounded_prompt.notices
    );
}
