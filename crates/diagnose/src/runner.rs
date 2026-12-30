//! Core execution engine (`run_with_env`) driving `rs-fints` dialogs, SCA loops,
//! masked trace recording/replay, and exit-code mapping.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;

use rs_fints::{
    Account, BankClient, BankConfig, BankDirectory, BankProfile, Bpd, Completed, Credentials,
    CsvBankDirectory, Dialog, FetchCompleteness, FetchOptions, InitMode, OrderKind, Pin,
    RecordingTransport, ReplayTransport, ResumableJob, SecurityFunction, SessionState, Step, Tan,
    TanMedia, TanMedium, TanMethod, Transport, fetch_tan_media, open, synchronise,
};
use zeroize::Zeroizing;

use crate::args::{
    BalanceArgs, CliArgs, Command, DEFAULT_REPLAY_PIN, DiagnoseArgs, FetchArgs, FormatPreference,
    ParseOutcome, ProfilePreset, parse_args_from, wants_json,
};
use crate::io::{Prompt, Sleeper, write_private_file};
use crate::output::{
    AccountBalanceItem, AccountFetchItem, AccountSummary, AccountsReport, ActionRequiredReport,
    BalanceReport, CapabilityMatrix, CliEnvelope, DateRangeSummary, DiagnoseReport,
    DialogOpenSummary, ErrorReport, FetchReport, NoticeSummary, OutputStatus, ProfileReport,
    RawDocumentBase64, SessionSummary, TanMediaDiscoveryReport, format_account_label,
    render_json_envelope, render_text_accounts, render_text_balance, render_text_diagnose,
    render_text_error, render_text_fetch,
};

/// Process exit codes emitted by `fints-diagnose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CliExitCode {
    /// Success (`status == "ok"` or `--help`).
    Ok = 0,
    /// Fatal configuration, transport, protocol, or bank error (`status == "error"`).
    Error = 1,
    /// TAN or decoupled approval needed in `--non-interactive` mode, or decoupled challenge
    /// disallows automatic polling (`auto_polling_allowed == Some(false)`) (`status == "action_required"`).
    ActionRequired = 2,
    /// Partial result: some accounts failed or statement fetch returned `PartialFailure` (`status == "partial"`).
    Partial = 3,
}

impl CliExitCode {
    /// Map an [`OutputStatus`] to its corresponding [`CliExitCode`].
    #[must_use]
    pub const fn from_status(status: OutputStatus) -> Self {
        match status {
            OutputStatus::Ok => Self::Ok,
            OutputStatus::Error => Self::Error,
            OutputStatus::ActionRequired => Self::ActionRequired,
            OutputStatus::Partial => Self::Partial,
        }
    }

    /// Convert to `std::process::ExitCode`.
    pub fn to_process_exit_code(self) -> std::process::ExitCode {
        std::process::ExitCode::from(self as u8)
    }
}

/// Complete output produced by [`run_with_env`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    /// Process exit code (`0`, `1`, `2`, or `3`).
    pub exit_code: CliExitCode,
    /// Rendered `stdout` payload (plain-text report or versioned `"fints-diagnose/1"` JSON).
    pub stdout: String,
}

/// Outcome of running a subcommand before trace finalization and rendering.
enum RenderedEnvelope {
    Diagnose(Box<CliEnvelope<DiagnoseReport>>),
    Accounts(CliEnvelope<AccountsReport>),
    Balance(CliEnvelope<BalanceReport>),
    Fetch(CliEnvelope<FetchReport>),
    BareError(CliEnvelope<serde_json::Value>),
}

impl RenderedEnvelope {
    fn status(&self) -> OutputStatus {
        match self {
            Self::Diagnose(e) => e.status,
            Self::Accounts(e) => e.status,
            Self::Balance(e) => e.status,
            Self::Fetch(e) => e.status,
            Self::BareError(e) => e.status,
        }
    }

    fn set_trace_written(&mut self, path: String) {
        match self {
            Self::Diagnose(e) => e.trace_written = Some(path),
            Self::Accounts(e) => e.trace_written = Some(path),
            Self::Balance(e) => e.trace_written = Some(path),
            Self::Fetch(e) => e.trace_written = Some(path),
            Self::BareError(e) => e.trace_written = Some(path),
        }
    }

    fn set_error_if_ok(&mut self, err: ErrorReport) {
        match self {
            Self::Diagnose(e) => {
                if e.status == OutputStatus::Ok {
                    e.status = OutputStatus::Error;
                    e.error = Some(err);
                }
            }
            Self::Accounts(e) => {
                if e.status == OutputStatus::Ok {
                    e.status = OutputStatus::Error;
                    e.error = Some(err);
                }
            }
            Self::Balance(e) => {
                if e.status == OutputStatus::Ok {
                    e.status = OutputStatus::Error;
                    e.error = Some(err);
                }
            }
            Self::Fetch(e) => {
                if e.status == OutputStatus::Ok {
                    e.status = OutputStatus::Error;
                    e.error = Some(err);
                }
            }
            Self::BareError(e) => {
                if e.status == OutputStatus::Ok {
                    e.status = OutputStatus::Error;
                    e.error = Some(err);
                }
            }
        }
    }

    fn render(&self, json: bool) -> String {
        if json {
            match self {
                Self::Diagnose(e) => render_json_envelope(e),
                Self::Accounts(e) => render_json_envelope(e),
                Self::Balance(e) => render_json_envelope(e),
                Self::Fetch(e) => render_json_envelope(e),
                Self::BareError(e) => render_json_envelope(e),
            }
        } else {
            match self {
                Self::Diagnose(e) => render_text_diagnose(e),
                Self::Accounts(e) => render_text_accounts(e),
                Self::Balance(e) => render_text_balance(e),
                Self::Fetch(e) => render_text_fetch(e),
                Self::BareError(e) => e.error.as_ref().map_or_else(String::new, |err| {
                    render_text_error(err, e.trace_written.as_deref())
                }),
            }
        }
    }
}

/// Execute `fints-diagnose` with injectable arguments, environment, transport, prompt, and sleeper.
///
/// `args` must exclude `argv[0]`. When `transport_override` is `None`, the runner selects
/// [`ReplayTransport`] if `--replay` is specified, or `HttpTransport` when the `http` Cargo
/// feature is enabled.
pub async fn run_with_env<F>(
    args: &[String],
    get_env: F,
    transport_override: Option<Arc<dyn Transport>>,
    prompt: &mut dyn Prompt,
    sleeper: &dyn Sleeper,
) -> RunOutput
where
    F: Fn(&str) -> Option<String>,
{
    let json_requested = wants_json(args);

    let cli = match parse_args_from(args, &get_env) {
        Ok(ParseOutcome::Help(text)) => {
            return RunOutput {
                exit_code: CliExitCode::Ok,
                stdout: text,
            };
        }
        Ok(ParseOutcome::Run(cli)) => cli,
        Err(err) => {
            let mut env: CliEnvelope<serde_json::Value> =
                CliEnvelope::new("cli", OutputStatus::Error);
            env.error = Some(ErrorReport::simple("cli_error", err.to_string()));
            let rendered = RenderedEnvelope::BareError(env);
            return RunOutput {
                exit_code: CliExitCode::Error,
                stdout: rendered.render(json_requested),
            };
        }
    };

    let cmd_name = cli.command.name();
    let endpoint_url = match resolve_endpoint_url(&cli) {
        Ok(url) => url,
        Err(err) => {
            let mut env: CliEnvelope<serde_json::Value> =
                CliEnvelope::new(cmd_name, OutputStatus::Error);
            env.error = Some(err);
            let rendered = RenderedEnvelope::BareError(env);
            return RunOutput {
                exit_code: CliExitCode::Error,
                stdout: rendered.render(cli.json),
            };
        }
    };

    let resolved = match resolve_base_transport(&cli, transport_override) {
        Ok(t) => t,
        Err(err) => {
            let mut env: CliEnvelope<serde_json::Value> =
                CliEnvelope::new(cmd_name, OutputStatus::Error);
            env.error = Some(err);
            let rendered = RenderedEnvelope::BareError(env);
            return RunOutput {
                exit_code: CliExitCode::Error,
                stdout: rendered.render(cli.json),
            };
        }
    };

    let recorder = cli
        .trace_out
        .as_ref()
        .map(|_| Arc::new(RecordingTransport::new(Arc::clone(&resolved.transport))));
    let active_transport: Arc<dyn Transport> = match &recorder {
        Some(rec) => Arc::clone(rec) as Arc<dyn Transport>,
        None => resolved.transport,
    };

    let mut rendered = execute_with_transport(
        &cli,
        &endpoint_url,
        active_transport,
        &get_env,
        prompt,
        sleeper,
    )
    .await;

    // Verify full replay consumption on successful runs so truncated or mismatched
    // subcommands cannot silently leave trailing recorded exchanges unexecuted.
    if let Some(replay) = resolved.replay.as_ref() {
        let remaining = replay.remaining();
        if remaining > 0 {
            rendered.set_error_if_ok(ErrorReport::simple(
                "replay_error",
                format!(
                    "replay trace was not fully consumed: {remaining} recorded exchange(s) remaining"
                ),
            ));
        }
    }

    // Finalizer: always flush the masked trace when --trace-out was configured,
    // even on error or action_required.
    if let (Some(trace_path), Some(rec)) = (cli.trace_out.as_deref(), recorder.as_ref()) {
        match flush_trace(rec, trace_path) {
            Ok(()) => {
                rendered.set_trace_written(trace_path.display().to_string());
            }
            Err(err) => {
                prompt.write_notice(&format!(
                    "Failed to write masked trace to {}: {}",
                    trace_path.display(),
                    err.message
                ));
                rendered.set_error_if_ok(err);
            }
        }
    }

    let exit_code = CliExitCode::from_status(rendered.status());
    RunOutput {
        exit_code,
        stdout: rendered.render(cli.json),
    }
}

async fn execute_with_transport<F>(
    cli: &CliArgs,
    endpoint_url: &str,
    transport: Arc<dyn Transport>,
    get_env: &F,
    prompt: &mut dyn Prompt,
    sleeper: &dyn Sleeper,
) -> RenderedEnvelope
where
    F: Fn(&str) -> Option<String>,
{
    let cmd_name = cli.command.name();

    let pin = match resolve_pin(cli, get_env, prompt) {
        Ok(pin) => pin,
        Err(err) => {
            let mut env: CliEnvelope<serde_json::Value> =
                CliEnvelope::new(cmd_name, OutputStatus::Error);
            env.error = Some(err);
            return RenderedEnvelope::BareError(env);
        }
    };

    let mut env_tan = get_env("FINTS_TAN").and_then(|v| {
        let z = Zeroizing::new(v);
        if z.trim().is_empty() { None } else { Some(z) }
    });

    let mut creds = Credentials::new(cli.user.clone(), pin);
    if let Some(ref cust_id) = cli.customer_id {
        creds = creds.with_customer_id(cust_id.clone());
    }

    let bank_cfg = match BankConfig::new(cli.blz.clone(), endpoint_url) {
        Ok(cfg) if cli.profile != ProfilePreset::Default => {
            cfg.with_profile(cli.profile.to_bank_profile())
        }
        Ok(cfg) => cfg,
        Err(err) => {
            let mut env: CliEnvelope<serde_json::Value> =
                CliEnvelope::new(cmd_name, OutputStatus::Error);
            env.error = Some(ErrorReport::from_fints_error(&err));
            return RenderedEnvelope::BareError(env);
        }
    };

    let client = match BankClient::builder(
        cli.product_id.clone(),
        cli.product_version.clone(),
        bank_cfg,
    )
    .with_transport(transport)
    .build()
    {
        Ok(c) => c,
        Err(err) => {
            let mut env: CliEnvelope<serde_json::Value> =
                CliEnvelope::new(cmd_name, OutputStatus::Error);
            env.error = Some(ErrorReport::from_fints_error(&err));
            return RenderedEnvelope::BareError(env);
        }
    };

    let mut sca_ctx = ScaContext {
        non_interactive: cli.non_interactive,
        env_tan: &mut env_tan,
        prompt,
        sleeper,
    };

    match &cli.command {
        Command::Diagnose(diag_args) => {
            let env = run_diagnose(cli, diag_args, &client, &creds, &mut sca_ctx).await;
            RenderedEnvelope::Diagnose(Box::new(env))
        }
        Command::Accounts => {
            let env = run_accounts(cli, &client, &creds, &mut sca_ctx).await;
            RenderedEnvelope::Accounts(env)
        }
        Command::Balance(bal_args) => {
            let env = run_balance(cli, bal_args, &client, &creds, &mut sca_ctx).await;
            RenderedEnvelope::Balance(env)
        }
        Command::Fetch(fetch_args) => {
            let env = run_fetch(cli, fetch_args, &client, &creds, &mut sca_ctx).await;
            RenderedEnvelope::Fetch(env)
        }
    }
}

struct ScaContext<'a> {
    non_interactive: bool,
    env_tan: &'a mut Option<Zeroizing<String>>,
    prompt: &'a mut dyn Prompt,
    sleeper: &'a dyn Sleeper,
}

enum DriveOutcome<T> {
    Done(Completed<T>),
    ActionRequired(Box<ActionRequiredReport>),
}

enum OpenDialogOutcome {
    Opened {
        dialog: Box<Dialog>,
        notices: Vec<NoticeSummary>,
    },
    ActionRequired(Box<ActionRequiredReport>),
    Error(ErrorReport),
}

fn resolve_endpoint_url(cli: &CliArgs) -> Result<String, ErrorReport> {
    if let Some(ref url) = cli.url {
        return Ok(url.clone());
    }

    if let Some(ref dir_path) = cli.directory {
        let file = File::open(dir_path).map_err(|e| {
            ErrorReport::simple(
                "directory_error",
                format!(
                    "failed to open bank directory '{}': {e}",
                    dir_path.display()
                ),
            )
        })?;
        let dir =
            CsvBankDirectory::from_reader(file).map_err(|e| ErrorReport::from_fints_error(&e))?;
        let entry = dir.lookup(&cli.blz).ok_or_else(|| {
            ErrorReport::simple(
                "directory_error",
                format!(
                    "BLZ {} not found in bank directory '{}'",
                    cli.blz,
                    dir_path.display()
                ),
            )
        })?;
        return Ok(entry.fints_url.clone());
    }

    Err(ErrorReport::simple(
        "invalid_config",
        "FinTS endpoint URL required: pass --url / FINTS_URL or --directory / FINTS_DIRECTORY",
    ))
}

struct ResolvedTransport {
    transport: Arc<dyn Transport>,
    replay: Option<Arc<ReplayTransport>>,
}

fn resolve_base_transport(
    cli: &CliArgs,
    override_transport: Option<Arc<dyn Transport>>,
) -> Result<ResolvedTransport, ErrorReport> {
    if let Some(t) = override_transport {
        return Ok(ResolvedTransport {
            transport: t,
            replay: None,
        });
    }

    if let Some(ref replay_path) = cli.replay {
        let json = std::fs::read_to_string(replay_path).map_err(|e| {
            ErrorReport::simple(
                "replay_error",
                format!(
                    "failed to read replay trace '{}': {e}",
                    replay_path.display()
                ),
            )
        })?;
        let replay = Arc::new(
            ReplayTransport::from_json(&json).map_err(|e| ErrorReport::from_fints_error(&e))?,
        );
        return Ok(ResolvedTransport {
            transport: Arc::clone(&replay) as Arc<dyn Transport>,
            replay: Some(replay),
        });
    }

    #[cfg(feature = "http")]
    {
        let http = rs_fints::HttpTransport::new()
            .map_err(|e| ErrorReport::simple("transport_error", e.to_string()))?;
        Ok(ResolvedTransport {
            transport: Arc::new(http),
            replay: None,
        })
    }

    #[cfg(not(feature = "http"))]
    {
        Err(ErrorReport::simple(
            "invalid_config",
            "fints-diagnose was compiled without the 'http' feature; supply --replay <trace.json> for offline replay",
        ))
    }
}

fn resolve_pin<F>(cli: &CliArgs, get_env: &F, prompt: &mut dyn Prompt) -> Result<Pin, ErrorReport>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(raw) = get_env("FINTS_PIN") {
        let secret = Zeroizing::new(raw);
        if !secret.is_empty() {
            return Pin::new(secret.as_str()).map_err(|e| ErrorReport::from_fints_error(&e));
        }
    }

    if cli.replay.is_some() {
        return Pin::new(DEFAULT_REPLAY_PIN).map_err(|e| ErrorReport::from_fints_error(&e));
    }

    if cli.non_interactive {
        return Err(ErrorReport::simple(
            "missing_secret",
            "PIN required in --non-interactive mode; set FINTS_PIN environment variable",
        ));
    }

    prompt
        .read_pin("FinTS PIN: ")
        .map_err(|e| ErrorReport::simple("prompt_error", e.to_string()))
}

fn flush_trace(recorder: &RecordingTransport, path: &Path) -> Result<(), ErrorReport> {
    let json = recorder
        .to_json()
        .map_err(|e| ErrorReport::from_fints_error(&e))?;
    write_private_file(path, json.as_bytes())
        .map_err(|e| ErrorReport::simple("trace_io_error", e.to_string()))
}

/// Deterministically select a FinTS [`SecurityFunction`] after `synchronise`.
///
/// Priority:
/// 1. Explicit `--tan-method` / `FINTS_TAN_METHOD`.
/// 2. [`InitMode::DirectPinOnly`] from the active [`BankProfile`].
/// 3. First `3920` method `!= "999"` supported by [`Bpd::negotiate_hktan_version`].
/// 4. Fallback to PIN-only (`"999"`).
#[must_use]
pub fn select_tan_method(
    explicit: Option<&SecurityFunction>,
    profile: &BankProfile,
    state: &SessionState,
    bpd: Option<&Bpd>,
) -> SecurityFunction {
    if let Some(sf) = explicit {
        return sf.clone();
    }

    if let InitMode::DirectPinOnly { security_function } = profile.init_mode
        && let Ok(sf) = SecurityFunction::new(security_function)
    {
        return sf;
    }

    if let Some(bpd) = bpd {
        for sf in &state.allowed_security_functions {
            if !sf.is_pin_only() && bpd.negotiate_hktan_version(sf).is_ok() {
                return sf.clone();
            }
        }
    }

    SecurityFunction::pin_only()
}

fn notice_direct_pin_only_override(
    explicit: Option<&SecurityFunction>,
    profile: &BankProfile,
    prompt: &mut dyn Prompt,
) {
    if let (Some(sf), InitMode::DirectPinOnly { security_function }) = (explicit, profile.init_mode)
        && sf.as_str() != security_function
    {
        prompt.write_notice(&format!(
            "Note: profile '{}' uses DirectPinOnly (security function {security_function}); dialog open will enforce {security_function} instead of --tan-method {}.",
            profile.id,
            sf.as_str()
        ));
    }
}

fn pick_tan_medium(media: &[TanMedium], sec_func: &SecurityFunction) -> Option<String> {
    // 1. Active medium matching the chosen security function.
    if let Some(m) = media
        .iter()
        .find(|m| m.status == Some(1) && m.security_function.as_ref() == Some(sec_func))
    {
        return Some(m.name.clone());
    }
    // 2. Any active medium.
    if let Some(m) = media.iter().find(|m| m.status == Some(1)) {
        return Some(m.name.clone());
    }
    // 3. Any medium matching the chosen security function.
    if let Some(m) = media
        .iter()
        .find(|m| m.security_function.as_ref() == Some(sec_func))
    {
        return Some(m.name.clone());
    }
    // 4. First discovered medium.
    media.first().map(|m| m.name.clone())
}

fn should_fetch_tan_media(
    bpd: Option<&Bpd>,
    sec_func: &SecurityFunction,
    tan_method: Option<&TanMethod>,
) -> std::result::Result<(), &'static str> {
    if sec_func.is_pin_only() {
        return Err("PIN-only security function 999 does not use TAN media");
    }
    let Some(bpd) = bpd else {
        return Err("bank parameter data (BPD) unavailable");
    };
    if bpd.negotiate_version(OrderKind::TanMedia).is_err() {
        return Err("bank BPD does not advertise HITABS:4/5");
    }
    if bpd.negotiate_hktan_version(sec_func).is_err() {
        return Err("selected TAN method does not support HKTAN:6/7");
    }
    if let Some(m) = tan_method
        && !m.allows_tan_medium()
    {
        return Err("selected TAN method does not accept TAN medium names");
    }
    Ok(())
}

async fn drive_step<T: ResumableJob>(
    dialog: &mut Dialog,
    initial_step: Step<T>,
    sca: &mut ScaContext<'_>,
) -> Result<DriveOutcome<T>, ErrorReport> {
    let mut step = initial_step;

    loop {
        match step {
            Step::Done(completed) => return Ok(DriveOutcome::Done(completed)),
            Step::NeedTan { challenge, resume } => {
                if challenge.decoupled {
                    if sca.non_interactive {
                        return Ok(DriveOutcome::ActionRequired(Box::new(
                            ActionRequiredReport::from_challenge(
                                &challenge,
                                "decoupled pushTAN approval required; rerun interactively without --non-interactive to poll until approved",
                            ),
                        )));
                    }

                    if challenge.auto_polling_allowed == Some(false) {
                        sca.prompt.write_notice(
                            "Bank disallows automatic decoupled polling (auto_polling_allowed=false).",
                        );
                        return Ok(DriveOutcome::ActionRequired(Box::new(
                            ActionRequiredReport::from_challenge(
                                &challenge,
                                "bank disallows automatic decoupled polling; approve in your banking app and continue manually",
                            ),
                        )));
                    }

                    let prompt_msg = challenge
                        .challenge_text
                        .as_deref()
                        .unwrap_or("Approve the pushTAN request in your banking app...");
                    match challenge.polls_remaining {
                        Some(rem) => sca.prompt.write_notice(&format!(
                            "[pushTAN] {prompt_msg} (polls remaining: {rem})"
                        )),
                        None => sca.prompt.write_notice(&format!("[pushTAN] {prompt_msg}")),
                    }

                    if let Some(not_before) = challenge.not_before {
                        sca.sleeper.sleep_until(not_before).await;
                    }

                    step = dialog
                        .poll(resume)
                        .await
                        .map_err(|e| ErrorReport::from_fints_error(&e))?;
                } else {
                    if let Some(ref rej) = challenge.rejected {
                        let attempts = rej
                            .attempts_left
                            .map_or_else(String::new, |n| format!(" (attempts left: {n})"));
                        sca.prompt.write_notice(&format!(
                            "[TAN rejected] {} {}{attempts}",
                            rej.code, rej.text
                        ));
                    }

                    if let Some(ref text) = challenge.challenge_text {
                        sca.prompt.write_notice(&format!("[TAN challenge] {text}"));
                    }

                    emit_hhduc_notice(&challenge, sca.prompt);

                    let tan = if let Some(raw_tan) = sca.env_tan.take() {
                        Tan::new(raw_tan.trim()).map_err(|e| ErrorReport::from_fints_error(&e))?
                    } else if sca.non_interactive {
                        return Ok(DriveOutcome::ActionRequired(Box::new(
                            ActionRequiredReport::from_challenge(
                                &challenge,
                                "manual TAN required; supply FINTS_TAN or rerun without --non-interactive",
                            ),
                        )));
                    } else {
                        sca.prompt
                            .read_tan("Enter TAN: ")
                            .map_err(|e| ErrorReport::simple("prompt_error", e.to_string()))?
                    };

                    step = dialog
                        .submit_tan(resume, &tan)
                        .await
                        .map_err(|e| ErrorReport::from_fints_error(&e))?;
                }
            }
            _ => {
                return Err(ErrorReport::simple(
                    "unsupported_step",
                    "rs-fints returned an unrecognized Step variant",
                ));
            }
        }
    }
}

fn emit_hhduc_notice(challenge: &rs_fints::TanChallenge, prompt: &mut dyn Prompt) {
    match &challenge.media {
        Some(TanMedia::Image { mime_type, data }) => {
            prompt.write_notice(&format!(
                "[HHD_UC media] Bank sent a visual matrix/photoTAN image ({mime_type}, {} bytes); graphical rendering is not available in plain terminal.",
                data.len()
            ));
        }
        Some(TanMedia::Flicker(code)) => {
            prompt.write_notice(&format!("[HHD_UC flicker] {code}"));
        }
        None => {
            if let Some(raw) = &challenge.raw_hhduc {
                prompt.write_notice(&format!(
                    "[HHD_UC raw] Bank sent {} bytes of undecoded HHD_UC challenge data.",
                    raw.len()
                ));
            }
        }
    }
}

async fn run_diagnose(
    cli: &CliArgs,
    diag_args: &DiagnoseArgs,
    client: &BankClient,
    creds: &Credentials,
    sca: &mut ScaContext<'_>,
) -> CliEnvelope<DiagnoseReport> {
    let initial = SessionState::new(cli.blz.clone(), creds.user_id.clone());
    let sync_completed = match synchronise(client, creds, &initial).await {
        Ok(c) => c,
        Err(err) => {
            let mut env = CliEnvelope::new("diagnose", OutputStatus::Error);
            env.error = Some(ErrorReport::from_fints_error(&err));
            return env;
        }
    };

    let mut state = sync_completed.value;
    let sync_notices: Vec<NoticeSummary> = sync_completed
        .notices
        .iter()
        .map(NoticeSummary::from)
        .collect();

    let bpd = match state.bpd() {
        Ok(b) => b,
        Err(err) => {
            let mut env = CliEnvelope::new("diagnose", OutputStatus::Error);
            env.error = Some(ErrorReport::from_fints_error(&err));
            return env;
        }
    };

    let selected_sf = select_tan_method(
        cli.tan_method.as_ref(),
        client.profile(),
        &state,
        bpd.as_ref(),
    );
    notice_direct_pin_only_override(cli.tan_method.as_ref(), client.profile(), sca.prompt);
    state.tan_method = Some(selected_sf.clone());
    if let Some(ref explicit_medium) = cli.tan_medium {
        state.tan_medium = Some(explicit_medium.clone());
    }

    let capabilities = bpd
        .as_ref()
        .map(|b| CapabilityMatrix::from_bpd(b, &state.allowed_security_functions));

    let mut report = DiagnoseReport {
        blz: cli.blz.as_str().to_owned(),
        endpoint_url: client.url().to_owned(),
        replay_mode: cli.replay.is_some(),
        sync_only: diag_args.sync_only,
        bank_name: bpd.as_ref().map(|b| b.bank_name.clone()),
        profile: ProfileReport::from_profile(client.profile()),
        session: SessionSummary::from_state(&state),
        capabilities,
        sync_notices,
        tan_media_discovery: None,
        dialog_open: None,
    };

    if diag_args.sync_only {
        report.tan_media_discovery = Some(TanMediaDiscoveryReport::skipped(
            "skipped because --sync-only was specified",
        ));
        report.dialog_open = Some(DialogOpenSummary::skipped(
            "skipped because --sync-only was specified",
        ));
        let mut env = CliEnvelope::new("diagnose", OutputStatus::Ok);
        env.data = Some(report);
        return env;
    }

    let tan_method_info = bpd.as_ref().and_then(|b| b.tan_method(&selected_sf));
    let mut non_fatal_tan_media_err: Option<ErrorReport> = None;

    match should_fetch_tan_media(bpd.as_ref(), &selected_sf, tan_method_info) {
        Ok(()) => match fetch_tan_media(client, creds, &state, &selected_sf).await {
            Ok(completed) => {
                let (media, next_state) = completed.value;
                state = next_state;
                if state.tan_medium.is_none() {
                    state.tan_medium = pick_tan_medium(&media, &selected_sf);
                }
                report.session = SessionSummary::from_state(&state);
                report.tan_media_discovery = Some(TanMediaDiscoveryReport::ok(&media));
            }
            Err(err) => {
                let err_report = ErrorReport::from_fints_error(&err);
                report.tan_media_discovery =
                    Some(TanMediaDiscoveryReport::error(err_report.clone()));
                if tan_method_info.is_some_and(TanMethod::needs_tan_medium)
                    && state.tan_medium.is_none()
                {
                    report.dialog_open = Some(DialogOpenSummary::skipped(
                        "skipped because required TAN media discovery failed",
                    ));
                    let mut env = CliEnvelope::new("diagnose", OutputStatus::Error);
                    env.data = Some(report);
                    env.error = Some(err_report);
                    return env;
                }
                non_fatal_tan_media_err = Some(err_report);
            }
        },
        Err(reason) => {
            report.tan_media_discovery = Some(TanMediaDiscoveryReport::skipped(reason));
        }
    }

    match open(client, creds, &state).await {
        Err(err) => {
            let err_report = ErrorReport::from_fints_error(&err);
            report.dialog_open = Some(DialogOpenSummary::error(err_report.clone()));
            let mut env = CliEnvelope::new("diagnose", OutputStatus::Error);
            env.data = Some(report);
            env.error = Some(err_report);
            env
        }
        Ok((mut dialog, step)) => match drive_step(&mut dialog, step, sca).await {
            Ok(DriveOutcome::Done(opened)) => {
                let end_res = dialog.end().await;
                report.session = SessionSummary::from_state(&opened.value.session_state);
                report.dialog_open = Some(DialogOpenSummary::ok(
                    &opened.value.accounts,
                    &opened.notices,
                ));

                if let Err(end_err) = end_res {
                    let err_report = ErrorReport::from_fints_error(&end_err);
                    let mut env = CliEnvelope::new("diagnose", OutputStatus::Partial);
                    env.data = Some(report);
                    env.error = Some(err_report);
                    return env;
                }

                if let Some(tm_err) = non_fatal_tan_media_err {
                    let mut env = CliEnvelope::new("diagnose", OutputStatus::Partial);
                    env.data = Some(report);
                    env.error = Some(tm_err);
                    return env;
                }

                let mut env = CliEnvelope::new("diagnose", OutputStatus::Ok);
                env.data = Some(report);
                env
            }
            Ok(DriveOutcome::ActionRequired(action)) => {
                let _ = dialog.end().await;
                report.dialog_open = Some(DialogOpenSummary::action_required());
                let mut env = CliEnvelope::new("diagnose", OutputStatus::ActionRequired);
                env.data = Some(report);
                env.action_required = Some(*action);
                env
            }
            Err(err_report) => {
                let _ = dialog.end().await;
                report.dialog_open = Some(DialogOpenSummary::error(err_report.clone()));
                let mut env = CliEnvelope::new("diagnose", OutputStatus::Error);
                env.data = Some(report);
                env.error = Some(err_report);
                env
            }
        },
    }
}

async fn open_ready_dialog(
    cli: &CliArgs,
    client: &BankClient,
    creds: &Credentials,
    sca: &mut ScaContext<'_>,
) -> OpenDialogOutcome {
    let initial = SessionState::new(cli.blz.clone(), creds.user_id.clone());
    let sync_completed = match synchronise(client, creds, &initial).await {
        Ok(c) => c,
        Err(err) => return OpenDialogOutcome::Error(ErrorReport::from_fints_error(&err)),
    };

    let mut state = sync_completed.value;
    let mut notices: Vec<NoticeSummary> = sync_completed
        .notices
        .iter()
        .map(NoticeSummary::from)
        .collect();

    let bpd = match state.bpd() {
        Ok(b) => b,
        Err(err) => return OpenDialogOutcome::Error(ErrorReport::from_fints_error(&err)),
    };

    let selected_sf = select_tan_method(
        cli.tan_method.as_ref(),
        client.profile(),
        &state,
        bpd.as_ref(),
    );
    notice_direct_pin_only_override(cli.tan_method.as_ref(), client.profile(), sca.prompt);
    state.tan_method = Some(selected_sf.clone());

    if let Some(ref explicit_medium) = cli.tan_medium {
        state.tan_medium = Some(explicit_medium.clone());
    } else {
        let tan_method_info = bpd.as_ref().and_then(|b| b.tan_method(&selected_sf));
        if should_fetch_tan_media(bpd.as_ref(), &selected_sf, tan_method_info).is_ok() {
            match fetch_tan_media(client, creds, &state, &selected_sf).await {
                Ok(completed) => {
                    let (media, next_state) = completed.value;
                    state = next_state;
                    state.tan_medium = pick_tan_medium(&media, &selected_sf);
                    notices.extend(completed.notices.iter().map(NoticeSummary::from));
                }
                Err(err) => {
                    if tan_method_info.is_some_and(TanMethod::needs_tan_medium) {
                        return OpenDialogOutcome::Error(ErrorReport::from_fints_error(&err));
                    }
                    sca.prompt.write_notice(&format!(
                        "Optional TAN media discovery skipped after error: {err}"
                    ));
                }
            }
        }
    }

    let (mut dialog, step) = match open(client, creds, &state).await {
        Ok(pair) => pair,
        Err(err) => return OpenDialogOutcome::Error(ErrorReport::from_fints_error(&err)),
    };

    match drive_step(&mut dialog, step, sca).await {
        Ok(DriveOutcome::Done(opened)) => {
            notices.extend(opened.notices.iter().map(NoticeSummary::from));
            OpenDialogOutcome::Opened {
                dialog: Box::new(dialog),
                notices,
            }
        }
        Ok(DriveOutcome::ActionRequired(action)) => {
            let _ = dialog.end().await;
            OpenDialogOutcome::ActionRequired(action)
        }
        Err(err) => {
            let _ = dialog.end().await;
            OpenDialogOutcome::Error(err)
        }
    }
}

async fn maybe_enrich_sepa_for_jobs(
    dialog: &mut Dialog,
    sca: &mut ScaContext<'_>,
) -> Result<Option<ActionRequiredReport>, ErrorReport> {
    let needs_sepa =
        dialog.accounts().is_empty() || dialog.accounts().iter().any(|a| a.iban.is_none());
    let supports_sepa = dialog
        .bpd()
        .is_some_and(|b| b.negotiate_version(OrderKind::SepaAccounts).is_ok());
    if !needs_sepa || !supports_sepa {
        return Ok(None);
    }

    let step = match dialog.fetch_sepa_accounts().await {
        Ok(s) => s,
        Err(err) => {
            if dialog.is_ended() || dialog.accounts().is_empty() {
                return Err(ErrorReport::from_fints_error(&err));
            }
            sca.prompt.write_notice(&format!(
                "SEPA account enrichment failed (continuing with UPD accounts): {err}"
            ));
            return Ok(None);
        }
    };

    match drive_step(dialog, step, sca).await {
        Ok(DriveOutcome::Done(_)) => Ok(None),
        Ok(DriveOutcome::ActionRequired(action)) => Ok(Some(*action)),
        Err(err) => {
            if dialog.is_ended() || dialog.accounts().is_empty() {
                return Err(err);
            }
            sca.prompt.write_notice(&format!(
                "SEPA account enrichment failed (continuing with UPD accounts): {}",
                err.message
            ));
            Ok(None)
        }
    }
}

async fn run_accounts(
    cli: &CliArgs,
    client: &BankClient,
    creds: &Credentials,
    sca: &mut ScaContext<'_>,
) -> CliEnvelope<AccountsReport> {
    let (mut dialog, mut notices) = match open_ready_dialog(cli, client, creds, sca).await {
        OpenDialogOutcome::Opened { dialog, notices } => (*dialog, notices),
        OpenDialogOutcome::ActionRequired(action) => {
            let mut env = CliEnvelope::new("accounts", OutputStatus::ActionRequired);
            env.action_required = Some(*action);
            return env;
        }
        OpenDialogOutcome::Error(err) => {
            let mut env = CliEnvelope::new("accounts", OutputStatus::Error);
            env.error = Some(err);
            return env;
        }
    };

    let mut sepa_enriched = false;
    let mut sepa_error: Option<ErrorReport> = None;

    let supports_sepa = dialog
        .bpd()
        .is_some_and(|b| b.negotiate_version(OrderKind::SepaAccounts).is_ok());

    if supports_sepa {
        match dialog.fetch_sepa_accounts().await {
            Ok(step) => match drive_step(&mut dialog, step, sca).await {
                Ok(DriveOutcome::Done(completed)) => {
                    sepa_enriched = true;
                    notices.extend(completed.notices.iter().map(NoticeSummary::from));
                }
                Ok(DriveOutcome::ActionRequired(action)) => {
                    let accounts: Vec<AccountSummary> =
                        dialog.accounts().iter().map(AccountSummary::from).collect();
                    let _ = dialog.end().await;
                    let mut env = CliEnvelope::new("accounts", OutputStatus::ActionRequired);
                    env.data = Some(AccountsReport {
                        blz: cli.blz.as_str().to_owned(),
                        sepa_enriched: false,
                        accounts,
                        notices,
                        sepa_error: None,
                    });
                    env.action_required = Some(*action);
                    return env;
                }
                Err(err) => {
                    sepa_error = Some(err);
                }
            },
            Err(err) => {
                sepa_error = Some(ErrorReport::from_fints_error(&err));
            }
        }
    }

    let accounts: Vec<AccountSummary> =
        dialog.accounts().iter().map(AccountSummary::from).collect();
    let end_res = dialog.end().await;

    let status = if let Some(ref err) = sepa_error {
        if accounts.is_empty() {
            let mut env = CliEnvelope::new("accounts", OutputStatus::Error);
            env.data = Some(AccountsReport {
                blz: cli.blz.as_str().to_owned(),
                sepa_enriched,
                accounts,
                notices,
                sepa_error: Some(err.clone()),
            });
            env.error = Some(err.clone());
            return env;
        }
        OutputStatus::Partial
    } else if end_res.is_err() {
        OutputStatus::Partial
    } else {
        OutputStatus::Ok
    };

    let mut env = CliEnvelope::new("accounts", status);
    env.error = sepa_error
        .clone()
        .or_else(|| end_res.err().map(|e| ErrorReport::from_fints_error(&e)));
    env.data = Some(AccountsReport {
        blz: cli.blz.as_str().to_owned(),
        sepa_enriched,
        accounts,
        notices,
        sepa_error,
    });
    env
}

async fn run_balance(
    cli: &CliArgs,
    bal_args: &BalanceArgs,
    client: &BankClient,
    creds: &Credentials,
    sca: &mut ScaContext<'_>,
) -> CliEnvelope<BalanceReport> {
    let (mut dialog, _open_notices) = match open_ready_dialog(cli, client, creds, sca).await {
        OpenDialogOutcome::Opened { dialog, notices } => (*dialog, notices),
        OpenDialogOutcome::ActionRequired(action) => {
            let mut env = CliEnvelope::new("balance", OutputStatus::ActionRequired);
            env.action_required = Some(*action);
            return env;
        }
        OpenDialogOutcome::Error(err) => {
            let mut env = CliEnvelope::new("balance", OutputStatus::Error);
            env.error = Some(err);
            return env;
        }
    };

    match maybe_enrich_sepa_for_jobs(&mut dialog, sca).await {
        Ok(None) => {}
        Ok(Some(action)) => {
            let _ = dialog.end().await;
            let mut env = CliEnvelope::new("balance", OutputStatus::ActionRequired);
            env.action_required = Some(action);
            return env;
        }
        Err(err) => {
            let _ = dialog.end().await;
            let mut env = CliEnvelope::new("balance", OutputStatus::Error);
            env.error = Some(err);
            return env;
        }
    }

    let targets = match select_target_accounts(
        dialog.accounts(),
        bal_args.account.as_deref(),
        |a| a.capabilities.balance,
        "balance",
    ) {
        Ok(list) => list,
        Err(err) => {
            let _ = dialog.end().await;
            let mut env = CliEnvelope::new("balance", OutputStatus::Error);
            env.error = Some(err);
            return env;
        }
    };

    let mut results = Vec::with_capacity(targets.len());

    for acct in &targets {
        let label = format_account_label(acct);
        if dialog.is_ended() {
            results.push(AccountBalanceItem {
                account_label: label,
                iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                account_number: acct.account_number.clone(),
                subaccount: acct.subaccount.clone(),
                product_name: acct.product_name.clone(),
                balance: None,
                notices: Vec::new(),
                error: Some(ErrorReport::simple(
                    "dialog_ended",
                    "bank ended the FinTS dialog on a previous account order",
                )),
            });
            continue;
        }

        match dialog.balance(acct).await {
            Ok(step) => match drive_step(&mut dialog, step, sca).await {
                Ok(DriveOutcome::Done(completed)) => {
                    results.push(AccountBalanceItem {
                        account_label: label,
                        iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                        account_number: acct.account_number.clone(),
                        subaccount: acct.subaccount.clone(),
                        product_name: acct.product_name.clone(),
                        balance: Some(completed.value),
                        notices: completed.notices.iter().map(NoticeSummary::from).collect(),
                        error: None,
                    });
                }
                Ok(DriveOutcome::ActionRequired(action)) => {
                    let _ = dialog.end().await;
                    let mut env = CliEnvelope::new("balance", OutputStatus::ActionRequired);
                    env.data = Some(BalanceReport {
                        blz: cli.blz.as_str().to_owned(),
                        results,
                    });
                    env.action_required = Some(*action);
                    return env;
                }
                Err(err) => {
                    results.push(AccountBalanceItem {
                        account_label: label,
                        iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                        account_number: acct.account_number.clone(),
                        subaccount: acct.subaccount.clone(),
                        product_name: acct.product_name.clone(),
                        balance: None,
                        notices: Vec::new(),
                        error: Some(err),
                    });
                }
            },
            Err(err) => {
                results.push(AccountBalanceItem {
                    account_label: label,
                    iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                    account_number: acct.account_number.clone(),
                    subaccount: acct.subaccount.clone(),
                    product_name: acct.product_name.clone(),
                    balance: None,
                    notices: Vec::new(),
                    error: Some(ErrorReport::from_fints_error(&err)),
                });
            }
        }
    }

    let _ = dialog.end().await;

    let succeeded = results.iter().filter(|r| r.balance.is_some()).count();
    let failed = results.iter().filter(|r| r.error.is_some()).count();

    let (status, top_error) = if failed == 0 {
        (OutputStatus::Ok, None)
    } else if succeeded > 0 {
        (
            OutputStatus::Partial,
            Some(ErrorReport::simple(
                "partial_failure",
                format!(
                    "{failed} of {} account balance queries failed",
                    results.len()
                ),
            )),
        )
    } else {
        let first_err = results
            .iter()
            .find_map(|r| r.error.clone())
            .unwrap_or_else(|| ErrorReport::simple("balance_error", "all balance queries failed"));
        (OutputStatus::Error, Some(first_err))
    };

    let mut env = CliEnvelope::new("balance", status);
    env.data = Some(BalanceReport {
        blz: cli.blz.as_str().to_owned(),
        results,
    });
    env.error = top_error;
    env
}

async fn run_fetch(
    cli: &CliArgs,
    fetch_args: &FetchArgs,
    client: &BankClient,
    creds: &Credentials,
    sca: &mut ScaContext<'_>,
) -> CliEnvelope<FetchReport> {
    let (mut dialog, _open_notices) = match open_ready_dialog(cli, client, creds, sca).await {
        OpenDialogOutcome::Opened { dialog, notices } => (*dialog, notices),
        OpenDialogOutcome::ActionRequired(action) => {
            let mut env = CliEnvelope::new("fetch", OutputStatus::ActionRequired);
            env.action_required = Some(*action);
            return env;
        }
        OpenDialogOutcome::Error(err) => {
            let mut env = CliEnvelope::new("fetch", OutputStatus::Error);
            env.error = Some(err);
            return env;
        }
    };

    match maybe_enrich_sepa_for_jobs(&mut dialog, sca).await {
        Ok(None) => {}
        Ok(Some(action)) => {
            let _ = dialog.end().await;
            let mut env = CliEnvelope::new("fetch", OutputStatus::ActionRequired);
            env.action_required = Some(action);
            return env;
        }
        Err(err) => {
            let _ = dialog.end().await;
            let mut env = CliEnvelope::new("fetch", OutputStatus::Error);
            env.error = Some(err);
            return env;
        }
    }

    let capability_check = |a: &Account| match fetch_args.format {
        FormatPreference::Auto => a.capabilities.camt || a.capabilities.mt940,
        FormatPreference::Camt => a.capabilities.camt,
        FormatPreference::Mt940 => a.capabilities.mt940,
    };

    let targets = match select_target_accounts(
        dialog.accounts(),
        fetch_args.account.as_deref(),
        capability_check,
        "transaction fetch",
    ) {
        Ok(list) => list,
        Err(err) => {
            let _ = dialog.end().await;
            let mut env = CliEnvelope::new("fetch", OutputStatus::Error);
            env.error = Some(err);
            return env;
        }
    };

    let fetch_opts = FetchOptions {
        max_pages: fetch_args.max_pages,
        max_entries: fetch_args.max_entries,
        prefer_format: fetch_args.format.to_statement_format(),
    };

    let mut results = Vec::with_capacity(targets.len());

    for acct in &targets {
        let label = format_account_label(acct);
        if dialog.is_ended() {
            results.push(AccountFetchItem {
                account_label: label,
                iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                account_number: acct.account_number.clone(),
                subaccount: acct.subaccount.clone(),
                completeness: None,
                transaction_count: 0,
                raw_document_count: 0,
                transactions: Vec::new(),
                raw_documents: None,
                notices: Vec::new(),
                error: Some(ErrorReport::simple(
                    "dialog_ended",
                    "bank ended the FinTS dialog on a previous account order",
                )),
            });
            continue;
        }

        match dialog
            .transactions(acct, fetch_args.date_range, fetch_opts.clone())
            .await
        {
            Ok(step) => match drive_step(&mut dialog, step, sca).await {
                Ok(DriveOutcome::Done(completed)) => {
                    let stmt = completed.value;
                    let raw_documents = if fetch_args.include_raw {
                        Some(
                            stmt.raw_documents
                                .iter()
                                .map(RawDocumentBase64::from)
                                .collect(),
                        )
                    } else {
                        None
                    };
                    results.push(AccountFetchItem {
                        account_label: label,
                        iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                        account_number: acct.account_number.clone(),
                        subaccount: acct.subaccount.clone(),
                        completeness: Some(stmt.completeness),
                        transaction_count: stmt.transactions.len(),
                        raw_document_count: stmt.raw_documents.len(),
                        transactions: stmt.transactions,
                        raw_documents,
                        notices: completed.notices.iter().map(NoticeSummary::from).collect(),
                        error: None,
                    });
                }
                Ok(DriveOutcome::ActionRequired(action)) => {
                    let _ = dialog.end().await;
                    let mut env = CliEnvelope::new("fetch", OutputStatus::ActionRequired);
                    env.data = Some(FetchReport {
                        blz: cli.blz.as_str().to_owned(),
                        date_range: DateRangeSummary::from(fetch_args.date_range),
                        results,
                    });
                    env.action_required = Some(*action);
                    return env;
                }
                Err(err) => {
                    results.push(AccountFetchItem {
                        account_label: label,
                        iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                        account_number: acct.account_number.clone(),
                        subaccount: acct.subaccount.clone(),
                        completeness: None,
                        transaction_count: 0,
                        raw_document_count: 0,
                        transactions: Vec::new(),
                        raw_documents: None,
                        notices: Vec::new(),
                        error: Some(err),
                    });
                }
            },
            Err(err) => {
                results.push(AccountFetchItem {
                    account_label: label,
                    iban: acct.iban.as_ref().map(|i| i.as_str().to_owned()),
                    account_number: acct.account_number.clone(),
                    subaccount: acct.subaccount.clone(),
                    completeness: None,
                    transaction_count: 0,
                    raw_document_count: 0,
                    transactions: Vec::new(),
                    raw_documents: None,
                    notices: Vec::new(),
                    error: Some(ErrorReport::from_fints_error(&err)),
                });
            }
        }
    }

    let _ = dialog.end().await;

    let succeeded = results.iter().filter(|r| r.error.is_none()).count();
    let failed = results.iter().filter(|r| r.error.is_some()).count();
    let has_partial_completeness = results.iter().any(|r| {
        matches!(
            r.completeness,
            Some(FetchCompleteness::PartialFailure { .. })
        )
    });

    let (status, top_error) = if failed == 0 && !has_partial_completeness {
        (OutputStatus::Ok, None)
    } else if succeeded > 0 {
        let msg = if failed > 0 {
            format!("{failed} of {} account fetches failed", results.len())
        } else {
            "one or more accounts completed with PartialFailure during pagination".to_owned()
        };
        (
            OutputStatus::Partial,
            Some(ErrorReport::simple("partial_failure", msg)),
        )
    } else {
        let first_err = results
            .iter()
            .find_map(|r| r.error.clone())
            .unwrap_or_else(|| {
                ErrorReport::simple("fetch_error", "all transaction fetches failed")
            });
        (OutputStatus::Error, Some(first_err))
    };

    let mut env = CliEnvelope::new("fetch", status);
    env.data = Some(FetchReport {
        blz: cli.blz.as_str().to_owned(),
        date_range: DateRangeSummary::from(fetch_args.date_range),
        results,
    });
    env.error = top_error;
    env
}

fn select_target_accounts<P>(
    accounts: &[Account],
    filter: Option<&str>,
    is_capable: P,
    operation: &str,
) -> Result<Vec<Account>, ErrorReport>
where
    P: Fn(&Account) -> bool,
{
    if let Some(raw_filter) = filter {
        let matched: Vec<Account> = accounts
            .iter()
            .filter(|a| account_matches_filter(a, raw_filter))
            .cloned()
            .collect();
        if matched.is_empty() {
            return Err(ErrorReport::simple(
                "account_not_found",
                format!("no discovered account matched --account '{raw_filter}'"),
            ));
        }
        return Ok(matched);
    }

    let capable: Vec<Account> = accounts.iter().filter(|a| is_capable(a)).cloned().collect();
    if capable.is_empty() {
        return Err(ErrorReport::simple(
            "no_capable_accounts",
            format!("no discovered accounts support {operation}"),
        ));
    }
    Ok(capable)
}

fn account_matches_filter(acct: &Account, raw_filter: &str) -> bool {
    let norm: String = raw_filter
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if norm.is_empty() {
        return false;
    }

    let label = format_account_label(acct).to_ascii_uppercase();
    if label == norm {
        return true;
    }

    let (base_query, sub_query) = match norm.split_once(':') {
        Some((b, s)) if !s.is_empty() => (b, Some(s)),
        _ => (norm.as_str(), None),
    };

    if let Some(sub_q) = sub_query {
        let acct_sub = acct.subaccount.as_deref().map(str::to_ascii_uppercase);
        if acct_sub.as_deref() != Some(sub_q) {
            return false;
        }
    }

    if let Some(iban) = &acct.iban
        && iban.as_str().eq_ignore_ascii_case(base_query)
    {
        return true;
    }

    if let Some(num) = &acct.account_number {
        let norm_num = strip_leading_zeros(num);
        let norm_query = strip_leading_zeros(base_query);
        if norm_num.eq_ignore_ascii_case(norm_query) {
            return true;
        }
        if let Some(blz) = &acct.blz {
            let blz_num = format!("{}/{}", blz.as_str(), norm_num);
            if let Some((q_blz, q_num)) = base_query.split_once('/')
                && format!("{q_blz}/{}", strip_leading_zeros(q_num)).eq_ignore_ascii_case(&blz_num)
            {
                return true;
            }
        }
    }

    false
}

fn strip_leading_zeros(raw: &str) -> &str {
    let trimmed = raw.trim();
    let stripped = trimmed.trim_start_matches('0');
    if stripped.is_empty() && !trimmed.is_empty() {
        "0"
    } else {
        stripped
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use rs_fints::{
        AccountCapabilities, AccountKey, Blz, Iban, ProductId, ProductVersion, TanChallenge,
        TaskReference, UserId,
    };

    use super::*;
    use crate::io::IoError;

    struct StubPrompt {
        pin_err: Option<String>,
        notices: Vec<String>,
    }

    impl StubPrompt {
        fn failing_pin(msg: &str) -> Self {
            Self {
                pin_err: Some(msg.to_owned()),
                notices: Vec::new(),
            }
        }

        fn recording() -> Self {
            Self {
                pin_err: None,
                notices: Vec::new(),
            }
        }
    }

    impl Prompt for StubPrompt {
        fn read_pin(&mut self, _prompt: &str) -> Result<Pin, IoError> {
            if let Some(msg) = &self.pin_err {
                return Err(IoError::EchoDisableFailed(msg.clone()));
            }
            Pin::new("12345").map_err(|e| IoError::InvalidSecret(e.to_string()))
        }

        fn read_tan(&mut self, _prompt: &str) -> Result<Tan, IoError> {
            Tan::new("123456").map_err(|e| IoError::InvalidSecret(e.to_string()))
        }

        fn write_notice(&mut self, message: &str) {
            self.notices.push(message.to_owned());
        }
    }

    fn dummy_cli_args() -> CliArgs {
        CliArgs {
            blz: Blz::new("12030000").unwrap(),
            url: None,
            directory: None,
            user: UserId::new("alice").unwrap(),
            customer_id: None,
            product_id: ProductId::new("TESTPROD01").unwrap(),
            product_version: ProductVersion::new("0.1").unwrap(),
            tan_method: None,
            tan_medium: None,
            profile: ProfilePreset::Default,
            replay: None,
            trace_out: None,
            json: false,
            non_interactive: false,
            command: Command::Accounts,
        }
    }

    fn make_bpd(wire: &str) -> Bpd {
        let segs = rs_fints::wire::tokenize(wire.as_bytes()).unwrap();
        Bpd::from_segments(&segs).unwrap().unwrap()
    }

    fn make_account(
        blz: Option<&str>,
        num: Option<&str>,
        sub: Option<&str>,
        iban: Option<&str>,
        caps: AccountCapabilities,
    ) -> Account {
        let blz_val = blz.map(|b| Blz::new(b).unwrap());
        let iban_val = iban.map(|i| Iban::new(i).unwrap());
        let key = if let (Some(b), Some(n)) = (&blz_val, num) {
            AccountKey::national(b.clone(), n, sub.map(str::to_owned)).unwrap()
        } else if let Some(i) = &iban_val {
            AccountKey::iban(i.clone(), sub.map(str::to_owned))
        } else {
            AccountKey::national(Blz::new("12030000").unwrap(), "1", None).unwrap()
        };
        Account {
            key,
            iban: iban_val,
            bic: None,
            blz: blz_val,
            account_number: num.map(str::to_owned),
            subaccount: sub.map(str::to_owned),
            currency: None,
            owner_name: None,
            product_name: None,
            capabilities: caps,
        }
    }

    #[test]
    fn rendered_envelope_set_trace_written_and_set_error_if_ok_cover_all_variants() {
        let mut variants = vec![
            RenderedEnvelope::Diagnose(Box::new(CliEnvelope::new("diagnose", OutputStatus::Ok))),
            RenderedEnvelope::Accounts(CliEnvelope::new("accounts", OutputStatus::Ok)),
            RenderedEnvelope::Balance(CliEnvelope::new("balance", OutputStatus::Ok)),
            RenderedEnvelope::Fetch(CliEnvelope::new("fetch", OutputStatus::Ok)),
            RenderedEnvelope::BareError(CliEnvelope::new("cli", OutputStatus::Ok)),
        ];

        for env in &mut variants {
            env.set_trace_written("/tmp/masked.json".to_owned());
            env.set_error_if_ok(ErrorReport::simple("first_err", "first"));
            assert_eq!(env.status(), OutputStatus::Error);
            // Calling set_error_if_ok on non-Ok status must not overwrite the existing error.
            env.set_error_if_ok(ErrorReport::simple("second_err", "second"));

            let text = env.render(false);
            assert!(!text.is_empty());

            let rendered = env.render(true);
            let parsed: CliEnvelope<serde_json::Value> = serde_json::from_str(&rendered).unwrap();
            assert_eq!(parsed.status, OutputStatus::Error);
            assert_eq!(parsed.trace_written.as_deref(), Some("/tmp/masked.json"));
            assert_eq!(parsed.error.unwrap().kind, "first_err");
        }
    }

    #[test]
    fn resolve_endpoint_url_rejects_missing_url_and_unreadable_directory() {
        let mut cli = dummy_cli_args();

        let err_missing = resolve_endpoint_url(&cli).unwrap_err();
        assert_eq!(err_missing.kind, "invalid_config");

        cli.directory = Some(PathBuf::from("/nonexistent-path-for-rs-fints-test/dir.csv"));
        let err_dir = resolve_endpoint_url(&cli).unwrap_err();
        assert_eq!(err_dir.kind, "directory_error");
        assert!(err_dir.message.contains("failed to open bank directory"));
    }

    #[test]
    fn resolve_base_transport_rejects_unreadable_replay_and_builds_default_http() {
        let mut cli = dummy_cli_args();
        cli.replay = Some(PathBuf::from(
            "/nonexistent-path-for-rs-fints-test/replay.json",
        ));

        let err = resolve_base_transport(&cli, None)
            .err()
            .expect("missing replay file must fail");
        assert_eq!(err.kind, "replay_error");
        assert!(err.message.contains("failed to read replay trace"));

        #[cfg(feature = "http")]
        {
            cli.replay = None;
            let resolved = resolve_base_transport(&cli, None)
                .expect("default HttpTransport::new() should succeed");
            assert!(resolved.replay.is_none());
        }
    }

    #[test]
    fn resolve_pin_surfaces_prompt_error() {
        let cli = dummy_cli_args();
        let mut prompt = StubPrompt::failing_pin("stty unavailable");

        let err = resolve_pin(&cli, &|_| None, &mut prompt).unwrap_err();
        assert_eq!(err.kind, "prompt_error");
        assert!(err.message.contains("stty unavailable"));
    }

    #[test]
    fn select_tan_method_falls_back_to_pin_only_when_no_supported_3920_method_exists() {
        let blz = Blz::new("12030000").unwrap();
        let user = UserId::new("alice").unwrap();
        let mut state = SessionState::new(blz, user);
        state.allowed_security_functions = vec![SecurityFunction::new("921").unwrap()];
        let profile = rs_fints::banks::default_profile();

        // Missing BPD -> PIN-only 999 fallback.
        assert_eq!(
            select_tan_method(None, &profile, &state, None),
            SecurityFunction::pin_only()
        );

        // BPD without HITANS for 921 -> PIN-only 999 fallback.
        let bpd_no_hitans =
            make_bpd("HIBPA:4:3+42+280:12030000+Test Bank+10+1:2+220:300+1000+60+600'");
        assert_eq!(
            select_tan_method(None, &profile, &state, Some(&bpd_no_hitans)),
            SecurityFunction::pin_only()
        );
    }

    #[test]
    fn pick_tan_medium_follows_all_four_priority_tiers_and_handles_empty() {
        let sf921 = SecurityFunction::new("921").unwrap();
        let sf922 = SecurityFunction::new("922").unwrap();

        let mk = |name: &str, status: Option<u8>, sf: Option<&SecurityFunction>| TanMedium {
            name: name.to_owned(),
            class: Some("M".to_owned()),
            status,
            security_function: sf.cloned(),
            valid_from: None,
            valid_to: None,
            mobile_masked: None,
        };

        // Empty -> None
        assert_eq!(pick_tan_medium(&[], &sf921), None);

        // Tier 1: active medium matching chosen sec_func beats active non-matching & inactive matching
        let tier1 = vec![
            mk("ActiveOther", Some(1), Some(&sf922)),
            mk("InactiveMatch", Some(2), Some(&sf921)),
            mk("ActiveMatch", Some(1), Some(&sf921)),
        ];
        assert_eq!(
            pick_tan_medium(&tier1, &sf921).as_deref(),
            Some("ActiveMatch")
        );

        // Tier 2: any active medium beats inactive matching
        let tier2 = vec![
            mk("InactiveMatch", Some(2), Some(&sf921)),
            mk("ActiveOther", Some(1), Some(&sf922)),
        ];
        assert_eq!(
            pick_tan_medium(&tier2, &sf921).as_deref(),
            Some("ActiveOther")
        );

        // Tier 3: any medium matching chosen sec_func beats earlier unmatched inactive medium
        let tier3 = vec![
            mk("FirstInactive", Some(2), Some(&sf922)),
            mk("InactiveMatch", Some(0), Some(&sf921)),
        ];
        assert_eq!(
            pick_tan_medium(&tier3, &sf921).as_deref(),
            Some("InactiveMatch")
        );

        // Tier 4: first discovered medium fallback
        let tier4 = vec![
            mk("FirstFallback", Some(2), Some(&sf922)),
            mk("SecondFallback", Some(2), None),
        ];
        assert_eq!(
            pick_tan_medium(&tier4, &sf921).as_deref(),
            Some("FirstFallback")
        );
    }

    #[test]
    fn should_fetch_tan_media_checks_pin_only_bpd_hitabs_hktan_and_allows_medium() {
        let sf999 = SecurityFunction::pin_only();
        let sf921 = SecurityFunction::new("921").unwrap();

        assert_eq!(
            should_fetch_tan_media(None, &sf999, None),
            Err("PIN-only security function 999 does not use TAN media")
        );

        // Missing BPD
        assert_eq!(
            should_fetch_tan_media(None, &sf921, None),
            Err("bank parameter data (BPD) unavailable")
        );

        // BPD without HITABS:4/5
        let bpd_no_hitabs =
            make_bpd("HIBPA:4:3+42+280:12030000+Test Bank+10+1:2+220:300+1000+60+600'");
        assert_eq!(
            should_fetch_tan_media(Some(&bpd_no_hitabs), &sf921, None),
            Err("bank BPD does not advertise HITABS:4/5")
        );

        // BPD with HITABS:5 but without HITANS:6/7 for selected sec_func
        let bpd_no_hktan = make_bpd(concat!(
            "HIBPA:4:3+42+280:12030000+Test Bank+10+1:2+220:300+1000+60+600'",
            "HITABS:5:5+1+1+0'"
        ));
        assert_eq!(
            should_fetch_tan_media(Some(&bpd_no_hktan), &sf921, None),
            Err("selected TAN method does not support HKTAN:6/7")
        );

        // BPD with HITABS:5 and HITANS:6 for 921, with tan_medium_req == 0 -> rejected
        let bpd_with_hitans6 = make_bpd(concat!(
            "HIBPA:4:3+42+280:12030000+Test Bank+10+1:2+220:300+1000+60+600'",
            "HITABS:5:5+1+1+0'",
            "HITANS:6:6+1+1+0+N:N:0:921:2:pushTAN:Decoupled:1.0:App:6:1:TAN:6:N:0:J:N:N:N:N:00:0:N:1'"
        ));
        let method_no_med = bpd_with_hitans6.tan_method(&sf921).unwrap();
        assert_eq!(
            should_fetch_tan_media(Some(&bpd_with_hitans6), &sf921, Some(method_no_med)),
            Err("selected TAN method does not accept TAN medium names")
        );

        // Passing None for tan_method (or a method allowing media) succeeds
        assert_eq!(
            should_fetch_tan_media(Some(&bpd_with_hitans6), &sf921, None),
            Ok(())
        );
    }

    #[test]
    fn emit_hhduc_notice_reports_raw_undecoded_bytes() {
        let mut prompt = StubPrompt::recording();
        let challenge = TanChallenge {
            task_reference: TaskReference::new("TASK-RAW").unwrap(),
            challenge_text: None,
            challenge_markup: false,
            media: None,
            raw_hhduc: Some(vec![0x01, 0x02, 0x03, 0x04, 0x05]),
            decoupled: false,
            not_before: None,
            auto_polling_allowed: None,
            valid_until: None,
            polls_remaining: None,
            rejected: None,
        };

        emit_hhduc_notice(&challenge, &mut prompt);
        assert_eq!(
            prompt.notices,
            vec!["[HHD_UC raw] Bank sent 5 bytes of undecoded HHD_UC challenge data."]
        );
    }

    #[test]
    fn select_target_accounts_returns_no_capable_accounts_when_none_match_capability() {
        let acct = make_account(
            Some("12030000"),
            Some("0012345678"),
            None,
            Some("DE89370400440532013000"),
            AccountCapabilities::default(),
        );

        let err = select_target_accounts(&[acct], None, |a| a.capabilities.balance, "balance")
            .unwrap_err();
        assert_eq!(err.kind, "no_capable_accounts");
        assert!(err.message.contains("balance"));
    }

    #[test]
    fn account_matches_filter_and_strip_leading_zeros_handle_edge_cases() {
        let acct = make_account(
            Some("12030000"),
            Some("0012345678"),
            Some("00"),
            Some("DE89370400440532013000"),
            AccountCapabilities::default(),
        );

        // Empty / whitespace filter
        assert!(!account_matches_filter(&acct, ""));
        assert!(!account_matches_filter(&acct, "   "));

        // Exact IBAN (with spaces & lowercase)
        assert!(account_matches_filter(&acct, "de89 3704 0044 0532 0130 00"));

        // Subaccount match and mismatch
        assert!(account_matches_filter(&acct, "DE89370400440532013000:00"));
        assert!(account_matches_filter(&acct, "12345678:00"));
        assert!(!account_matches_filter(&acct, "DE89370400440532013000:01"));
        assert!(!account_matches_filter(&acct, "12345678:99"));

        // BLZ/account with leading zeros in either side
        assert!(account_matches_filter(&acct, "12030000/12345678"));
        assert!(account_matches_filter(&acct, "12030000/000012345678"));
        assert!(account_matches_filter(&acct, "12030000/12345678:00"));
        assert!(!account_matches_filter(&acct, "50010517/12345678"));

        // strip_leading_zeros("000") preserves single "0"
        assert_eq!(strip_leading_zeros("000"), "0");
        assert_eq!(strip_leading_zeros(" 000 "), "0");
        assert_eq!(strip_leading_zeros("00123"), "123");
        assert_eq!(strip_leading_zeros(""), "");
    }
}
