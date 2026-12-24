//! Thin binary entrypoint for `fints-diagnose`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

use std::io::{self, Write};
use std::process::ExitCode;

use fints_diagnose::{TerminalPrompt, TokioSleeper, run_with_env};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut prompt = TerminalPrompt::new();
    let sleeper = TokioSleeper;

    let result = run_with_env(
        &args,
        |key| std::env::var(key).ok(),
        None,
        &mut prompt,
        &sleeper,
    )
    .await;

    let mut stdout = io::stdout().lock();
    let _ = stdout.write_all(result.stdout.as_bytes());
    let _ = stdout.flush();

    result.exit_code.to_process_exit_code()
}
