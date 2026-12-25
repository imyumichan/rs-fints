//! Internal workspace maintenance tasks for `rs-fints`.
//!
//! Run from the workspace root via the `.cargo/config.toml` alias:
//! `cargo xtask update-docs`

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::error::Error;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use rs_fints::banks::BUILTIN_PROFILES;

#[path = "../../../tests/support/profiles_table.rs"]
mod profiles_table;

const HELP_START_MARKER: &str = "<!-- BEGIN GENERATED HELP -->\n```text\n";
const HELP_END_MARKER: &str = "\n```\n<!-- END GENERATED HELP -->";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Task {
    UpdateDocs,
    Help,
}

fn usage() -> &'static str {
    concat!(
        "Usage: cargo xtask <TASK>\n",
        "\n",
        "Tasks:\n",
        "  update-docs   Refresh generated sections in docs/troubleshooting.md and crates/diagnose/README.md\n",
        "  help          Show this help message",
    )
}

fn parse_task<I, S>(args: I) -> Result<Task, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    let Some(cmd) = iter.next() else {
        return Err("missing task name".to_owned());
    };
    if let Some(extra) = iter.next() {
        return Err(format!("unexpected extra argument '{}'", extra.as_ref()));
    }

    match cmd.as_ref() {
        "update-docs" => Ok(Task::UpdateDocs),
        "help" | "-h" | "--help" => Ok(Task::Help),
        other => Err(format!("unknown task '{other}'")),
    }
}

fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| io::Error::other("failed to locate workspace root").into())
}

fn restore_line_endings(original: &str, updated_lf: String) -> String {
    if original.contains("\r\n") {
        updated_lf.replace('\n', "\r\n")
    } else {
        updated_lf
    }
}

fn render_updated_profiles_doc(original: &str) -> Result<String, Box<dyn Error>> {
    let normalized = original.replace("\r\n", "\n");
    let (before, _, after) =
        profiles_table::split_profiles_block(&normalized).map_err(io::Error::other)?;
    let table = profiles_table::render_profiles_table(BUILTIN_PROFILES);
    let updated = format!(
        "{before}{}{table}{}{after}",
        profiles_table::PROFILES_START_MARKER,
        profiles_table::PROFILES_END_MARKER
    );
    Ok(restore_line_endings(original, updated))
}

fn render_updated_diagnose_readme(original: &str, help: &str) -> Result<String, Box<dyn Error>> {
    let normalized = original.replace("\r\n", "\n");

    if normalized.matches(HELP_START_MARKER).count() != 1
        || normalized.matches(HELP_END_MARKER).count() != 1
    {
        return Err(io::Error::other(
            "crates/diagnose/README.md must have exactly one generated help block",
        )
        .into());
    }
    let (before, remainder) = normalized
        .split_once(HELP_START_MARKER)
        .ok_or_else(|| io::Error::other("generated help start marker missing"))?;
    let (_, after) = remainder
        .split_once(HELP_END_MARKER)
        .ok_or_else(|| io::Error::other("generated help end marker missing or out of order"))?;

    let updated = format!(
        "{before}{HELP_START_MARKER}{}{HELP_END_MARKER}{after}",
        help.replace("\r\n", "\n").trim_end_matches('\n')
    );
    Ok(restore_line_endings(original, updated))
}

fn prepare_file_update(
    path: &Path,
    render: impl FnOnce(&str) -> Result<String, Box<dyn Error>>,
) -> Result<Option<String>, Box<dyn Error>> {
    let original = fs::read_to_string(path)?;
    let updated = render(&original)?;
    Ok((updated != original).then_some(updated))
}

fn run_update_docs(root: &Path) -> Result<(), Box<dyn Error>> {
    let troubleshooting = root.join("docs/troubleshooting.md");
    let diagnose_readme = root.join("crates/diagnose/README.md");
    let help = fints_diagnose::usage_text();

    // Read and render all targets before writing so a marker error never leaves partial updates.
    let pending = [
        (
            "docs/troubleshooting.md",
            troubleshooting.as_path(),
            prepare_file_update(&troubleshooting, render_updated_profiles_doc)?,
        ),
        (
            "crates/diagnose/README.md",
            diagnose_readme.as_path(),
            prepare_file_update(&diagnose_readme, |orig| {
                render_updated_diagnose_readme(orig, &help)
            })?,
        ),
    ];

    for (rel_path, path, updated) in pending {
        if let Some(content) = updated {
            fs::write(path, content)?;
            println!("updated {rel_path}");
        } else {
            println!("up to date: {rel_path}");
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    let task = match parse_task(std::env::args().skip(1)) {
        Ok(task) => task,
        Err(msg) => {
            eprintln!("error: {msg}\n\n{}", usage());
            return ExitCode::FAILURE;
        }
    };

    match task {
        Task::Help => {
            println!("{}", usage());
            ExitCode::SUCCESS
        }
        Task::UpdateDocs => match workspace_root().and_then(|root| run_update_docs(&root)) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_task_handles_valid_and_invalid_inputs() {
        assert_eq!(parse_task(["update-docs"]), Ok(Task::UpdateDocs));
        assert_eq!(parse_task(["help"]), Ok(Task::Help));
        assert_eq!(parse_task(["-h"]), Ok(Task::Help));
        assert_eq!(parse_task(["--help"]), Ok(Task::Help));

        assert!(parse_task(std::iter::empty::<&str>()).is_err());
        assert!(parse_task(["bogus"]).is_err());
        assert!(parse_task(["update-docs", "extra"]).is_err());
    }

    #[test]
    fn render_updated_profiles_doc_replaces_block_and_preserves_line_endings() {
        let lf = format!(
            "Intro\n{}stale table{}\nOutro\n",
            profiles_table::PROFILES_START_MARKER,
            profiles_table::PROFILES_END_MARKER
        );
        let updated_lf = render_updated_profiles_doc(&lf).unwrap();
        assert!(updated_lf.contains("| `default` |"));
        assert!(!updated_lf.contains("stale table"));
        assert!(!updated_lf.contains("\r\n"));

        let crlf = lf.replace('\n', "\r\n");
        let updated_crlf = render_updated_profiles_doc(&crlf).unwrap();
        assert!(updated_crlf.contains("\r\n| `default` |"));
        assert!(!updated_crlf.contains("stale table"));
    }

    #[test]
    fn render_updated_diagnose_readme_replaces_block_and_preserves_line_endings() {
        let lf = format!("Header\n{HELP_START_MARKER}old help{HELP_END_MARKER}\nFooter\n");
        let updated_lf = render_updated_diagnose_readme(&lf, "line1\nline2\n").unwrap();
        assert_eq!(
            updated_lf,
            format!("Header\n{HELP_START_MARKER}line1\nline2{HELP_END_MARKER}\nFooter\n")
        );

        let crlf = lf.replace('\n', "\r\n");
        let updated_crlf = render_updated_diagnose_readme(&crlf, "line1\r\nline2\r\n").unwrap();
        assert_eq!(updated_crlf, updated_lf.replace('\n', "\r\n"));
    }

    #[test]
    fn render_updated_diagnose_readme_rejects_malformed_markers() {
        assert!(render_updated_diagnose_readme("no markers", "help").is_err());

        let reversed = format!("{HELP_END_MARKER}\n{HELP_START_MARKER}");
        assert!(render_updated_diagnose_readme(&reversed, "help").is_err());

        let duplicate =
            format!("{HELP_START_MARKER}a{HELP_END_MARKER}\n{HELP_START_MARKER}b{HELP_END_MARKER}");
        assert!(render_updated_diagnose_readme(&duplicate, "help").is_err());
    }
}
