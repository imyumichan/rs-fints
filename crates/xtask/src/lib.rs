//! Shared documentation generators and workspace maintenance helpers for `xtask`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

use std::error::Error;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fints_diagnose::{README_HELP_END_MARKER, README_HELP_START_MARKER};
use rs_fints::banks::{
    BUILTIN_PROFILES, BankProfile, BookingIdSource, InitMode, TanOverride, UserIdRule,
};

/// Opening marker for the generated built-in bank profiles table in `docs/troubleshooting.md`.
pub const PROFILES_START_MARKER: &str = "<!-- BEGIN GENERATED PROFILES -->\n";
/// Closing marker for the generated built-in bank profiles table in `docs/troubleshooting.md`.
pub const PROFILES_END_MARKER: &str = "\n<!-- END GENERATED PROFILES -->";

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Resolve the `rs-fints` workspace root from `CARGO_MANIFEST_DIR`.
pub fn workspace_root() -> Result<PathBuf, Box<dyn Error>> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| io::Error::other("failed to locate workspace root").into())
}

/// Render the Markdown table describing `profiles`.
#[must_use]
pub fn render_profiles_table(profiles: &[BankProfile]) -> String {
    let mut out = String::from(
        "| Profile | Maturity | Init Mode | User ID Rule | TAN Overrides | Booking ID Source |\n\
         |---|---|---|---|---|---|\n",
    );

    for profile in profiles {
        let init_mode = match profile.init_mode {
            InitMode::Standard => "`Standard`".to_owned(),
            InitMode::DirectPinOnly { security_function } => {
                format!("`DirectPinOnly(\"{security_function}\")`")
            }
        };
        let user_id_rule = match profile.user_id_rule {
            UserIdRule::AsIs => "`AsIs`",
            UserIdRule::Append001If9Or10Digits => "`Append001If9Or10Digits`",
        };
        let tan_overrides = if profile.tan_overrides.is_empty() {
            "none".to_owned()
        } else {
            profile
                .tan_overrides
                .iter()
                .map(|&(code, ov)| {
                    let kind = match ov {
                        TanOverride::Always => "Always",
                        TanOverride::Never => "Never",
                    };
                    format!("`{code}: {kind}`")
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        let booking_id_source = match profile.booking_id_source {
            BookingIdSource::None => "`None`",
            BookingIdSource::CamtEntryAcctSvcrRef => "`CamtEntryAcctSvcrRef`",
        };
        let _ = writeln!(
            out,
            "| `{}` | `{:?}` | {} | {} | {} | {} |",
            profile.id, profile.maturity, init_mode, user_id_rule, tan_overrides, booking_id_source,
        );
    }

    out.trim_end_matches('\n').to_owned()
}

fn split_marked_block<'a>(
    normalized: &'a str,
    start: &str,
    end: &str,
    count_err: &'static str,
    start_err: &'static str,
    end_err: &'static str,
) -> Result<(&'a str, &'a str, &'a str), &'static str> {
    if normalized.matches(start).count() != 1 || normalized.matches(end).count() != 1 {
        return Err(count_err);
    }
    let (before, remainder) = normalized.split_once(start).ok_or(start_err)?;
    let (documented, after) = remainder.split_once(end).ok_or(end_err)?;
    Ok((before, documented, after))
}

/// Split LF-normalized `docs/troubleshooting.md` content around the generated profiles block.
pub fn split_profiles_block(normalized: &str) -> Result<(&str, &str, &str), &'static str> {
    split_marked_block(
        normalized,
        PROFILES_START_MARKER,
        PROFILES_END_MARKER,
        "docs/troubleshooting.md must have exactly one generated profiles block",
        "generated profiles start marker missing",
        "generated profiles end marker missing or out of order",
    )
}

/// Split LF-normalized `crates/diagnose/README.md` content around the generated `--help` block.
pub fn split_help_block(normalized: &str) -> Result<(&str, &str, &str), &'static str> {
    split_marked_block(
        normalized,
        README_HELP_START_MARKER,
        README_HELP_END_MARKER,
        "crates/diagnose/README.md must have exactly one generated help block",
        "generated help start marker missing",
        "generated help end marker missing or out of order",
    )
}

fn restore_line_endings(original: &str, updated_lf: String) -> String {
    if original.contains("\r\n") {
        updated_lf.replace('\n', "\r\n")
    } else {
        updated_lf
    }
}

/// Return `docs/troubleshooting.md` content with its generated profiles table refreshed.
pub fn render_updated_profiles_doc(original: &str) -> Result<String, Box<dyn Error>> {
    let normalized = original.replace("\r\n", "\n");
    let (before, _, after) = split_profiles_block(&normalized).map_err(io::Error::other)?;
    let table = render_profiles_table(BUILTIN_PROFILES);
    let updated = format!("{before}{PROFILES_START_MARKER}{table}{PROFILES_END_MARKER}{after}");
    Ok(restore_line_endings(original, updated))
}

/// Return `crates/diagnose/README.md` content with its generated `--help` block refreshed.
pub fn render_updated_diagnose_readme(
    original: &str,
    help: &str,
) -> Result<String, Box<dyn Error>> {
    let normalized = original.replace("\r\n", "\n");
    let (before, _, after) = split_help_block(&normalized).map_err(io::Error::other)?;
    let updated = format!(
        "{before}{README_HELP_START_MARKER}{}{README_HELP_END_MARKER}{after}",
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

fn write_file_atomically(path: &Path, content: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("xtask-output");
    let pid = std::process::id();

    let (tmp_path, mut file) = loop {
        let seq = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    };

    let write_res = file.write_all(content).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

/// Refresh all generated documentation sections under `root`.
pub fn run_update_docs(root: &Path) -> Result<(), Box<dyn Error>> {
    let troubleshooting = root.join("docs/troubleshooting.md");
    let diagnose_readme = root.join("crates/diagnose/README.md");
    let help = fints_diagnose::usage_text();

    // Render all targets before writing so a marker error never leaves partial updates.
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
            write_file_atomically(path, content.as_bytes())?;
            println!("updated {rel_path}");
        } else {
            println!("up to date: {rel_path}");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_updated_profiles_doc_replaces_block_and_preserves_line_endings() {
        let lf = format!("Intro\n{PROFILES_START_MARKER}stale table{PROFILES_END_MARKER}\nOutro\n");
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
        let lf =
            format!("Header\n{README_HELP_START_MARKER}old help{README_HELP_END_MARKER}\nFooter\n");
        let updated_lf = render_updated_diagnose_readme(&lf, "line1\nline2\n").unwrap();
        assert_eq!(
            updated_lf,
            format!(
                "Header\n{README_HELP_START_MARKER}line1\nline2{README_HELP_END_MARKER}\nFooter\n"
            )
        );

        let crlf = lf.replace('\n', "\r\n");
        let updated_crlf = render_updated_diagnose_readme(&crlf, "line1\r\nline2\r\n").unwrap();
        assert_eq!(updated_crlf, updated_lf.replace('\n', "\r\n"));
    }

    #[test]
    fn render_updated_diagnose_readme_rejects_malformed_markers() {
        assert!(render_updated_diagnose_readme("no markers", "help").is_err());

        let reversed = format!("{README_HELP_END_MARKER}\n{README_HELP_START_MARKER}");
        assert!(render_updated_diagnose_readme(&reversed, "help").is_err());

        let duplicate = format!(
            "{README_HELP_START_MARKER}a{README_HELP_END_MARKER}\n{README_HELP_START_MARKER}b{README_HELP_END_MARKER}"
        );
        assert!(render_updated_diagnose_readme(&duplicate, "help").is_err());
    }

    #[test]
    fn write_file_atomically_replaces_target_without_leaving_temp_files() {
        let dir =
            std::env::temp_dir().join(format!("rs-fints-xtask-atomic-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("doc.md");
        fs::write(&target, b"old content").unwrap();
        write_file_atomically(&target, b"new content").unwrap();

        assert_eq!(fs::read_to_string(&target).unwrap(), "new content");
        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("doc.md")]);

        let _ = fs::remove_dir_all(&dir);
    }
}
