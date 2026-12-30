//! Workspace documentation synchronization and integrity checks (`doc_check_*`).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use fints_diagnose::{ParseOutcome, parse_args_from, usage_text};
use rs_fints::banks::BUILTIN_PROFILES;

fn repo_root() -> PathBuf {
    xtask::workspace_root().expect("workspace root must resolve")
}

fn collect_markdown_files(root: &Path) -> Vec<PathBuf> {
    let mut files = vec![
        root.join("README.md"),
        root.join("AGENTS.md"),
        root.join("CONTRIBUTING.md"),
        root.join("SECURITY.md"),
        root.join("CHANGELOG.md"),
    ];

    for dir in [root.join("docs"), root.join("crates")] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("md") {
                    files.push(path);
                } else if path.is_dir() {
                    let crate_readme = path.join("README.md");
                    if crate_readme.is_file() {
                        files.push(crate_readme);
                    }
                }
            }
        }
    }

    files.sort();
    files
}

fn extract_markdown_link_targets(content: &str) -> Vec<(usize, String)> {
    let mut targets = Vec::new();
    let mut in_fence = false;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }

        let bytes = line.as_bytes();
        let mut i = 0;
        let mut in_code = false;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                in_code = !in_code;
                i += 1;
                continue;
            }
            if in_code {
                i += 1;
                continue;
            }
            if bytes[i] == b']' && i + 1 < bytes.len() && bytes[i + 1] == b'(' {
                let start = i + 2;
                let mut depth = 1usize;
                let mut end = start;
                while end < bytes.len() && depth > 0 {
                    match bytes[end] {
                        b'(' => depth += 1,
                        b')' => depth -= 1,
                        _ => {}
                    }
                    if depth > 0 {
                        end += 1;
                    }
                }
                if depth == 0 && end > start {
                    let raw = line[start..end].trim();
                    let target = if let Some(inner) = raw.strip_prefix('<') {
                        inner.split('>').next().unwrap_or("")
                    } else {
                        // Strip optional link title (`path "title"`).
                        raw.split_whitespace().next().unwrap_or("")
                    };
                    if !target.is_empty() {
                        targets.push((idx + 1, target.to_owned()));
                    }
                    i = end + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    targets
}

fn contains_identifier(line: &str, ident: &str) -> bool {
    let is_ident_byte = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = line.as_bytes();
    let mut offset = 0;
    while let Some(pos) = line[offset..].find(ident) {
        let start = offset + pos;
        let end = start + ident.len();
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let after_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

#[test]
fn doc_check_builtin_profiles_slice_is_complete_and_unique() {
    let mut seen = BTreeSet::new();
    for profile in BUILTIN_PROFILES {
        assert!(
            seen.insert(profile.id),
            "duplicate built-in profile id '{}' in BUILTIN_PROFILES",
            profile.id
        );
    }

    let path = repo_root().join("src/banks/mod.rs");
    let content = fs::read_to_string(&path)
        .expect("src/banks/mod.rs must exist")
        .replace("\r\n", "\n");
    let fn_count = content
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("pub const fn ") && trimmed.contains("-> BankProfile")
        })
        .count();

    assert_eq!(
        BUILTIN_PROFILES.len(),
        fn_count,
        "BUILTIN_PROFILES length ({}) must match the number of `pub const fn ... -> BankProfile` constructors ({}) in src/banks/mod.rs",
        BUILTIN_PROFILES.len(),
        fn_count
    );
}

#[test]
fn doc_check_builtin_profiles_table_matches_code() {
    let path = repo_root().join("docs/troubleshooting.md");
    let content = fs::read_to_string(&path)
        .expect("docs/troubleshooting.md must exist")
        .replace("\r\n", "\n");

    let (_, documented, _) = xtask::split_profiles_block(&content)
        .expect("docs/troubleshooting.md must contain a single valid generated profiles block");

    let expected = xtask::render_profiles_table(BUILTIN_PROFILES);
    assert_eq!(
        documented, expected,
        "docs/troubleshooting.md built-in profiles table is out of sync; run `cargo xtask update-docs`"
    );
}

#[test]
fn doc_check_banks_rustdoc_lists_all_builtin_profiles() {
    let path = repo_root().join("src/banks/mod.rs");
    let content = fs::read_to_string(&path)
        .expect("src/banks/mod.rs must exist")
        .replace("\r\n", "\n");

    let module_doc_lines: Vec<&str> = content
        .lines()
        .take_while(|line| line.starts_with("//!") || line.trim().is_empty())
        .filter(|line| line.starts_with("//!"))
        .collect();

    let mut documented_rows: Vec<(String, String)> = Vec::new();
    for line in &module_doc_lines {
        let stripped = line.trim_start_matches("//!").trim();
        if !stripped.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = stripped
            .trim_matches('|')
            .split('|')
            .map(str::trim)
            .collect();
        if cols.len() < 2 {
            continue;
        }
        if let Some((_, rest)) = cols[0].split_once("(`\"")
            && let Some((id, _)) = rest.split_once("\"`)")
        {
            let maturity = cols[1].trim_matches('`').to_owned();
            documented_rows.push((id.to_owned(), maturity));
        }
    }

    let expected_rows: Vec<(String, String)> = BUILTIN_PROFILES
        .iter()
        .map(|p| (p.id.to_owned(), format!("{:?}", p.maturity)))
        .collect();

    assert_eq!(
        documented_rows, expected_rows,
        "src/banks/mod.rs module rustdoc table must match BUILTIN_PROFILES (both IDs and maturities)"
    );
}

#[test]
fn doc_check_diagnose_readme_help_matches_usage_text() {
    let readme_path = repo_root().join("crates/diagnose/README.md");
    let readme = fs::read_to_string(readme_path)
        .expect("diagnostic CLI README must exist")
        .replace("\r\n", "\n");
    let (_, documented, _) = xtask::split_help_block(&readme)
        .expect("crates/diagnose/README.md must contain a single valid generated help block");

    let expected = usage_text();
    assert_eq!(
        documented,
        expected.replace("\r\n", "\n").trim_end_matches('\n'),
        "crates/diagnose/README.md generated help block is out of sync; run `cargo xtask update-docs`"
    );
}

#[test]
fn doc_check_diagnose_profile_presets_cover_builtin_profiles() {
    let help = usage_text();
    let profile_line = help
        .lines()
        .find(|line| line.trim_start().starts_with("--profile "))
        .expect("fints-diagnose --help must contain a --profile option line");
    let (_, after_colon) = profile_line
        .split_once("preset: ")
        .expect("--profile help line must list presets after 'preset: '");
    let listed_presets: Vec<&str> = after_colon
        .split_whitespace()
        .next()
        .expect("--profile help line must include pipe-separated preset names")
        .split('|')
        .collect();
    let builtin_ids: Vec<&str> = BUILTIN_PROFILES.iter().map(|p| p.id).collect();
    assert_eq!(
        listed_presets, builtin_ids,
        "fints-diagnose --help --profile preset list must match rs_fints::banks::BUILTIN_PROFILES"
    );

    for profile in BUILTIN_PROFILES {
        let cli_args: Vec<String> = [
            "--blz",
            "12030000",
            "--url",
            "https://fints.example/fints",
            "--user",
            "alice",
            "--product-id",
            "TESTPROD01",
            "--profile",
            profile.id,
            "diagnose",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();

        let parsed = parse_args_from(&cli_args, |_| None).unwrap_or_else(|e| {
            panic!(
                "fints-diagnose --profile {} must parse cleanly: {e}",
                profile.id
            )
        });
        let ParseOutcome::Run(cli) = parsed else {
            panic!("expected ParseOutcome::Run for --profile {}", profile.id);
        };
        assert_eq!(
            cli.profile.to_bank_profile(),
            *profile,
            "fints-diagnose --profile {} must resolve to rs_fints built-in profile",
            profile.id
        );
    }
}

#[test]
fn doc_check_markdown_relative_links_exist() {
    let root = repo_root();
    let files = collect_markdown_files(&root);
    for required in [
        "README.md",
        "AGENTS.md",
        "CONTRIBUTING.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "docs/getting-started.md",
        "docs/architecture.md",
        "docs/sca-and-session-lifecycle.md",
        "docs/troubleshooting.md",
        "crates/diagnose/README.md",
        "crates/dummybank/README.md",
        "crates/xtask/README.md",
    ] {
        let path = root.join(required);
        assert!(
            files.contains(&path),
            "required documentation file missing: {required}"
        );
    }

    let mut broken = Vec::new();
    for file in &files {
        let content = fs::read_to_string(file).expect("markdown file must be readable");
        let base_dir = file.parent().expect("markdown file must have parent dir");

        for (line_no, target) in extract_markdown_link_targets(&content) {
            if target.starts_with('#') || target.contains("://") || target.starts_with("mailto:") {
                continue;
            }
            let path_part = target.split('#').next().unwrap_or("");
            if path_part.is_empty() {
                continue;
            }
            let resolved = if let Some(repo_rel) = path_part.strip_prefix('/') {
                root.join(repo_rel)
            } else {
                base_dir.join(path_part)
            };
            if !resolved.exists() {
                broken.push(format!(
                    "{}:{}: broken link target '{}'",
                    file.display(),
                    line_no,
                    target
                ));
            }
        }
    }

    assert!(
        broken.is_empty(),
        "found broken relative links in documentation:\n{}",
        broken.join("\n")
    );
}

#[test]
fn doc_check_no_removed_profile_identifiers_in_docs() {
    let root = repo_root();
    let removed = [
        "profile_for_blz",
        "sparkasse_fi",
        "volksbank_atruvia",
        "comdirect",
        "hvb",
    ];

    let mut hits = Vec::new();
    for file in collect_markdown_files(&root) {
        if file.file_name().and_then(|n| n.to_str()) == Some("CHANGELOG.md") {
            continue;
        }
        let content = fs::read_to_string(&file).expect("markdown file must be readable");
        for (idx, line) in content.lines().enumerate() {
            for ident in removed {
                let is_call_only = matches!(ident, "comdirect" | "hvb");
                let matched = if is_call_only {
                    contains_identifier(line, ident) && line.contains(&format!("{ident}("))
                } else {
                    contains_identifier(line, ident)
                };
                if matched {
                    hits.push(format!(
                        "{}:{}: stale identifier '{}'",
                        file.display(),
                        idx + 1,
                        ident
                    ));
                }
            }
        }
    }

    assert!(
        hits.is_empty(),
        "found removed profile identifiers in documentation:\n{}",
        hits.join("\n")
    );
}

#[test]
fn xtask_cli_help_flags_exit_zero_with_usage() {
    for flag in ["--help", "-h"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
            .arg(flag)
            .output()
            .expect("xtask binary must execute");
        assert!(
            output.status.success(),
            "expected exit 0 for `xtask {flag}`, got {:?}",
            output.status
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout must be UTF-8");
        assert!(
            stdout.contains("Usage: cargo xtask <TASK>"),
            "expected usage header for {flag}, got: {stdout}"
        );
        assert!(
            stdout.contains("update-docs"),
            "expected update-docs in usage for {flag}, got: {stdout}"
        );
        assert!(
            stdout.contains("check-docs"),
            "expected check-docs in usage for {flag}, got: {stdout}"
        );
        assert!(
            stdout.contains("ci"),
            "expected ci in usage for {flag}, got: {stdout}"
        );
        assert!(
            output.stderr.is_empty(),
            "expected empty stderr for {flag}, got: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn xtask_cli_missing_and_unknown_tasks_exit_nonzero_with_error_and_usage() {
    let cases: &[(&[&str], &str)] = &[
        (&[], "missing task name"),
        (&["nonexistent-task"], "unknown task 'nonexistent-task'"),
        (&["--help", "extra"], "unexpected extra argument 'extra'"),
    ];

    for &(cli_args, expected_err) in cases {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_xtask"))
            .args(cli_args)
            .output()
            .expect("xtask binary must execute");
        assert!(
            !output.status.success(),
            "expected non-zero exit for args {cli_args:?}, got {:?}",
            output.status
        );
        assert!(
            output.stdout.is_empty(),
            "expected empty stdout on error for args {cli_args:?}, got: {}",
            String::from_utf8_lossy(&output.stdout)
        );
        let stderr = String::from_utf8(output.stderr).expect("stderr must be UTF-8");
        assert!(
            stderr.contains(expected_err),
            "expected stderr for {cli_args:?} to contain '{expected_err}', got: {stderr}"
        );
        assert!(
            stderr.contains("Usage: cargo xtask <TASK>"),
            "expected stderr for {cli_args:?} to include usage, got: {stderr}"
        );
    }
}
