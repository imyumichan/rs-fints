use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;

fn main() -> Result<(), Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("README.md");
    let original = fs::read_to_string(&path)?;
    let normalized = original.replace("\r\n", "\n");
    let start = "<!-- BEGIN GENERATED HELP -->\n```text\n";
    let end = "\n```\n<!-- END GENERATED HELP -->";

    if normalized.matches(start).count() != 1 || normalized.matches(end).count() != 1 {
        return Err(io::Error::other("README must have exactly one generated help block").into());
    }
    let (before, remainder) = normalized
        .split_once(start)
        .ok_or_else(|| io::Error::other("generated help start marker missing"))?;
    let (_, after) = remainder
        .split_once(end)
        .ok_or_else(|| io::Error::other("generated help end marker missing or out of order"))?;
    let help = fints_diagnose::usage_text();
    let updated = format!("{before}{start}{}{end}{after}", help.trim_end_matches('\n'));
    let updated = if original.contains("\r\n") {
        updated.replace('\n', "\r\n")
    } else {
        updated
    };

    if updated != original {
        fs::write(path, updated)?;
    }
    Ok(())
}
