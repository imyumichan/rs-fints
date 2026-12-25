use std::error::Error;
use std::fs;
use std::io;
use std::path::Path;

use rs_fints::banks::BUILTIN_PROFILES;

#[path = "../tests/support/profiles_table.rs"]
mod profiles_table;

fn main() -> Result<(), Box<dyn Error>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/troubleshooting.md");
    let original = fs::read_to_string(&path)?;
    let normalized = original.replace("\r\n", "\n");

    let (before, _, after) =
        profiles_table::split_profiles_block(&normalized).map_err(io::Error::other)?;
    let table = profiles_table::render_profiles_table(BUILTIN_PROFILES);
    let updated = format!(
        "{before}{}{table}{}{after}",
        profiles_table::PROFILES_START_MARKER,
        profiles_table::PROFILES_END_MARKER
    );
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
