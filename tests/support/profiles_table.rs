use std::fmt::Write as _;

use rs_fints::banks::{BankProfile, BookingIdSource, InitMode, TanOverride, UserIdRule};

pub const PROFILES_START_MARKER: &str = "<!-- BEGIN GENERATED PROFILES -->\n";
pub const PROFILES_END_MARKER: &str = "\n<!-- END GENERATED PROFILES -->";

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

pub fn split_profiles_block(normalized: &str) -> Result<(&str, &str, &str), &'static str> {
    if normalized.matches(PROFILES_START_MARKER).count() != 1
        || normalized.matches(PROFILES_END_MARKER).count() != 1
    {
        return Err("docs/troubleshooting.md must have exactly one generated profiles block");
    }
    let (before, remainder) = normalized
        .split_once(PROFILES_START_MARKER)
        .ok_or("generated profiles start marker missing")?;
    let (documented, after) = remainder
        .split_once(PROFILES_END_MARKER)
        .ok_or("generated profiles end marker missing or out of order")?;
    Ok((before, documented, after))
}
