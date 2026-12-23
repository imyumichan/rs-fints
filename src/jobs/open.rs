//! Dialog synchronisation (`synchronise`) for learning `system_id`, BPD, UPD, and TAN methods.

use crate::error::{FinTSError, Result};
use crate::jobs::Completed;
use crate::protocol::params::{Bpd, Upd};
use crate::protocol::session::SessionState;
use crate::protocol::{BankClient, DialogCore};
use crate::segments::dialog::{decode_hisyn, encode_hkidn, encode_hksyn, encode_hkvvb};
use crate::types::{Credentials, SecurityFunction, SystemId};
use crate::wire::RawSegment;

const BPD_SEGMENT_CODES: &[&str] = &[
    "HIBPA", "HIKOM", "HIPINS", "HITANS", "HISPAS", "HISALS", "HICAZS", "HIKAZS", "HITABS",
];

/// Synchronise with the bank using a temporary PIN-only (`999`) dialog (`HKIDN` + `HKVVB` + `HKSYN:3`).
///
/// Updates `system_id`, BPD, UPD (omitting UPD v0 wire data per Formals C.3.2.3),
/// `3920` allowed security functions, and `3072` changed user ID, and always terminates
/// the sync dialog with `HKEND:1`.
pub async fn synchronise(
    client: &BankClient,
    creds: &Credentials,
    state: &SessionState,
) -> Result<Completed<SessionState>> {
    if state.blz != *client.blz() {
        return Err(FinTSError::InvalidConfig(format!(
            "SessionState BLZ ({}) does not match BankClient BLZ ({})",
            state.blz,
            client.blz()
        )));
    }

    let mut core = DialogCore::new(SystemId::unassigned(), SecurityFunction::pin_only());
    let wire_customer_id = client
        .profile()
        .user_id_rule
        .apply(creds.effective_customer_id());

    let segments = [
        encode_hkidn(client.blz(), &wire_customer_id, &SystemId::unassigned()),
        encode_hkvvb(
            state.bpd_version,
            state.upd_version,
            client.product_id(),
            client.product_version(),
        ),
        encode_hksyn(),
    ];

    let resp = core
        .exchange_with_quirks(client, creds, &segments, None)
        .await?;

    if let Err(bank_err) = resp.codes.check_errors() {
        // Best-effort clean close so bank sessions are not leaked; never mask primary error.
        let _ = core.send_hkend(client, creds).await;
        return Err(bank_err);
    }

    let mut next_state = state.clone();

    if let Some(hisyn_seg) = resp.segments.iter().find(|s| s.code == "HISYN") {
        let hisyn = decode_hisyn(hisyn_seg)?;
        next_state.system_id = hisyn.system_id;
    }

    if let Some(bpd) = Bpd::from_segments(&resp.segments)? {
        let bpd_segments = extract_bpd_segments(&resp.segments);
        next_state.set_bpd_segments(bpd.version, &bpd_segments)?;
    }

    if let Some(upd) = Upd::from_segments(&resp.segments)? {
        let upd_segments = extract_upd_segments(&resp.segments);
        next_state.set_upd_segments(upd.version, &upd_segments)?;
    }

    let allowed = resp.codes.allowed_security_functions();
    if !allowed.is_empty() {
        next_state.allowed_security_functions = allowed;
    }

    if let Some(new_user_id) = resp.codes.changed_user_id()
        && new_user_id != next_state.user_id
    {
        next_state.previous_user_id = Some(next_state.user_id.clone());
        next_state.user_id = new_user_id;
    }

    next_state.updated_at = Some(client.clock().now());

    // Always close the temporary synchronisation dialog with HKEND:1.
    core.send_hkend(client, creds).await?;

    let notices = resp.codes.unconsumed_notices(&["3072", "3076", "3920"]);
    Ok(Completed {
        value: next_state,
        notices,
    })
}

fn extract_bpd_segments(segments: &[RawSegment]) -> Vec<RawSegment> {
    segments
        .iter()
        .filter(|s| {
            BPD_SEGMENT_CODES.contains(&s.code.as_str())
                || (s.code.starts_with("HI")
                    && s.code.ends_with('S')
                    && s.code != "HIRMS"
                    && s.code != "HNHBS")
        })
        .cloned()
        .collect()
}

fn extract_upd_segments(segments: &[RawSegment]) -> Vec<RawSegment> {
    segments
        .iter()
        .filter(|s| matches!(s.code.as_str(), "HIUPA" | "HIUPD"))
        .cloned()
        .collect()
}
