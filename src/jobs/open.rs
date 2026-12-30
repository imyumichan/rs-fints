//! Dialog synchronisation (`synchronise`), TAN media discovery (`fetch_tan_media`),
//! and normal dialog initialization (`open`).

use jiff::Timestamp;

use crate::banks::{InitMode, TanOverride, UserIdRule};
use crate::error::{FinTSError, OrderKind, Result};
use crate::jobs::{Completed, Dialog, Resume, Step};
use crate::protocol::params::{Bpd, TanMedium, Upd, accounts_from_upd};
use crate::protocol::session::{PendingJobState, PendingTanMeta, SessionState};
use crate::protocol::tan::{build_challenge, is_sca_exempt, is_tan_challenge, should_attach_hktan};
use crate::protocol::{BankClient, DialogCore, ExchangeResponse};
use crate::return_code::ResponseCodes;
use crate::segments::dialog::{decode_hisyn, encode_hkidn, encode_hksyn, encode_hkvvb};
use crate::segments::tan::{HktabRequest, HktanRequest, decode_hitab, decode_hitan};
use crate::segments::transactions::{SepaAccount, decode_hispa, encode_hkspa};
use crate::types::{
    Account, AccountCapabilities, AccountKey, Credentials, SecurityFunction, SystemId,
};
use crate::wire::RawSegment;

const BPD_SEGMENT_CODES: &[&str] = &[
    "HIBPA", "HIKOM", "HIPINS", "HITANS", "HISPAS", "HISALS", "HICAZS", "HIKAZS", "HITABS",
];

/// Output produced when a normal FinTS dialog has opened (including after any login SCA).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// Accounts discovered from the dialog's BPD and UPD.
    pub accounts: Vec<Account>,
    /// Updated [`SessionState`] reflecting any refreshed BPD, UPD, `3920`, or `3072` values.
    pub session_state: SessionState,
}

pub(crate) fn session_matches_credentials(
    state: &SessionState,
    creds: &Credentials,
    rule: UserIdRule,
) -> bool {
    let creds_id = rule.apply(&creds.user_id);
    if rule.apply(&state.user_id) == creds_id {
        return true;
    }
    state
        .previous_user_id
        .as_ref()
        .is_some_and(|prev| rule.apply(prev) == creds_id)
}

fn validate_session_identity(
    client: &BankClient,
    creds: &Credentials,
    state: &SessionState,
) -> Result<()> {
    if state.blz != *client.blz() {
        return Err(FinTSError::InvalidConfig(format!(
            "SessionState BLZ ({}) does not match BankClient BLZ ({})",
            state.blz,
            client.blz()
        )));
    }
    if !session_matches_credentials(state, creds, client.profile().user_id_rule) {
        return Err(FinTSError::InvalidConfig(
            "SessionState user_id does not match supplied Credentials".into(),
        ));
    }
    Ok(())
}

/// Synchronise with the bank using a temporary PIN-only (`999`) dialog (`HKIDN` + `HKVVB` + `HKSYN:3`).
///
/// Updates `system_id`, BPD, UPD (omitting UPD v0 wire data per Formals C.3.2.3),
/// `3920` allowed security functions, and `3072` changed user ID, and always terminates
/// the sync dialog with `HKEND:1`.
///
/// # Errors
///
/// - [`FinTSError::InvalidConfig`] if `state.blz` does not match `client.blz()`, or if
///   `state.user_id` (and `state.previous_user_id`, if set) does not match `creds.user_id`
///   under `client.profile().user_id_rule`.
/// - [`FinTSError::Transport`] if the underlying [`crate::Transport`] fails.
/// - [`FinTSError::Bank`] if the bank rejects synchronisation with a `9xxx` return code
///   (the temporary dialog is still closed with a best-effort `HKEND:1`).
/// - [`FinTSError::InvalidResponse`] or [`FinTSError::Codec`] if the response is malformed.
pub async fn synchronise(
    client: &BankClient,
    creds: &Credentials,
    state: &SessionState,
) -> Result<Completed<SessionState>> {
    validate_session_identity(client, creds, state)?;

    let mut core = DialogCore::new(SystemId::unassigned(), SecurityFunction::pin_only());
    let wire_customer_id = client
        .profile()
        .user_id_rule
        .apply(creds.effective_customer_id());

    let (bpd_version, upd_version) = effective_param_versions(state);
    let segments = [
        encode_hkidn(client.blz(), &wire_customer_id, &SystemId::unassigned()),
        encode_hkvvb(
            bpd_version,
            upd_version,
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

    let _ = apply_param_updates(
        &mut next_state,
        &resp.segments,
        &resp.codes,
        client.clock().now(),
    )?;

    // Always close the temporary synchronisation dialog with HKEND:1.
    core.send_hkend(client, creds).await?;

    let notices = resp.codes.unconsumed_notices(&["3072", "3076", "3920"]);
    Ok(Completed {
        value: next_state,
        notices,
    })
}

/// Open a normal FinTS 3.0 dialog (`HKIDN:2` + `HKVVB:3`, plus `HKTAN` process `4` when
/// two-step SCA is active and the bank supports `HKTAN >= 6`).
///
/// Returns `(Dialog, Step<Opened>)`:
/// - On `3076` (SCA exemption) or PIN-only (`999` / `DirectPinOnly`), returns [`Step::Done`].
/// - On `0030` (manual TAN) or `3955` (decoupled pushTAN), returns [`Step::NeedTan`] with a
///   [`Resume<Opened>`](crate::Resume) handle for [`Dialog::submit_tan`], [`Dialog::poll`],
///   [`Dialog::cancel`], or [`Dialog::freeze`].
///
/// # Errors
///
/// Returns [`FinTSError::InvalidConfig`] if `state.blz` does not match `client.blz()` or
/// `state.user_id` (and `state.previous_user_id`, if set) does not match `creds.user_id`
/// under `client.profile().user_id_rule`.
pub async fn open(
    client: &BankClient,
    creds: &Credentials,
    state: &SessionState,
) -> Result<(Dialog, Step<Opened>)> {
    validate_session_identity(client, creds, state)?;

    let cached_bpd = state.bpd()?;
    let cached_upd = state.upd()?;

    let sec_func = match client.profile().init_mode {
        InitMode::DirectPinOnly { security_function } => SecurityFunction::new(security_function)?,
        InitMode::Standard => state
            .tan_method
            .clone()
            .unwrap_or_else(SecurityFunction::pin_only),
    };

    if !sec_func.is_pin_only()
        && !matches!(client.profile().init_mode, InitMode::DirectPinOnly { .. })
        && client.profile().tan_override_for("HKIDN") != Some(TanOverride::Never)
        && cached_bpd.is_none()
    {
        return Err(FinTSError::NoBpd);
    }

    let wire_customer_id = client
        .profile()
        .user_id_rule
        .apply(creds.effective_customer_id());

    let (bpd_version, upd_version) = effective_param_versions(state);
    let mut segments = vec![
        encode_hkidn(client.blz(), &wire_customer_id, &state.system_id),
        encode_hkvvb(
            bpd_version,
            upd_version,
            client.product_id(),
            client.product_version(),
        ),
    ];

    let attach_hktan = should_attach_hktan(
        &sec_func,
        client.profile(),
        state,
        cached_bpd.as_ref(),
        "HKIDN",
    );
    let negotiated_hktan_ver = if attach_hktan {
        let bpd = cached_bpd.as_ref().ok_or(FinTSError::NoBpd)?;
        let hktan_ver = bpd.negotiate_hktan_version(&sec_func)?;
        let tan_method = bpd.tan_method(&sec_func);
        let tan_medium_name = if tan_method.is_none_or(|m| m.allows_tan_medium()) {
            state.tan_medium.clone()
        } else {
            None
        };
        segments.push(HktanRequest::process_4(hktan_ver, "HKIDN", tan_medium_name).encode()?);
        Some(hktan_ver)
    } else {
        None
    };

    let mut core = DialogCore::new(state.system_id.clone(), sec_func.clone());
    let resp = core
        .exchange_with_quirks(client, creds, &segments, None)
        .await?;
    let now = client.clock().now();

    if let Err(bank_err) = resp.codes.check_errors() {
        let _ = core.send_hkend(client, creds).await;
        return Err(bank_err);
    }

    let mut next_state = state.clone();
    let (new_bpd, new_upd) =
        apply_param_updates(&mut next_state, &resp.segments, &resp.codes, now)?;

    let active_bpd = new_bpd.or(cached_bpd);
    let active_upd = new_upd.or(cached_upd);
    let accounts = match (&active_bpd, &active_upd) {
        (Some(b), Some(u)) => accounts_from_upd(b, u),
        _ => Vec::new(),
    };

    if is_tan_challenge(&resp.codes) && !is_sca_exempt(&resp.codes) {
        let hitan_seg = resp
            .segments
            .iter()
            .find(|s| s.code == "HITAN")
            .ok_or_else(|| {
                FinTSError::InvalidResponse(
                    "bank returned 0030/3955 TAN challenge without HITAN segment".into(),
                )
            })?;
        let hitan = decode_hitan(hitan_seg)?;
        let tan_method = active_bpd.as_ref().and_then(|b| b.tan_method(&sec_func));
        let challenge = build_challenge(&hitan, &resp.codes, tan_method, now)?;
        let hktan_version = negotiated_hktan_ver.unwrap_or(hitan.version);
        let cancel_allowed = tan_method.is_some_and(|m| m.cancel_allowed);

        let pending = PendingJobState::Open {
            tan: PendingTanMeta {
                task_reference: challenge.task_reference.clone(),
                challenge: challenge.clone(),
                polls_used: 0,
                max_polls: tan_method.and_then(|m| m.max_polls),
                wait_before_next_poll: tan_method.and_then(|m| m.wait_before_next_poll),
                hktan_version,
                cancel_allowed,
            },
        };

        let resume = Resume::new(
            core.dialog_id().to_owned(),
            challenge.task_reference.clone(),
        );
        let dialog = Dialog::from_open(
            client.clone(),
            creds.clone(),
            core,
            next_state,
            active_bpd,
            active_upd,
            accounts,
            Some(pending),
            now,
        );
        return Ok((dialog, Step::NeedTan { challenge, resume }));
    }

    let notices = resp.codes.unconsumed_notices(&["3072", "3076", "3920"]);
    let opened = Opened {
        accounts: accounts.clone(),
        session_state: next_state.clone(),
    };
    let dialog = Dialog::from_open(
        client.clone(),
        creds.clone(),
        core,
        next_state,
        active_bpd,
        active_upd,
        accounts,
        None,
        now,
    );
    Ok((
        dialog,
        Step::Done(Completed {
            value: opened,
            notices,
        }),
    ))
}

/// Discover registered TAN media (`HKTAB:4/5` → `HITAB:4/5`) for `security_function` in a
/// dedicated short-lived dialog that always ends with `HKEND:1`.
///
/// Sends `HKIDN` + `HKVVB` + `HKTAB` (+ `HKTAN` process `4` with `order_code = "HKTAB"` and
/// **no** `tan_medium_name` in DE 11, per FinTS 3.0 PIN/TAN specification).
///
/// Currently does not pause for interactive TAN challenges: if the bank responds to `HKTAB`
/// with a non-exempt `0030`/`3955` challenge, this function closes the temporary dialog and
/// returns [`FinTSError::UnsupportedOperation`] (leaving [`crate::PendingResume::TanMedia`]
/// and [`PendingJobState::TanMedia`] reserved).
///
/// # Errors
///
/// Returns [`FinTSError::InvalidConfig`] if `state.blz` does not match `client.blz()` or
/// `state.user_id` (and `state.previous_user_id`, if set) does not match `creds.user_id`
/// under `client.profile().user_id_rule`.
pub async fn fetch_tan_media(
    client: &BankClient,
    creds: &Credentials,
    state: &SessionState,
    security_function: &SecurityFunction,
) -> Result<Completed<(Vec<TanMedium>, SessionState)>> {
    validate_session_identity(client, creds, state)?;

    let bpd = state.bpd()?.ok_or(FinTSError::NoBpd)?;
    let hktab_ver = bpd.negotiate_version(OrderKind::TanMedia)?;

    let wire_customer_id = client
        .profile()
        .user_id_rule
        .apply(creds.effective_customer_id());

    let (bpd_version, upd_version) = effective_param_versions(state);
    let mut segments = vec![
        encode_hkidn(client.blz(), &wire_customer_id, &state.system_id),
        encode_hkvvb(
            bpd_version,
            upd_version,
            client.product_id(),
            client.product_version(),
        ),
        HktabRequest::all(hktab_ver).encode()?,
    ];

    if !security_function.is_pin_only() {
        let hktan_ver = bpd.negotiate_hktan_version(security_function)?;
        // Never include tan_medium_name during HKTAB discovery.
        segments.push(HktanRequest::process_4(hktan_ver, "HKTAB", None).encode()?);
    }

    let mut core = DialogCore::new(state.system_id.clone(), security_function.clone());
    let resp = core
        .exchange_with_quirks(client, creds, &segments, None)
        .await?;

    if let Err(bank_err) = resp.codes.check_errors() {
        let _ = core.send_hkend(client, creds).await;
        return Err(bank_err);
    }

    let mut next_state = state.clone();
    let _ = apply_param_updates(
        &mut next_state,
        &resp.segments,
        &resp.codes,
        client.clock().now(),
    )?;

    let media = if let Some(hitab_seg) = resp.segments.iter().find(|s| s.code == "HITAB") {
        decode_hitab(hitab_seg)?.media
    } else if resp.codes.has_code("3010") {
        Vec::new()
    } else if is_tan_challenge(&resp.codes) && !is_sca_exempt(&resp.codes) {
        let _ = core.send_hkend(client, creds).await;
        return Err(FinTSError::UnsupportedOperation(
            "bank requested interactive TAN during HKTAB TAN-media discovery".into(),
        ));
    } else {
        let _ = core.send_hkend(client, creds).await;
        return Err(FinTSError::InvalidResponse(
            "missing HITAB segment in HKTAB response".into(),
        ));
    };

    core.send_hkend(client, creds).await?;

    let notices = resp.codes.unconsumed_notices(&["3072", "3076", "3920"]);
    Ok(Completed {
        value: (media, next_state),
        notices,
    })
}

impl Dialog {
    /// Query SEPA account connections (`HKSPA:1–3` → `HISPA:1–3`) and merge returned
    /// IBAN/BIC/account details into [`Dialog::accounts`].
    ///
    /// Existing `HIUPD` accounts matched by normalized national [`AccountKey`] or IBAN are
    /// enriched in place (populating BIC, IBAN, or missing national identifiers); any SEPA
    /// accounts absent from `HIUPD` are appended. Supports `9075` single retry + learning,
    /// `3076` exemption, and interactive TAN / decoupled pause (`freeze`/`thaw`).
    pub async fn fetch_sepa_accounts(&mut self) -> Result<Step<Vec<Account>>> {
        let hkspa_version = {
            let bpd = self.ensure_ready_for_order()?;
            bpd.negotiate_version(OrderKind::SepaAccounts)?
        };

        let hkspa_seg = encode_hkspa(hkspa_version)?;
        let (resp, negotiated_hktan_ver) =
            self.send_order_with_9075_retry("HKSPA", hkspa_seg).await?;

        resp.codes.check_errors()?;

        if is_tan_challenge(&resp.codes) && !is_sca_exempt(&resp.codes) {
            let tan = self.build_pending_tan_meta(&resp, negotiated_hktan_ver)?;
            let pending = PendingJobState::SepaAccounts { tan, hkspa_version };
            return Ok(self.set_pending_job(pending));
        }

        let completed = finalize_sepa_accounts_response(self, resp)?;
        Ok(Step::Done(completed))
    }
}

pub(crate) fn finalize_sepa_accounts_response(
    dialog: &mut Dialog,
    resp: ExchangeResponse,
) -> Result<Completed<Vec<Account>>> {
    dialog.apply_response_updates(&resp.segments, &resp.codes)?;

    let mut sepa_accounts = Vec::new();
    for seg in resp.segments.iter().filter(|s| s.code == "HISPA") {
        sepa_accounts.extend(decode_hispa(seg)?);
    }

    dialog.merge_sepa_accounts(&sepa_accounts);

    let notices = resp
        .codes
        .unconsumed_notices(&["3072", "3076", "3920", "3955", "3956", "3957"]);
    Ok(Completed {
        value: dialog.accounts().to_vec(),
        notices,
    })
}

pub(crate) fn merge_sepa_accounts_into(
    accounts: &mut Vec<Account>,
    bpd: Option<&Bpd>,
    sepa_accounts: &[SepaAccount],
) {
    let default_caps = bpd.map_or_else(AccountCapabilities::default, |b| {
        let balance = !b.hisals.is_empty();
        let camt = !b.hicazs.is_empty();
        let mt940 = !b.hikazs.is_empty();
        let days_stored = b.days_stored_camt().or_else(|| b.days_stored_mt940());
        AccountCapabilities {
            balance,
            camt,
            mt940,
            days_stored,
        }
    });

    for sepa in sepa_accounts {
        let candidate_nat_key = match (&sepa.blz, &sepa.account_number) {
            (Some(blz), Some(num)) => {
                AccountKey::national(blz.clone(), num, sepa.subaccount.clone()).ok()
            }
            _ => None,
        };
        let candidate_iban_key = sepa
            .iban
            .as_ref()
            .map(|iban| AccountKey::iban(iban.clone(), sepa.subaccount.clone()));

        let matched_idx = accounts.iter().position(|acct| {
            if let Some(ref nat_key) = candidate_nat_key
                && &acct.key == nat_key
            {
                return true;
            }
            if let Some(ref iban) = sepa.iban
                && acct.iban.as_ref() == Some(iban)
                && (sepa.subaccount.is_none()
                    || acct.subaccount.is_none()
                    || acct.subaccount == sepa.subaccount)
            {
                return true;
            }
            false
        });

        if let Some(idx) = matched_idx {
            let existing = &mut accounts[idx];
            if sepa.iban.is_some() {
                existing.iban = sepa.iban.clone();
            }
            if sepa.bic.is_some() {
                existing.bic = sepa.bic.clone();
            }
            if existing.blz.is_none() && sepa.blz.is_some() {
                existing.blz = sepa.blz.clone();
            }
            if existing.account_number.is_none() && sepa.account_number.is_some() {
                existing.account_number = sepa.account_number.clone();
            }
            if existing.subaccount.is_none() && sepa.subaccount.is_some() {
                existing.subaccount = sepa.subaccount.clone();
            }
        } else if let Some(key) = candidate_nat_key.or(candidate_iban_key) {
            accounts.push(Account {
                key,
                iban: sepa.iban.clone(),
                bic: sepa.bic.clone(),
                blz: sepa.blz.clone(),
                account_number: sepa.account_number.clone(),
                subaccount: sepa.subaccount.clone(),
                currency: None,
                owner_name: None,
                product_name: None,
                capabilities: default_caps,
            });
        }
    }
}

/// Apply BPD, UPD (respecting UPD v0 exclusion), `3920`, and `3072` updates from a bank response.
pub(crate) fn apply_param_updates(
    state: &mut SessionState,
    segments: &[RawSegment],
    codes: &ResponseCodes,
    now: Timestamp,
) -> Result<(Option<Bpd>, Option<Upd>)> {
    let parsed_bpd = Bpd::from_segments(segments)?;
    if let Some(ref bpd) = parsed_bpd {
        let bpd_segments = extract_bpd_segments(segments);
        state.set_bpd_segments(bpd.version, &bpd_segments)?;
    }

    let parsed_upd = Upd::from_segments(segments)?;
    if let Some(ref upd) = parsed_upd {
        let upd_segments = extract_upd_segments(segments);
        state.set_upd_segments(upd.version, &upd_segments)?;
    }
    if state.upd_version == 0 {
        state.upd_wire = None;
    }

    let allowed = codes.allowed_security_functions();
    if !allowed.is_empty() {
        state.allowed_security_functions = allowed;
    }

    if let Some(new_user_id) = codes.changed_user_id()
        && new_user_id != state.user_id
    {
        state.previous_user_id = Some(state.user_id.clone());
        state.user_id = new_user_id;
    }

    state.updated_at = Some(now);
    Ok((parsed_bpd, parsed_upd))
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

/// Only report cached BPD/UPD versions in `HKVVB` when their corresponding wire payloads exist,
/// so the bank never skips transmitting missing parameter data.
fn effective_param_versions(state: &SessionState) -> (u32, u32) {
    let bpd_version = if state.bpd_wire.is_some() {
        state.bpd_version
    } else {
        0
    };
    let upd_version = if state.upd_wire.is_some() {
        state.upd_version
    } else {
        0
    };
    (bpd_version, upd_version)
}
