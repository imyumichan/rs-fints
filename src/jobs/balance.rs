//! Account balance query job (`HKSAL:5–7` / `HISAL:5–7`).

use crate::error::{FinTSError, OrderKind, Result};
use crate::jobs::{Completed, Dialog, Step};
use crate::protocol::ExchangeResponse;
use crate::protocol::session::PendingJobState;
use crate::protocol::tan::{is_sca_exempt, is_tan_challenge};
use crate::segments::balance::{AccountBalance, decode_hisal, encode_hksal};
use crate::types::Account;

impl Dialog {
    /// Query the current balance of `account` (`HKSAL:5–7` → `HISAL:5–7`).
    ///
    /// - Negotiates the highest mutually supported `HKSAL` version (`5..=7`) from BPD.
    /// - Respects `HISPAS.national_account_allowed` when formatting `KTI` on `v7`.
    /// - Attaches `HKTAN` process `4` per `HIPINS`/profile/learned rules, performs a single automatic
    ///   retry + learning on `9075`, completes immediately on `3076` exemption, or pauses
    ///   with [`Step::NeedTan`] on `0030`/`3955` (supporting `submit_tan`, `poll`, `cancel`,
    ///   and `freeze`/`thaw`).
    ///
    /// # Errors
    ///
    /// - [`FinTSError::InvalidState`] if the dialog has ended or already has a pending TAN.
    /// - [`FinTSError::NoBpd`] if no BPD is available on the dialog.
    /// - [`FinTSError::VersionMismatch`] if the bank does not advertise `HISALS` v5–7.
    /// - [`FinTSError::Addressing`] if `account` lacks the IBAN (for v7) or BLZ + account
    ///   number (for v5/v6) required by the negotiated version.
    /// - [`FinTSError::Bank`] or [`FinTSError::Transport`] on bank rejection or I/O failure.
    pub async fn balance(&mut self, account: &Account) -> Result<Step<AccountBalance>> {
        let (hksal_version, include_national) = {
            let bpd = self.ensure_ready_for_order()?;
            let ver = bpd.negotiate_version(OrderKind::Balance)?;
            (ver, bpd.national_account_allowed())
        };

        let hksal_seg = encode_hksal(hksal_version, account, include_national)?;
        let (resp, negotiated_hktan_ver) =
            self.send_order_with_9075_retry("HKSAL", hksal_seg).await?;

        resp.codes.check_errors()?;

        if is_tan_challenge(&resp.codes) && !is_sca_exempt(&resp.codes) {
            let tan = self.build_pending_tan_meta(&resp, negotiated_hktan_ver)?;
            let pending = PendingJobState::Balance {
                tan,
                account_key: account.key.clone(),
                hksal_version,
            };
            return Ok(self.set_pending_job(pending));
        }

        let completed = finalize_balance_response(self, resp)?;
        Ok(Step::Done(completed))
    }
}

pub(crate) fn finalize_balance_response(
    dialog: &mut Dialog,
    resp: ExchangeResponse,
) -> Result<Completed<AccountBalance>> {
    dialog.apply_response_updates(&resp.segments, &resp.codes)?;
    let hisal_seg = resp
        .segments
        .iter()
        .find(|s| s.code == "HISAL")
        .ok_or_else(|| {
            FinTSError::InvalidResponse("missing HISAL segment in balance response".into())
        })?;
    let balance = decode_hisal(hisal_seg)?;
    let notices = resp
        .codes
        .unconsumed_notices(&["3072", "3076", "3920", "3955", "3956", "3957"]);
    Ok(Completed {
        value: balance,
        notices,
    })
}
