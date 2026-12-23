//! High-level caller-facing FinTS banking operations, [`Dialog`], and caller-driven [`Step`].

pub mod open;

use std::fmt;
use std::marker::PhantomData;

use jiff::Timestamp;

use crate::error::{FinTSError, Result};
use crate::jobs::open::{Opened, apply_param_updates};
use crate::protocol::params::{Bpd, TanMedium, Upd, accounts_from_upd};
use crate::protocol::session::{
    PAUSED_DIALOG_FORMAT, PausedDialog, PendingJobState, SESSION_STATE_FORMAT, SessionState,
};
use crate::protocol::tan::{
    TanChallenge, TaskReference, add_wait_secs, build_challenge, extract_9941_rejection,
    is_9941_retryable, is_decoupled_pending, is_sca_exempt, is_tan_challenge,
};
use crate::protocol::{BankClient, DialogCore, ExchangeResponse};
use crate::return_code::{Notice, ResponseCodes};
use crate::secret::Tan;
use crate::segments::tan::{HktanRequest, decode_hitab, decode_hitan};
use crate::types::{Account, Credentials};
use crate::wire::RawSegment;

/// Successful result of a FinTS operation paired with any unconsumed bank `3xxx` notices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed<T> {
    /// Operation output value.
    pub value: T,
    /// Non-fatal `3xxx` bank notices not consumed internally by the protocol layer.
    pub notices: Vec<Notice>,
}

/// Caller-driven outcome of a FinTS operation that may pause for Strong Customer Authentication.
///
/// `rs-fints` never sleeps internally, reads stdin, or invokes callbacks: when the bank
/// requests a TAN or decoupled pushTAN approval, the operation returns [`Step::NeedTan`]
/// with a typed [`Resume`] handle for [`Dialog::submit_tan`], [`Dialog::poll`], or
/// [`Dialog::cancel`].
#[derive(Debug)]
#[non_exhaustive]
#[allow(clippy::large_enum_variant)]
pub enum Step<T> {
    /// Operation completed without requiring further TAN interaction.
    Done(Completed<T>),
    /// Bank issued a TAN or decoupled pushTAN challenge; resume on the same [`Dialog`].
    NeedTan {
        /// Challenge details to display to the user or poll against.
        challenge: TanChallenge,
        /// Typed continuation token proving this dialog awaits completion of `T`.
        resume: Resume<T>,
    },
}

/// Linear continuation token proving the caller received [`Step::NeedTan`] for job output `T`
/// on a specific FinTS dialog and task reference.
pub struct Resume<T> {
    dialog_id: String,
    task_reference: TaskReference,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Resume<T> {
    pub(crate) fn new(dialog_id: String, task_reference: TaskReference) -> Self {
        Self {
            dialog_id,
            task_reference,
            _marker: PhantomData,
        }
    }

    /// Dialog ID this continuation token is bound to.
    #[must_use]
    pub fn dialog_id(&self) -> &str {
        &self.dialog_id
    }

    /// Bank-assigned task reference (`Auftragsreferenz`) bound to this continuation token.
    #[must_use]
    pub fn task_reference(&self) -> &TaskReference {
        &self.task_reference
    }
}

impl<T> fmt::Debug for Resume<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Resume")
            .field("dialog_id", &"****")
            .field("task_reference", &self.task_reference)
            .finish()
    }
}

/// Typed continuation token reconstructed by [`Dialog::thaw`] when a [`PausedDialog`]
/// was frozen while waiting for a TAN or decoupled approval.
#[derive(Debug)]
#[non_exhaustive]
pub enum PendingResume {
    /// Paused dialog initialization (`open`).
    Open(Resume<Opened>),
    /// Paused TAN media discovery (`HKTAB`).
    TanMedia(Resume<Vec<TanMedium>>),
}

/// Result of calling [`Dialog::cancel`] on a pending TAN challenge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// Bank acknowledged cancellation of the pending TAN task; the dialog remains open.
    Cancelled,
    /// Bank's `HITANS` metadata indicates cancellation is not supported for this TAN method.
    NotSupportedByBank,
    /// Dialog was already ended or terminated by the bank (`9800`) during cancellation.
    DialogEnded,
}

mod sealed {
    pub trait Sealed {}
}

/// Sealed trait implemented by FinTS job output types that can pause for TAN/SCA and resume
/// via [`Dialog::submit_tan`], [`Dialog::poll`], and [`Dialog::cancel`].
pub trait ResumableJob: sealed::Sealed + Sized {
    /// Check whether `pending` corresponds to this job output type.
    #[doc(hidden)]
    fn matches_pending(pending: &PendingJobState) -> bool;

    /// Finalize this job from the bank's completion response.
    #[doc(hidden)]
    fn complete_from_response(
        dialog: &mut Dialog,
        pending: PendingJobState,
        resp: ExchangeResponse,
    ) -> Result<Completed<Self>>;
}

impl sealed::Sealed for Opened {}

impl ResumableJob for Opened {
    fn matches_pending(pending: &PendingJobState) -> bool {
        matches!(pending, PendingJobState::Open { .. })
    }

    fn complete_from_response(
        dialog: &mut Dialog,
        _pending: PendingJobState,
        resp: ExchangeResponse,
    ) -> Result<Completed<Self>> {
        dialog.apply_response_updates(&resp.segments, &resp.codes)?;
        let notices = resp
            .codes
            .unconsumed_notices(&["3072", "3076", "3920", "3955", "3956", "3957"]);
        Ok(Completed {
            value: Opened {
                accounts: dialog.accounts.clone(),
                session_state: dialog.session_state.clone(),
            },
            notices,
        })
    }
}

impl sealed::Sealed for Vec<TanMedium> {}

impl ResumableJob for Vec<TanMedium> {
    fn matches_pending(pending: &PendingJobState) -> bool {
        matches!(pending, PendingJobState::TanMedia { .. })
    }

    fn complete_from_response(
        dialog: &mut Dialog,
        _pending: PendingJobState,
        resp: ExchangeResponse,
    ) -> Result<Completed<Self>> {
        dialog.apply_response_updates(&resp.segments, &resp.codes)?;
        let media = if let Some(hitab_seg) = resp.segments.iter().find(|s| s.code == "HITAB") {
            decode_hitab(hitab_seg)?.media
        } else if resp.codes.has_code("3010") {
            Vec::new()
        } else {
            return Err(FinTSError::InvalidResponse(
                "missing HITAB segment in TAN media response".into(),
            ));
        };
        let notices = resp
            .codes
            .unconsumed_notices(&["3072", "3076", "3920", "3955", "3956", "3957"]);
        Ok(Completed {
            value: media,
            notices,
        })
    }
}

/// Active FinTS 3.0 dialog supporting caller-driven SCA continuation and cross-process
/// [`Dialog::freeze`]/[`Dialog::thaw`].
pub struct Dialog {
    client: BankClient,
    creds: Credentials,
    core: DialogCore,
    session_state: SessionState,
    bpd: Option<Bpd>,
    upd: Option<Upd>,
    accounts: Vec<Account>,
    pending_job: Option<PendingJobState>,
    last_activity_at: Timestamp,
}

impl fmt::Debug for Dialog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dialog")
            .field("dialog_id", &"****")
            .field("next_message_number", &self.core.next_message_number())
            .field("ended", &self.core.is_ended())
            .field("accounts_count", &self.accounts.len())
            .field("has_pending_job", &self.pending_job.is_some())
            .finish_non_exhaustive()
    }
}

impl Dialog {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_open(
        client: BankClient,
        creds: Credentials,
        core: DialogCore,
        session_state: SessionState,
        bpd: Option<Bpd>,
        upd: Option<Upd>,
        accounts: Vec<Account>,
        pending_job: Option<PendingJobState>,
        last_activity_at: Timestamp,
    ) -> Self {
        Self {
            client,
            creds,
            core,
            session_state,
            bpd,
            upd,
            accounts,
            pending_job,
            last_activity_at,
        }
    }

    /// Accounts derived from the dialog's BPD and UPD.
    #[must_use]
    pub fn accounts(&self) -> &[Account] {
        &self.accounts
    }

    /// Parsed Bank Parameter Data (BPD) active on this dialog, if available.
    #[must_use]
    pub fn bpd(&self) -> Option<&Bpd> {
        self.bpd.as_ref()
    }

    /// Snapshot of the current [`SessionState`] for caller persistence.
    #[must_use]
    pub fn session_state(&self) -> SessionState {
        self.session_state.clone()
    }

    /// Returns `true` if this dialog has ended or was aborted by the bank (`9800`).
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.core.is_ended()
    }

    /// Submit a user-entered TAN for a pending [`Step::NeedTan`] challenge.
    ///
    /// Sends `HKTAN` process `2` with `HNSHA` carrying `<pin>:<tan>`:
    /// - On retryable `9941` (order still alive), returns [`Step::NeedTan`] with
    ///   `challenge.rejected = Some(...)` so the caller can re-prompt.
    /// - On `9800` or fatal `9xxx`, clears the pending job (and marks the dialog ended on `9800`).
    /// - On success, completes the pending job and returns [`Step::Done`].
    pub async fn submit_tan<T: ResumableJob>(
        &mut self,
        resume: Resume<T>,
        tan: &Tan,
    ) -> Result<Step<T>> {
        let (hktan_version, task_ref_str) = self.validate_resume(&resume)?;
        let hktan_seg = HktanRequest::process_2(hktan_version, &task_ref_str).encode()?;

        let resp = self
            .core
            .exchange_with_quirks(&self.client, &self.creds, &[hktan_seg], Some(tan))
            .await?;
        self.last_activity_at = self.client.clock().now();

        if is_9941_retryable(&resp.codes) {
            let rejection = extract_9941_rejection(&resp.codes);
            let maybe_hitan = resp
                .segments
                .iter()
                .find(|s| s.code == "HITAN")
                .map(decode_hitan)
                .transpose()?;
            let tan_method = self
                .bpd
                .as_ref()
                .and_then(|b| b.tan_method(self.core.security_function()));
            let now = self.last_activity_at;

            let Some(pending) = self.pending_job.as_mut() else {
                return Err(FinTSError::InvalidState(
                    "pending TAN state unexpectedly absent".into(),
                ));
            };

            if let Some(hitan) = maybe_hitan
                && hitan.task_reference.is_some()
            {
                let mut refreshed = build_challenge(&hitan, &resp.codes, tan_method, now)?;
                refreshed.rejected = rejection;
                pending.tan_mut().task_reference = refreshed.task_reference.clone();
                pending.tan_mut().challenge = refreshed;
            } else {
                pending.tan_mut().challenge.rejected = rejection;
            }

            let challenge = pending.challenge().clone();
            let next_resume = Resume::new(
                self.core.dialog_id().to_owned(),
                pending.task_reference().clone(),
            );
            return Ok(Step::NeedTan {
                challenge,
                resume: next_resume,
            });
        }

        if let Some(bank_err) = resp.codes.to_bank_error() {
            self.pending_job = None;
            return Err(FinTSError::Bank(Box::new(bank_err)));
        }

        if is_tan_challenge(&resp.codes)
            && !is_sca_exempt(&resp.codes)
            && let Some(hitan_seg) = resp.segments.iter().find(|s| s.code == "HITAN")
        {
            let hitan = decode_hitan(hitan_seg)?;
            if hitan.task_reference.is_some() {
                let tan_method = self
                    .bpd
                    .as_ref()
                    .and_then(|b| b.tan_method(self.core.security_function()));
                let challenge =
                    build_challenge(&hitan, &resp.codes, tan_method, self.last_activity_at)?;
                if let Some(pending) = self.pending_job.as_mut() {
                    pending.tan_mut().task_reference = challenge.task_reference.clone();
                    pending.tan_mut().challenge = challenge.clone();
                }
                let next_resume = Resume::new(
                    self.core.dialog_id().to_owned(),
                    challenge.task_reference.clone(),
                );
                return Ok(Step::NeedTan {
                    challenge,
                    resume: next_resume,
                });
            }
        }

        let pending = self.pending_job.take().ok_or_else(|| {
            FinTSError::InvalidState("pending TAN state unexpectedly absent".into())
        })?;
        let completed = T::complete_from_response(self, pending, resp)?;
        Ok(Step::Done(completed))
    }

    /// Poll a pending decoupled pushTAN challenge (`HKTAN:7` process `S`, or `HKTAN:6` process `2`).
    ///
    /// Enforces the bank's `HITANS` `max_polls` limit **before** transmitting a request,
    /// returning [`FinTSError::DecoupledMaxPolls`] without sending over the transport.
    pub async fn poll<T: ResumableJob>(&mut self, resume: Resume<T>) -> Result<Step<T>> {
        let (hktan_version, task_ref_str) = self.validate_resume(&resume)?;

        if let Some(pending) = self.pending_job.as_ref()
            && let Some(max_polls) = pending.tan().max_polls
            && pending.polls_used() >= max_polls
        {
            return Err(FinTSError::DecoupledMaxPolls { max_polls });
        }

        let hktan_seg = if hktan_version >= 7 {
            HktanRequest::process_s(hktan_version, &task_ref_str).encode()?
        } else {
            HktanRequest::process_2(hktan_version, &task_ref_str).encode()?
        };

        let resp = self
            .core
            .exchange_with_quirks(&self.client, &self.creds, &[hktan_seg], None)
            .await?;
        self.last_activity_at = self.client.clock().now();

        if let Some(bank_err) = resp.codes.to_bank_error() {
            self.pending_job = None;
            return Err(FinTSError::Bank(Box::new(bank_err)));
        }

        if is_decoupled_pending(&resp.codes) {
            let maybe_hitan = resp
                .segments
                .iter()
                .find(|s| s.code == "HITAN")
                .map(decode_hitan)
                .transpose()?;

            let Some(pending) = self.pending_job.as_mut() else {
                return Err(FinTSError::InvalidState(
                    "pending TAN state unexpectedly absent".into(),
                ));
            };

            let meta = pending.tan_mut();
            meta.polls_used = meta.polls_used.saturating_add(1);
            meta.challenge.not_before = meta
                .wait_before_next_poll
                .and_then(|secs| add_wait_secs(self.last_activity_at, secs));
            meta.challenge.polls_remaining = meta
                .max_polls
                .map(|max| max.saturating_sub(meta.polls_used));

            if let Some(hitan) = maybe_hitan {
                if let Some(new_ref) = hitan.task_reference.as_deref()
                    && let Ok(parsed_ref) = TaskReference::new(new_ref)
                {
                    meta.task_reference = parsed_ref.clone();
                    meta.challenge.task_reference = parsed_ref;
                }
                if hitan.valid_until.is_some() {
                    meta.challenge.valid_until = hitan.valid_until;
                }
            }

            let challenge = meta.challenge.clone();
            let next_resume = Resume::new(
                self.core.dialog_id().to_owned(),
                meta.task_reference.clone(),
            );
            return Ok(Step::NeedTan {
                challenge,
                resume: next_resume,
            });
        }

        let pending = self.pending_job.take().ok_or_else(|| {
            FinTSError::InvalidState("pending TAN state unexpectedly absent".into())
        })?;
        let completed = T::complete_from_response(self, pending, resp)?;
        Ok(Step::Done(completed))
    }

    /// Cancel an active pending TAN or decoupled pushTAN task (`HKTAN` with `DE 7 = J`).
    pub async fn cancel<T: ResumableJob>(&mut self, resume: Resume<T>) -> Result<CancelOutcome> {
        if self.core.is_ended() {
            self.pending_job = None;
            return Ok(CancelOutcome::DialogEnded);
        }

        let (hktan_version, task_ref_str) = self.validate_resume(&resume)?;
        let cancel_allowed = self
            .pending_job
            .as_ref()
            .is_some_and(PendingJobState::cancel_allowed);

        if !cancel_allowed {
            self.pending_job = None;
            return Ok(CancelOutcome::NotSupportedByBank);
        }

        let hktan_seg = HktanRequest::cancel(hktan_version, &task_ref_str).encode()?;
        let resp = self
            .core
            .exchange_with_quirks(&self.client, &self.creds, &[hktan_seg], None)
            .await?;
        self.last_activity_at = self.client.clock().now();
        self.pending_job = None;

        if self.core.is_ended() || resp.codes.has_code("9800") {
            return Ok(CancelOutcome::DialogEnded);
        }

        if let Some(bank_err) = resp.codes.to_bank_error() {
            return Err(FinTSError::Bank(Box::new(bank_err)));
        }

        Ok(CancelOutcome::Cancelled)
    }

    /// Freeze this active dialog into a serializable [`PausedDialog`] snapshot.
    ///
    /// Consumes `self` by value so the old [`Dialog`] cannot reuse `message_number`, and drops
    /// the in-memory [`Credentials`] (zeroizing the `Pin`).
    pub fn freeze(self) -> Result<PausedDialog> {
        if self.core.is_ended() || self.core.dialog_id() == "0" {
            return Err(FinTSError::InvalidState(
                "cannot freeze an ended or uninitialized FinTS dialog".into(),
            ));
        }

        let expires_at = self
            .bpd
            .as_ref()
            .and_then(|b| b.min_timeout.or(b.max_timeout))
            .and_then(|secs| add_wait_secs(self.last_activity_at, secs));

        let mut session_state = self.session_state;
        if session_state.upd_version == 0 {
            session_state.upd_wire = None;
        }

        Ok(PausedDialog {
            format: PAUSED_DIALOG_FORMAT.to_owned(),
            blz: self.client.blz().clone(),
            url: self.client.url().to_owned(),
            user_id: self.creds.user_id.clone(),
            dialog_id: self.core.dialog_id().to_owned(),
            next_message_number: self.core.next_message_number(),
            security_function: self.core.security_function().clone(),
            session_state,
            pending_job: self.pending_job,
            last_activity_at: self.last_activity_at,
            expires_at,
        })
    }

    /// Reconstruct an active [`Dialog`] (and any pending typed [`PendingResume`]) from a
    /// [`PausedDialog`] frozen earlier in the same or another process.
    ///
    /// Verifies format tags and requires exact match on `blz`, `url`, and `user_id`
    /// ([`FinTSError::ThawMismatch`] on any mismatch).
    pub fn thaw(
        paused: PausedDialog,
        client: &BankClient,
        creds: &Credentials,
    ) -> Result<(Self, Option<PendingResume>)> {
        if paused.format != PAUSED_DIALOG_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported paused dialog format '{}', expected '{PAUSED_DIALOG_FORMAT}'",
                paused.format
            )));
        }
        if paused.session_state.format != SESSION_STATE_FORMAT {
            return Err(FinTSError::StateFormat(format!(
                "unsupported session state format '{}', expected '{SESSION_STATE_FORMAT}'",
                paused.session_state.format
            )));
        }
        if paused.blz != *client.blz() {
            return Err(FinTSError::ThawMismatch(format!(
                "paused dialog BLZ ({}) does not match BankClient BLZ ({})",
                paused.blz,
                client.blz()
            )));
        }
        if paused.url != client.url() {
            return Err(FinTSError::ThawMismatch(
                "paused dialog URL does not match BankClient URL".into(),
            ));
        }
        if paused.user_id != creds.user_id {
            return Err(FinTSError::ThawMismatch(
                "paused dialog user_id does not match supplied Credentials".into(),
            ));
        }
        if paused.dialog_id.trim().is_empty() || paused.dialog_id == "0" {
            return Err(FinTSError::StateFormat(
                "paused dialog contains an invalid dialog_id".into(),
            ));
        }
        if paused.next_message_number < 2 {
            return Err(FinTSError::StateFormat(format!(
                "paused dialog next_message_number must be >= 2, got {}",
                paused.next_message_number
            )));
        }

        let bpd = paused.session_state.bpd()?;
        let upd = paused.session_state.upd()?;
        let accounts = match (&bpd, &upd) {
            (Some(b), Some(u)) => accounts_from_upd(b, u),
            _ => Vec::new(),
        };

        let pending_resume = paused.pending_job.as_ref().map(|job| match job {
            PendingJobState::Open { tan } => PendingResume::Open(Resume::new(
                paused.dialog_id.clone(),
                tan.task_reference.clone(),
            )),
            PendingJobState::TanMedia { tan, .. } => PendingResume::TanMedia(Resume::new(
                paused.dialog_id.clone(),
                tan.task_reference.clone(),
            )),
        });

        let core = DialogCore::from_paused(
            paused.dialog_id,
            paused.next_message_number,
            paused.security_function,
            paused.session_state.system_id.clone(),
        );

        let dialog = Self {
            client: client.clone(),
            creds: creds.clone(),
            core,
            session_state: paused.session_state,
            bpd,
            upd,
            accounts,
            pending_job: paused.pending_job,
            last_activity_at: paused.last_activity_at,
        };

        Ok((dialog, pending_resume))
    }

    /// Cleanly terminate this FinTS dialog by sending `HKEND:1` (if not already ended)
    /// and return the latest [`SessionState`].
    pub async fn end(mut self) -> Result<SessionState> {
        if !self.core.is_ended() {
            self.core.send_hkend(&self.client, &self.creds).await?;
        }
        Ok(self.session_state)
    }

    fn validate_resume<T: ResumableJob>(&self, resume: &Resume<T>) -> Result<(u16, String)> {
        if self.core.is_ended() {
            return Err(FinTSError::InvalidState(
                "cannot continue TAN on an ended FinTS dialog".into(),
            ));
        }
        let Some(pending) = self.pending_job.as_ref() else {
            return Err(FinTSError::InvalidState(
                "dialog has no pending TAN challenge".into(),
            ));
        };
        if !T::matches_pending(pending) {
            return Err(FinTSError::InvalidState(
                "Resume token job type does not match active pending job".into(),
            ));
        }
        if resume.dialog_id() != self.core.dialog_id() {
            return Err(FinTSError::InvalidState(
                "Resume token dialog_id does not match active dialog".into(),
            ));
        }
        if resume.task_reference() != pending.task_reference() {
            return Err(FinTSError::InvalidState(
                "Resume token task_reference does not match active pending TAN challenge".into(),
            ));
        }
        Ok((
            pending.hktan_version(),
            pending.task_reference().as_str().to_owned(),
        ))
    }

    pub(crate) fn apply_response_updates(
        &mut self,
        segments: &[RawSegment],
        codes: &ResponseCodes,
    ) -> Result<()> {
        let (maybe_bpd, maybe_upd) = apply_param_updates(
            &mut self.session_state,
            segments,
            codes,
            self.client.clock().now(),
        )?;
        if let Some(bpd) = maybe_bpd {
            self.bpd = Some(bpd);
        }
        if let Some(upd) = maybe_upd {
            self.upd = Some(upd);
        }
        if let (Some(bpd), Some(upd)) = (&self.bpd, &self.upd) {
            self.accounts = accounts_from_upd(bpd, upd);
        }
        Ok(())
    }
}
