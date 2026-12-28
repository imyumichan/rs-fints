//! Statement and transaction fetch job (`HKCAZ:1` CAMT.052 and `HKKAZ:5–7` MT940)
//! with `3040` pagination, cycle detection, partial-failure preservation, and mid-pagination TAN.

use std::collections::HashSet;

use jiff::Span;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, OrderKind, Result};
use crate::formats::camt052::parse_camt052;
use crate::formats::mt940::parse_mt940;
use crate::formats::{
    FetchCompleteness, RawDocument, StatementFormat, StatementResult, Transaction,
    clear_colliding_booking_ids,
};
use crate::jobs::{Completed, Dialog, Step};
use crate::protocol::ExchangeResponse;
use crate::protocol::session::{PendingJobState, PendingTransactionsState};
use crate::protocol::tan::{is_sca_exempt, is_tan_challenge};
use crate::segments::transactions::{decode_hicaz, decode_hikaz, encode_hkcaz, encode_hkkaz};
use crate::types::{Account, DateRange};

/// Caller-supplied options controlling pagination and format preference for [`Dialog::transactions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FetchOptions {
    /// Maximum number of FinTS pagination pages (`3040`) to fetch (default: `100`).
    pub max_pages: usize,
    /// Optional bank-side entry limit per page (`HKCAZ` DE 6 / `HKKAZ` DE 5).
    pub max_entries: Option<u32>,
    /// Optional explicit statement format preference (`Camt052` or `Mt940`).
    pub prefer_format: Option<StatementFormat>,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            max_pages: 100,
            max_entries: None,
            prefer_format: None,
        }
    }
}

enum PageOutcome {
    Continue,
    Done,
    PartialFailure(String),
}

impl Dialog {
    /// Fetch booked and pending transactions for `account` over `range` (`HKCAZ:1` or `HKKAZ:5–7`).
    ///
    /// - Prefers `HKCAZ:1` (CAMT.052) when BPD advertises `HICAZS` with a supported
    ///   `camt.052.001.02`–`.08` descriptor (unless `options.prefer_format == Some(Mt940)`),
    ///   falling back to `HKKAZ:5–7` (MT940).
    /// - Follows `3040` touchdown pagination up to `options.max_pages` with cycle detection.
    /// - Preserves already-fetched pages in [`FetchCompleteness::PartialFailure`] if page $k > 1$
    ///   fails due to a bank error, transport error, cycle, or page cap.
    /// - Supports `9075` single retry + learning, `3076` exemption, and TAN pause/resume
    ///   (including `freeze`/`thaw`) on page 1 or any subsequent page.
    ///
    /// # Errors
    ///
    /// - [`FinTSError::PaginationLimitExceeded`] if `options.max_pages == 0`.
    /// - [`FinTSError::InvalidConfig`] if `options.prefer_format` is `Some(StatementFormat::Mt942)`.
    /// - [`FinTSError::InvalidState`] or [`FinTSError::NoBpd`] if the dialog is ended, has a
    ///   pending TAN, or lacks BPD.
    /// - [`FinTSError::VersionMismatch`] or [`FinTSError::UnsupportedOperation`] if no
    ///   supported statement format/version is advertised in BPD.
    /// - [`FinTSError::Bank`], [`FinTSError::Transport`], or [`FinTSError::Parse`] if page 1
    ///   fails (failures on page $k > 1$ return `Ok(Step::Done(...))` with
    ///   [`FetchCompleteness::PartialFailure`] so prior pages are not lost).
    pub async fn transactions(
        &mut self,
        account: &Account,
        range: DateRange,
        options: FetchOptions,
    ) -> Result<Step<StatementResult>> {
        if options.max_pages == 0 {
            return Err(FinTSError::PaginationLimitExceeded { max_pages: 0 });
        }

        if options.prefer_format == Some(StatementFormat::Mt942) {
            return Err(FinTSError::InvalidConfig(
                "StatementFormat::Mt942 cannot be requested directly; pending entries are returned alongside Camt052 or Mt940"
                    .into(),
            ));
        }

        let (format, segment_version, camt_descriptor, days_stored) = {
            let bpd = self.ensure_ready_for_order()?;
            select_statement_format(bpd, options.prefer_format)?
        };

        let state = PendingTransactionsState {
            account: account.clone(),
            range,
            options,
            format,
            segment_version,
            camt_descriptor,
            days_stored,
            raw_documents: Vec::new(),
            pages_fetched: 0,
            seen_touchdowns: Vec::new(),
            current_touchdown: None,
            notices: Vec::new(),
        };

        drive_transactions_loop(self, state).await
    }
}

fn select_statement_format(
    bpd: &crate::protocol::params::Bpd,
    prefer: Option<StatementFormat>,
) -> Result<(StatementFormat, u16, Option<String>, Option<u32>)> {
    match prefer {
        Some(StatementFormat::Mt940) => {
            let ver = bpd.negotiate_version(OrderKind::Mt940Transactions)?;
            Ok((StatementFormat::Mt940, ver, None, bpd.days_stored_mt940()))
        }
        Some(StatementFormat::Camt052) => {
            let ver = bpd.negotiate_version(OrderKind::CamtTransactions)?;
            let desc = bpd
                .select_supported_camt052_descriptor()
                .ok_or_else(|| {
                    FinTSError::UnsupportedOperation(
                        "bank HICAZS does not advertise a supported camt.052.001.02-.08 descriptor"
                            .into(),
                    )
                })?
                .to_owned();
            Ok((
                StatementFormat::Camt052,
                ver,
                Some(desc),
                bpd.days_stored_camt(),
            ))
        }
        Some(StatementFormat::Mt942) => Err(FinTSError::InvalidConfig(
            "StatementFormat::Mt942 cannot be requested directly".into(),
        )),
        None => {
            if let Ok(ver) = bpd.negotiate_version(OrderKind::CamtTransactions)
                && let Some(desc) = bpd.select_supported_camt052_descriptor()
            {
                return Ok((
                    StatementFormat::Camt052,
                    ver,
                    Some(desc.to_owned()),
                    bpd.days_stored_camt(),
                ));
            }
            let ver = bpd.negotiate_version(OrderKind::Mt940Transactions)?;
            Ok((StatementFormat::Mt940, ver, None, bpd.days_stored_mt940()))
        }
    }
}

pub(crate) async fn drive_transactions_loop(
    dialog: &mut Dialog,
    mut state: PendingTransactionsState,
) -> Result<Step<StatementResult>> {
    loop {
        let include_national = dialog
            .bpd()
            .is_some_and(crate::protocol::params::Bpd::national_account_allowed);

        let (order_code, order_seg) = match state.format {
            StatementFormat::Camt052 => {
                let desc = state.camt_descriptor.as_deref().ok_or_else(|| {
                    FinTSError::InvalidState("missing CAMT descriptor for HKCAZ".into())
                })?;
                let seg = encode_hkcaz(
                    &state.account,
                    include_national,
                    desc,
                    state.range,
                    state.options.max_entries,
                    state.current_touchdown.as_deref(),
                )?;
                ("HKCAZ", seg)
            }
            StatementFormat::Mt940 | StatementFormat::Mt942 => {
                let seg = encode_hkkaz(
                    state.segment_version,
                    &state.account,
                    include_national,
                    state.range,
                    state.options.max_entries,
                    state.current_touchdown.as_deref(),
                )?;
                ("HKKAZ", seg)
            }
        };

        let (resp, negotiated_hktan_ver) = match dialog
            .send_order_with_9075_retry(order_code, order_seg)
            .await
        {
            Ok(pair) => pair,
            Err(err) => {
                if state.pages_fetched > 0 {
                    return finalize_transactions(dialog, state, Some(err.to_string()));
                }
                return Err(err);
            }
        };

        if let Some(bank_err) = resp.codes.to_bank_error() {
            if state.pages_fetched > 0 {
                return finalize_transactions(dialog, state, Some(bank_err.to_string()));
            }
            return Err(FinTSError::Bank(Box::new(bank_err)));
        }

        if is_tan_challenge(&resp.codes) && !is_sca_exempt(&resp.codes) {
            let tan = match dialog.build_pending_tan_meta(&resp, negotiated_hktan_ver) {
                Ok(tan) => tan,
                Err(err) => {
                    if state.pages_fetched > 0 {
                        return finalize_transactions(dialog, state, Some(err.to_string()));
                    }
                    return Err(err);
                }
            };
            let pending = PendingJobState::Transactions { tan, state };
            return Ok(dialog.set_pending_job(pending));
        }

        match ingest_page_response(dialog, &mut state, resp)? {
            PageOutcome::Continue => {}
            PageOutcome::Done => return finalize_transactions(dialog, state, None),
            PageOutcome::PartialFailure(err_msg) => {
                return finalize_transactions(dialog, state, Some(err_msg));
            }
        }
    }
}

pub(crate) async fn resume_transactions_after_tan(
    dialog: &mut Dialog,
    mut state: PendingTransactionsState,
    resp: ExchangeResponse,
) -> Result<Step<StatementResult>> {
    match ingest_page_response(dialog, &mut state, resp)? {
        PageOutcome::Continue => drive_transactions_loop(dialog, state).await,
        PageOutcome::Done => finalize_transactions(dialog, state, None),
        PageOutcome::PartialFailure(err_msg) => finalize_transactions(dialog, state, Some(err_msg)),
    }
}

fn ingest_page_response(
    dialog: &mut Dialog,
    state: &mut PendingTransactionsState,
    resp: ExchangeResponse,
) -> Result<PageOutcome> {
    if let Err(err) = dialog.apply_response_updates(&resp.segments, &resp.codes) {
        if state.pages_fetched > 0 {
            return Ok(PageOutcome::PartialFailure(err.to_string()));
        }
        return Err(err);
    }
    state.notices.extend(
        resp.codes
            .unconsumed_notices(&["3040", "3072", "3076", "3920", "3955", "3956", "3957"]),
    );

    let mut page_docs = Vec::new();
    let extract_res: Result<()> = (|| {
        match state.format {
            StatementFormat::Camt052 => {
                for seg in resp.segments.iter().filter(|s| s.code == "HICAZ") {
                    let hicaz = decode_hicaz(seg)?;
                    for xml in hicaz.booked_xmls {
                        page_docs.push(RawDocument {
                            format: StatementFormat::Camt052,
                            pending: false,
                            bytes: xml,
                        });
                    }
                    if let Some(xml) = hicaz.pending_xml {
                        page_docs.push(RawDocument {
                            format: StatementFormat::Camt052,
                            pending: true,
                            bytes: xml,
                        });
                    }
                }
            }
            StatementFormat::Mt940 | StatementFormat::Mt942 => {
                for seg in resp.segments.iter().filter(|s| s.code == "HIKAZ") {
                    let hikaz = decode_hikaz(seg)?;
                    if let Some(bytes) = hikaz.booked_mt940 {
                        page_docs.push(RawDocument {
                            format: StatementFormat::Mt940,
                            pending: false,
                            bytes,
                        });
                    }
                    if let Some(bytes) = hikaz.pending_mt942 {
                        page_docs.push(RawDocument {
                            format: StatementFormat::Mt942,
                            pending: true,
                            bytes,
                        });
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = extract_res {
        if state.pages_fetched > 0 {
            return Ok(PageOutcome::PartialFailure(err.to_string()));
        }
        return Err(err);
    }

    state.raw_documents.extend(page_docs);
    state.pages_fetched += 1;

    let Some(next_td) = resp.codes.touchdown_point() else {
        if resp.codes.has_code("3040") {
            return Ok(PageOutcome::PartialFailure(
                "bank returned 3040 without a touchdown token".into(),
            ));
        }
        return Ok(PageOutcome::Done);
    };

    let seen: HashSet<&str> = state.seen_touchdowns.iter().map(String::as_str).collect();
    if seen.contains(next_td) {
        return Ok(PageOutcome::PartialFailure(
            FinTSError::PaginationCycle.to_string(),
        ));
    }

    if state.pages_fetched >= state.options.max_pages {
        return Ok(PageOutcome::PartialFailure(
            FinTSError::PaginationLimitExceeded {
                max_pages: state.options.max_pages,
            }
            .to_string(),
        ));
    }

    state.seen_touchdowns.push(next_td.to_owned());
    state.current_touchdown = Some(next_td.to_owned());
    Ok(PageOutcome::Continue)
}

fn finalize_transactions(
    dialog: &Dialog,
    state: PendingTransactionsState,
    partial_error: Option<String>,
) -> Result<Step<StatementResult>> {
    let booking_id_source = dialog.client().profile().booking_id_source;
    let mut transactions: Vec<Transaction> = Vec::new();

    match state.format {
        StatementFormat::Camt052 => {
            for doc in &state.raw_documents {
                let parsed = parse_camt052(&doc.bytes, doc.pending, booking_id_source)?;
                transactions.extend(parsed);
            }
            clear_colliding_booking_ids(&mut transactions);
        }
        StatementFormat::Mt940 | StatementFormat::Mt942 => {
            // Concatenate all booked MT940 chunks into one buffer BEFORE parsing so
            // entries split mid-tag across 3040 pages parse seamlessly.
            let mut booked_buf = Vec::new();
            let mut pending_buf = Vec::new();
            for doc in &state.raw_documents {
                if doc.pending || doc.format == StatementFormat::Mt942 {
                    pending_buf.extend_from_slice(&doc.bytes);
                } else {
                    booked_buf.extend_from_slice(&doc.bytes);
                }
            }
            if !booked_buf.is_empty() {
                transactions.extend(parse_mt940(&booked_buf, false)?);
            }
            if !pending_buf.is_empty() {
                transactions.extend(parse_mt940(&pending_buf, true)?);
            }
        }
    }

    let completeness = if let Some(error) = partial_error {
        FetchCompleteness::PartialFailure {
            pages_fetched: state.pages_fetched,
            error,
        }
    } else if let (Some(from_date), Some(days_stored)) = (state.range.from(), state.days_stored) {
        let today = dialog.client().clock().now().to_zoned(TimeZone::UTC).date();
        let horizon = today
            .checked_sub(Span::new().days(i64::from(days_stored)))
            .ok();
        if horizon.is_some_and(|h| from_date < h) {
            FetchCompleteness::TruncatedByBankHistory { days_stored }
        } else {
            FetchCompleteness::Complete
        }
    } else {
        FetchCompleteness::Complete
    };

    Ok(Step::Done(Completed {
        value: StatementResult {
            transactions,
            raw_documents: state.raw_documents,
            completeness,
        },
        notices: state.notices,
    }))
}
