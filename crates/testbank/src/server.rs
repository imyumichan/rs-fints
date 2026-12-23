//! Strict in-process FinTS 3.0 responder implementing [`rs_fints::Transport`].

use std::collections::HashMap;
use std::sync::Mutex;

use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{BoxFuture, Transport, TransportError, TransportErrorKind};

use crate::fixtures::{LoginScaMode, TestBankConfig};

/// Summary of a validated incoming request recorded by [`TestBank`].
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    /// Dialog ID from `HNHBK` DE 3.
    pub dialog_id: String,
    /// Message sequence number from `HNHBK` DE 4.
    pub message_number: u32,
    /// Security function from `HNSHK` DE 2.
    pub security_function: String,
    /// Business segment codes received inside `HNVSD` (excluding `HNSHK`/`HNSHA`).
    pub business_segments: Vec<String>,
    /// Customer ID transmitted in `HKIDN` DE 2, if present.
    pub hkidn_customer_id: Option<String>,
    /// `HKTAN` DE 1 (`TAN-Prozess`), if an `HKTAN` segment was present.
    pub hktan_process: Option<String>,
    /// `HKTAN` DE 2 (`order_code`), if an `HKTAN` segment was present.
    pub hktan_order_code: Option<String>,
    /// `HKTAN` DE 11 (`tan_medium_name`), if an `HKTAN` segment was present.
    pub hktan_medium: Option<String>,
    /// Submitted TAN extracted from `HNSHA` DE 3 (`<pin>:<tan>`), if present.
    pub submitted_tan: Option<String>,
}

#[derive(Debug)]
enum PendingTaskKind {
    ManualTan {
        expected_tan: String,
        wrong_attempts: u32,
        max_wrong_attempts: u32,
    },
    Decoupled {
        polls_seen: u32,
        pending_polls: u32,
    },
}

#[derive(Debug)]
struct PendingTask {
    task_reference: String,
    hktan_version: u16,
    user_id: String,
    kind: PendingTaskKind,
}

#[derive(Debug)]
struct ActiveDialog {
    expected_msg_num: u32,
    ended: bool,
    pending_task: Option<PendingTask>,
}

#[derive(Debug, Default)]
struct ServerState {
    next_dialog_seq: u32,
    dialogs: HashMap<String, ActiveDialog>,
    recorded: Vec<RecordedRequest>,
}

/// Strict in-process FinTS 3.0 server for offline protocol and dialog tests.
///
/// Validates:
/// - `HNHBK:1:3` declared byte length matches exact message length
/// - `HNVSK:998:3` and `HNVSD:999:1` framing
/// - `HNSHK:2:4`, sequential business segments `3..=K`, `HNSHA:<K+1>:2`, and `HNHBS:<K+2>:1`
/// - Matching `HNSHK`/`HNSHA` control reference
/// - Dialog ID lifecycle and monotonically incrementing message numbers
/// - PIN verification (responds with `9942` on wrong PIN)
pub struct TestBank {
    config: TestBankConfig,
    state: Mutex<ServerState>,
}

impl TestBank {
    /// Create a new [`TestBank`] using the provided [`TestBankConfig`].
    #[must_use]
    pub fn new(config: TestBankConfig) -> Self {
        Self {
            config,
            state: Mutex::new(ServerState::default()),
        }
    }

    /// Return a snapshot of all recorded incoming requests.
    #[must_use]
    pub fn recorded_requests(&self) -> Vec<RecordedRequest> {
        self.state
            .lock()
            .map(|s| s.recorded.clone())
            .unwrap_or_default()
    }

    /// Returns `true` if every started dialog was closed via `HKEND`.
    #[must_use]
    pub fn all_dialogs_ended(&self) -> bool {
        self.state
            .lock()
            .map(|s| !s.dialogs.is_empty() && s.dialogs.values().all(|d| d.ended))
            .unwrap_or(false)
    }

    fn handle_message(&self, raw: &[u8]) -> Result<Vec<u8>, TransportError> {
        let outer = tokenize(raw).map_err(|e| {
            TransportError::new(
                TransportErrorKind::Other,
                format!("testbank: invalid outer FinTS syntax: {e}"),
            )
        })?;

        let hnhbk = outer
            .first()
            .filter(|s| s.code == "HNHBK" && s.number == 1 && s.version == 3)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "testbank: missing HNHBK:1:3")
            })?;

        let declared_len: usize = hnhbk
            .element(0)
            .and_then(Element::as_text)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: invalid HNHBK declared length",
                )
            })?;
        if declared_len != raw.len() {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "testbank: HNHBK declared length {declared_len} != actual length {}",
                    raw.len()
                ),
            ));
        }

        let req_dialog_id = hnhbk
            .element(2)
            .and_then(Element::as_text)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "testbank: missing dialog_id")
            })?
            .to_owned();
        let req_msg_num: u32 = hnhbk
            .element(3)
            .and_then(Element::as_text)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: invalid message_number",
                )
            })?;

        let _hnvsk = outer
            .get(1)
            .filter(|s| s.code == "HNVSK" && s.number == 998 && s.version == 3)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "testbank: missing HNVSK:998:3")
            })?;

        let hnvsd = outer
            .get(2)
            .filter(|s| s.code == "HNVSD" && s.number == 999 && s.version == 1)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "testbank: missing HNVSD:999:1")
            })?;

        let inner_bytes = hnvsd
            .element(0)
            .and_then(Element::as_binary)
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: HNVSD missing binary payload",
                )
            })?;

        let inner = tokenize(inner_bytes).map_err(|e| {
            TransportError::new(
                TransportErrorKind::Other,
                format!("testbank: invalid inner FinTS syntax: {e}"),
            )
        })?;

        if inner.len() < 3 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "testbank: inner message must contain HNSHK, >=1 business segment, and HNSHA",
            ));
        }

        let hnshk = &inner[0];
        if hnshk.code != "HNSHK" || hnshk.number != 2 || hnshk.version != 4 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "testbank: first inner segment must be HNSHK:2:4",
            ));
        }

        let sec_func = hnshk
            .element(1)
            .and_then(Element::as_text)
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: HNSHK missing security function",
                )
            })?
            .to_owned();
        let sh_ctrl_ref = hnshk
            .element(2)
            .and_then(Element::as_text)
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: HNSHK missing control_ref",
                )
            })?;

        let expected_last_inner_num = u16::try_from(inner.len() + 1).map_err(|_| {
            TransportError::new(TransportErrorKind::Other, "testbank: segment count overflow")
        })?;
        for (i, seg) in inner.iter().enumerate() {
            let expected_num = u16::try_from(i + 2).map_err(|_| {
                TransportError::new(TransportErrorKind::Other, "testbank: segment num overflow")
            })?;
            if seg.number != expected_num {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "testbank: inner segment {} has number {}, expected {expected_num}",
                        seg.code, seg.number
                    ),
                ));
            }
        }

        let hnsha = inner.last().ok_or_else(|| {
            TransportError::new(TransportErrorKind::Other, "testbank: missing HNSHA")
        })?;
        if hnsha.code != "HNSHA" || hnsha.version != 2 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "testbank: last inner segment must be HNSHA:<N>:2",
            ));
        }
        let ha_ctrl_ref = hnsha
            .element(0)
            .and_then(Element::as_text)
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: HNSHA missing control_ref",
                )
            })?;
        if sh_ctrl_ref != ha_ctrl_ref {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "testbank: HNSHK/HNSHA control_ref mismatch",
            ));
        }

        let hnhbs = outer.get(3).filter(|s| s.code == "HNHBS" && s.version == 1).ok_or_else(|| {
            TransportError::new(TransportErrorKind::Other, "testbank: missing HNHBS")
        })?;
        if hnhbs.number != expected_last_inner_num + 1 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "testbank: HNHBS segment number {} != last_inner_seg_num + 1 ({})",
                    hnhbs.number,
                    expected_last_inner_num + 1
                ),
            ));
        }

        let business = &inner[1..inner.len() - 1];
        let business_codes: Vec<String> = business.iter().map(|s| s.code.clone()).collect();

        // Extract PIN and optional TAN from HNSHA DE 3 (text `<pin>` or group `[<pin>, <tan>]`)
        let (submitted_pin, submitted_tan) = match hnsha.element(2) {
            Some(Element::Text(p)) => (p.as_str(), None),
            Some(Element::Group(items)) => (
                items.first().and_then(Element::as_text).unwrap_or(""),
                items.get(1).and_then(Element::as_text).map(str::to_owned),
            ),
            _ => ("", None),
        };

        let hkidn_customer_id = business
            .iter()
            .find(|s| s.code == "HKIDN")
            .and_then(|s| s.element(1))
            .and_then(Element::as_text)
            .map(str::to_owned);
        let hktan_seg_opt = business.iter().find(|s| s.code == "HKTAN");
        let hktan_process = hktan_seg_opt
            .and_then(|s| s.element(0))
            .and_then(Element::as_text)
            .map(str::to_owned);
        let hktan_order_code = hktan_seg_opt
            .and_then(|s| s.element(1))
            .and_then(Element::as_text)
            .map(str::to_owned);
        let hktan_medium = hktan_seg_opt
            .and_then(|s| s.element(10))
            .and_then(Element::as_text)
            .map(str::to_owned);

        let mut state = self.state.lock().map_err(|_| {
            TransportError::new(TransportErrorKind::Other, "testbank: mutex poisoned")
        })?;

        let dialog_id = if req_dialog_id == "0" {
            if req_msg_num != 1 {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!("testbank: dialog init must use msg_num 1, got {req_msg_num}"),
                ));
            }
            state.next_dialog_seq += 1;
            let assigned = format!("TB-DLG-{:04}", state.next_dialog_seq);
            state.dialogs.insert(
                assigned.clone(),
                ActiveDialog {
                    expected_msg_num: 2,
                    ended: false,
                    pending_task: None,
                },
            );
            assigned
        } else {
            let dlg = state.dialogs.get_mut(&req_dialog_id).ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!("testbank: unknown dialog_id '{req_dialog_id}'"),
                )
            })?;
            if dlg.ended {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!("testbank: dialog '{req_dialog_id}' already ended"),
                ));
            }
            if dlg.expected_msg_num != req_msg_num {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "testbank: expected msg_num {}, got {req_msg_num}",
                        dlg.expected_msg_num
                    ),
                ));
            }
            dlg.expected_msg_num += 1;
            req_dialog_id.clone()
        };

        state.recorded.push(RecordedRequest {
            dialog_id: dialog_id.clone(),
            message_number: req_msg_num,
            security_function: sec_func,
            business_segments: business_codes,
            hkidn_customer_id,
            hktan_process,
            hktan_order_code,
            hktan_medium,
            submitted_tan: submitted_tan.clone(),
        });

        // Verify PIN
        if submitted_pin != self.config.expected_pin {
            if let Some(dlg) = state.dialogs.get_mut(&dialog_id) {
                dlg.ended = true;
            }
            let hirmg = RawSegment::new(
                "HIRMG",
                2,
                2,
                vec![
                    Element::group(vec![
                        Element::text("9050"),
                        Element::Empty,
                        Element::text("Die Nachricht enthält Fehler."),
                    ]),
                    Element::group(vec![
                        Element::text("9800"),
                        Element::Empty,
                        Element::text("Dialog abgebrochen"),
                    ]),
                ],
            );
            let hirms = RawSegment::new(
                "HIRMS",
                3,
                2,
                vec![Element::group(vec![
                    Element::text("9942"),
                    Element::Empty,
                    Element::text("PIN ungültig."),
                ])],
            )
            .with_reference(business[0].number);
            return build_response_envelope(&dialog_id, req_msg_num, &[hirmg, hirms]);
        }

        // Dispatch HKEND
        if business.len() == 1 && business[0].code == "HKEND" {
            if let Some(dlg) = state.dialogs.get_mut(&dialog_id) {
                dlg.ended = true;
            }
            let hirmg = RawSegment::new(
                "HIRMG",
                2,
                2,
                vec![Element::group(vec![
                    Element::text("0010"),
                    Element::Empty,
                    Element::text("Dialog beendet"),
                ])],
            );
            return build_response_envelope(&dialog_id, req_msg_num, &[hirmg]);
        }

        // Dispatch HKSYN sync dialog
        if let Some(hksyn) = business.iter().find(|s| s.code == "HKSYN") {
            let hkidn = business.iter().find(|s| s.code == "HKIDN");
            let hkvvb = business.iter().find(|s| s.code == "HKVVB");

            let req_user_id = hkidn
                .and_then(|s| s.element(1))
                .and_then(Element::as_text)
                .unwrap_or("testuser");
            let client_bpd_ver: u32 = hkvvb
                .and_then(|s| s.element(0))
                .and_then(Element::as_text)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let client_upd_ver: u32 = hkvvb
                .and_then(|s| s.element(1))
                .and_then(Element::as_text)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);

            let mut resp_segs = Vec::new();
            let mut next_seg_num: u16 = 2;

            let mut hirmg_elems = vec![Element::group(vec![
                Element::text("0010"),
                Element::Empty,
                Element::text("Nachricht entgegengenommen."),
            ])];
            if let Some(new_uid) = &self.config.changed_user_id {
                hirmg_elems.push(Element::group(vec![
                    Element::text("3072"),
                    Element::Empty,
                    Element::text("Benutzerkennung geändert"),
                    Element::text(new_uid.as_str()),
                ]));
            }
            if let Some((code, text)) = &self.config.extra_notice {
                hirmg_elems.push(Element::group(vec![
                    Element::text(code.as_str()),
                    Element::Empty,
                    Element::text(text.as_str()),
                ]));
            }
            resp_segs.push(RawSegment::new("HIRMG", next_seg_num, 2, hirmg_elems));
            next_seg_num += 1;

            let mut hirms_elems = vec![Element::group(vec![
                Element::text("0020"),
                Element::Empty,
                Element::text("Synchronisierung erfolgreich"),
            ])];
            if !self.config.allowed_security_functions.is_empty() {
                let mut g = vec![
                    Element::text("3920"),
                    Element::Empty,
                    Element::text("Zugelassene Zwei-Schritt-Verfahren für den Benutzer."),
                ];
                for sf in &self.config.allowed_security_functions {
                    g.push(Element::text(sf.as_str()));
                }
                hirms_elems.push(Element::group(g));
            }
            resp_segs.push(
                RawSegment::new("HIRMS", next_seg_num, 2, hirms_elems).with_reference(hksyn.number),
            );
            next_seg_num += 1;

            if client_bpd_ver != self.config.bpd_version {
                resp_segs.extend(self.config.build_bpd_segments(&mut next_seg_num));
            }

            if self.config.upd_version == 0 || client_upd_ver != self.config.upd_version {
                resp_segs.extend(self.config.build_upd_segments(req_user_id, &mut next_seg_num));
            }

            resp_segs.push(
                RawSegment::new(
                    "HISYN",
                    next_seg_num,
                    4,
                    vec![Element::text(self.config.assigned_system_id.as_str())],
                )
                .with_reference(hksyn.number),
            );

            return build_response_envelope(&dialog_id, req_msg_num, &resp_segs);
        }

        // Dispatch HKTAB TAN media discovery (inside dialog init)
        if let Some(hktab) = business.iter().find(|s| s.code == "HKTAB") {
            let hkidn = business.iter().find(|s| s.code == "HKIDN");
            let hkvvb = business.iter().find(|s| s.code == "HKVVB");
            let hktan = business.iter().find(|s| s.code == "HKTAN");

            if let Some(hktan_seg) = hktan
                && hktan_seg.element(10).and_then(Element::as_text).is_some()
            {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: HKTAN for HKTAB discovery must not include tan_medium_name (DE 11)",
                ));
            }

            let req_user_id = hkidn
                .and_then(|s| s.element(1))
                .and_then(Element::as_text)
                .unwrap_or("testuser");
            let client_bpd_ver: u32 = hkvvb
                .and_then(|s| s.element(0))
                .and_then(Element::as_text)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let client_upd_ver: u32 = hkvvb
                .and_then(|s| s.element(1))
                .and_then(Element::as_text)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);

            let mut resp_segs = Vec::new();
            let mut next_seg_num: u16 = 2;

            resp_segs.push(RawSegment::new(
                "HIRMG",
                next_seg_num,
                2,
                vec![Element::group(vec![
                    Element::text("0010"),
                    Element::Empty,
                    Element::text("Nachricht entgegengenommen."),
                ])],
            ));
            next_seg_num += 1;

            let mut hirms_elems = vec![Element::group(vec![
                Element::text("0020"),
                Element::Empty,
                Element::text("TAN-Medien-Liste bereitgestellt."),
            ])];
            if hktan.is_some() {
                hirms_elems.push(Element::group(vec![
                    Element::text("3076"),
                    Element::Empty,
                    Element::text("SCA nicht erforderlich."),
                ]));
            }
            resp_segs.push(
                RawSegment::new("HIRMS", next_seg_num, 2, hirms_elems).with_reference(hktab.number),
            );
            next_seg_num += 1;

            if client_bpd_ver != self.config.bpd_version {
                resp_segs.extend(self.config.build_bpd_segments(&mut next_seg_num));
            }
            if self.config.upd_version == 0 || client_upd_ver != self.config.upd_version {
                resp_segs.extend(self.config.build_upd_segments(req_user_id, &mut next_seg_num));
            }

            resp_segs.push(self.config.build_hitab_segment(
                next_seg_num,
                hktab.version,
                hktab.number,
            ));

            return build_response_envelope(&dialog_id, req_msg_num, &resp_segs);
        }

        // Dispatch normal dialog initialization (HKIDN + HKVVB [+ HKTAN])
        if let Some(hkidn) = business.iter().find(|s| s.code == "HKIDN") {
            let hkvvb = business.iter().find(|s| s.code == "HKVVB");
            let hktan = business.iter().find(|s| s.code == "HKTAN");

            let req_user_id = hkidn
                .element(1)
                .and_then(Element::as_text)
                .unwrap_or("testuser")
                .to_owned();
            let client_bpd_ver: u32 = hkvvb
                .and_then(|s| s.element(0))
                .and_then(Element::as_text)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let client_upd_ver: u32 = hkvvb
                .and_then(|s| s.element(1))
                .and_then(Element::as_text)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);

            let mut resp_segs = Vec::new();
            let mut next_seg_num: u16 = 2;

            let mut hirmg_elems = vec![Element::group(vec![
                Element::text("0010"),
                Element::Empty,
                Element::text("Nachricht entgegengenommen."),
            ])];
            if let Some(new_uid) = &self.config.changed_user_id {
                hirmg_elems.push(Element::group(vec![
                    Element::text("3072"),
                    Element::Empty,
                    Element::text("Benutzerkennung geändert"),
                    Element::text(new_uid.as_str()),
                ]));
            }
            if let Some((code, text)) = &self.config.extra_notice {
                hirmg_elems.push(Element::group(vec![
                    Element::text(code.as_str()),
                    Element::Empty,
                    Element::text(text.as_str()),
                ]));
            }
            resp_segs.push(RawSegment::new("HIRMG", next_seg_num, 2, hirmg_elems));
            next_seg_num += 1;

            let mut hirms_elems = Vec::new();
            if !self.config.allowed_security_functions.is_empty() {
                let mut g = vec![
                    Element::text("3920"),
                    Element::Empty,
                    Element::text("Zugelassene Zwei-Schritt-Verfahren für den Benutzer."),
                ];
                for sf in &self.config.allowed_security_functions {
                    g.push(Element::text(sf.as_str()));
                }
                hirms_elems.push(Element::group(g));
            }

            if let Some(hktan_seg) = hktan {
                match &self.config.login_sca {
                    LoginScaMode::Exempt => {
                        hirms_elems.push(Element::group(vec![
                            Element::text("3076"),
                            Element::Empty,
                            Element::text("SCA nicht erforderlich."),
                        ]));
                        resp_segs.push(
                            RawSegment::new("HIRMS", next_seg_num, 2, hirms_elems)
                                .with_reference(hktan_seg.number),
                        );
                        next_seg_num += 1;

                        if client_bpd_ver != self.config.bpd_version {
                            resp_segs.extend(self.config.build_bpd_segments(&mut next_seg_num));
                        }
                        if self.config.upd_version == 0 || client_upd_ver != self.config.upd_version
                        {
                            resp_segs.extend(
                                self.config
                                    .build_upd_segments(&req_user_id, &mut next_seg_num),
                            );
                        }
                        resp_segs.push(
                            RawSegment::new(
                                "HITAN",
                                next_seg_num,
                                hktan_seg.version,
                                vec![Element::text("4"), Element::Empty, Element::Empty, Element::text("nochallenge")],
                            )
                            .with_reference(hktan_seg.number),
                        );
                    }
                    LoginScaMode::ManualTan {
                        expected_tan,
                        challenge_text,
                        hhduc,
                        max_wrong_attempts,
                    } => {
                        let task_ref = format!("TASK-{dialog_id}");
                        if let Some(dlg) = state.dialogs.get_mut(&dialog_id) {
                            dlg.pending_task = Some(PendingTask {
                                task_reference: task_ref.clone(),
                                hktan_version: hktan_seg.version,
                                user_id: req_user_id.clone(),
                                kind: PendingTaskKind::ManualTan {
                                    expected_tan: expected_tan.clone(),
                                    wrong_attempts: 0,
                                    max_wrong_attempts: *max_wrong_attempts,
                                },
                            });
                        }

                        hirms_elems.push(Element::group(vec![
                            Element::text("0030"),
                            Element::Empty,
                            Element::text("Auftrag empfangen - bitte TAN eingeben."),
                        ]));
                        resp_segs.push(
                            RawSegment::new("HIRMS", next_seg_num, 2, hirms_elems)
                                .with_reference(hktan_seg.number),
                        );
                        next_seg_num += 1;

                        if client_bpd_ver != self.config.bpd_version {
                            resp_segs.extend(self.config.build_bpd_segments(&mut next_seg_num));
                        }

                        resp_segs.push(
                            RawSegment::new(
                                "HITAN",
                                next_seg_num,
                                hktan_seg.version,
                                vec![
                                    Element::text("4"),
                                    Element::Empty,
                                    Element::text(task_ref),
                                    Element::text(challenge_text.as_str()),
                                    hhduc
                                        .as_ref()
                                        .map_or(Element::Empty, |b| Element::binary(b.clone())),
                                    Element::group(vec![
                                        Element::text("20261223"),
                                        Element::text("235959"),
                                    ]),
                                ],
                            )
                            .with_reference(hktan_seg.number),
                        );
                    }
                    LoginScaMode::DecoupledPushTan {
                        pending_polls,
                        challenge_text,
                    } => {
                        let task_ref = format!("PUSH-{dialog_id}");
                        if let Some(dlg) = state.dialogs.get_mut(&dialog_id) {
                            dlg.pending_task = Some(PendingTask {
                                task_reference: task_ref.clone(),
                                hktan_version: hktan_seg.version,
                                user_id: req_user_id.clone(),
                                kind: PendingTaskKind::Decoupled {
                                    polls_seen: 0,
                                    pending_polls: *pending_polls,
                                },
                            });
                        }

                        hirms_elems.push(Element::group(vec![
                            Element::text("3955"),
                            Element::Empty,
                            Element::text("Bitte geben Sie den Auftrag in Ihrer Banking-App frei."),
                        ]));
                        resp_segs.push(
                            RawSegment::new("HIRMS", next_seg_num, 2, hirms_elems)
                                .with_reference(hktan_seg.number),
                        );
                        next_seg_num += 1;

                        if client_bpd_ver != self.config.bpd_version {
                            resp_segs.extend(self.config.build_bpd_segments(&mut next_seg_num));
                        }

                        resp_segs.push(
                            RawSegment::new(
                                "HITAN",
                                next_seg_num,
                                hktan_seg.version,
                                vec![
                                    Element::text("4"),
                                    Element::Empty,
                                    Element::text(task_ref),
                                    Element::text(challenge_text.as_str()),
                                ],
                            )
                            .with_reference(hktan_seg.number),
                        );
                    }
                }
            } else {
                hirms_elems.push(Element::group(vec![
                    Element::text("0020"),
                    Element::Empty,
                    Element::text("Dialoginitialisierung erfolgreich."),
                ]));
                resp_segs.push(
                    RawSegment::new("HIRMS", next_seg_num, 2, hirms_elems)
                        .with_reference(hkidn.number),
                );
                next_seg_num += 1;

                if client_bpd_ver != self.config.bpd_version {
                    resp_segs.extend(self.config.build_bpd_segments(&mut next_seg_num));
                }
                if self.config.upd_version == 0 || client_upd_ver != self.config.upd_version {
                    resp_segs.extend(
                        self.config
                            .build_upd_segments(&req_user_id, &mut next_seg_num),
                    );
                }
            }

            return build_response_envelope(&dialog_id, req_msg_num, &resp_segs);
        }

        // Dispatch follow-up HKTAN (TAN submission, decoupled poll, or cancel)
        if business.len() == 1 && business[0].code == "HKTAN" {
            let hktan = &business[0];
            let proc = hktan
                .element(0)
                .and_then(Element::as_text)
                .unwrap_or("");
            let req_task_ref = hktan
                .element(4)
                .and_then(Element::as_text)
                .unwrap_or("");
            let cancel_flag = hktan.element(6).and_then(Element::as_text);

            let dlg = state.dialogs.get_mut(&dialog_id).ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "testbank: dialog disappeared")
            })?;
            let Some(pending) = dlg.pending_task.as_mut() else {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    "testbank: received continuation HKTAN with no pending task",
                ));
            };
            if pending.task_reference != req_task_ref {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "testbank: HKTAN task_reference '{req_task_ref}' != expected '{}'",
                        pending.task_reference
                    ),
                ));
            }

            let hktan_ver = pending.hktan_version;
            let task_ref = pending.task_reference.clone();
            let user_id = pending.user_id.clone();

            // Cancel flow (DE 7 == "J")
            if cancel_flag == Some("J") {
                dlg.pending_task = None;
                let hirmg = RawSegment::new(
                    "HIRMG",
                    2,
                    2,
                    vec![Element::group(vec![
                        Element::text("0010"),
                        Element::Empty,
                        Element::text("Nachricht entgegengenommen."),
                    ])],
                );
                let hirms = RawSegment::new(
                    "HIRMS",
                    3,
                    2,
                    vec![Element::group(vec![
                        Element::text("0010"),
                        Element::Empty,
                        Element::text("Auftrag storniert."),
                    ])],
                )
                .with_reference(hktan.number);
                return build_response_envelope(&dialog_id, req_msg_num, &[hirmg, hirms]);
            }

            enum Action {
                Complete,
                Retry9941 { attempts_left: u32 },
                Lock9931,
                Pending3956,
            }

            let action = match &mut pending.kind {
                PendingTaskKind::ManualTan {
                    expected_tan,
                    wrong_attempts,
                    max_wrong_attempts,
                } => {
                    if proc != "2" {
                        return Err(TransportError::new(
                            TransportErrorKind::Other,
                            format!("testbank: expected HKTAN process '2', got '{proc}'"),
                        ));
                    }
                    if submitted_tan.as_deref() == Some(expected_tan.as_str()) {
                        Action::Complete
                    } else {
                        *wrong_attempts += 1;
                        if *wrong_attempts < *max_wrong_attempts {
                            Action::Retry9941 {
                                attempts_left: *max_wrong_attempts - *wrong_attempts,
                            }
                        } else {
                            Action::Lock9931
                        }
                    }
                }
                PendingTaskKind::Decoupled {
                    polls_seen,
                    pending_polls,
                } => {
                    let expected_proc = if hktan_ver >= 7 { "S" } else { "2" };
                    if proc != expected_proc {
                        return Err(TransportError::new(
                            TransportErrorKind::Other,
                            format!(
                                "testbank: expected decoupled poll process '{expected_proc}', got '{proc}'"
                            ),
                        ));
                    }
                    *polls_seen += 1;
                    if *polls_seen <= *pending_polls {
                        Action::Pending3956
                    } else {
                        Action::Complete
                    }
                }
            };

            match action {
                Action::Complete => {
                    dlg.pending_task = None;
                    let mut resp_segs = Vec::new();
                    let mut next_seg_num: u16 = 2;

                    resp_segs.push(RawSegment::new(
                        "HIRMG",
                        next_seg_num,
                        2,
                        vec![Element::group(vec![
                            Element::text("0010"),
                            Element::Empty,
                            Element::text("Nachricht entgegengenommen."),
                        ])],
                    ));
                    next_seg_num += 1;

                    resp_segs.push(
                        RawSegment::new(
                            "HIRMS",
                            next_seg_num,
                            2,
                            vec![Element::group(vec![
                                Element::text("0020"),
                                Element::Empty,
                                Element::text("Auftrag ausgeführt."),
                            ])],
                        )
                        .with_reference(hktan.number),
                    );
                    next_seg_num += 1;

                    resp_segs.extend(self.config.build_upd_segments(&user_id, &mut next_seg_num));

                    resp_segs.push(
                        RawSegment::new(
                            "HITAN",
                            next_seg_num,
                            hktan_ver,
                            vec![Element::text(proc)],
                        )
                        .with_reference(hktan.number),
                    );
                    return build_response_envelope(&dialog_id, req_msg_num, &resp_segs);
                }
                Action::Retry9941 { attempts_left } => {
                    let hirmg = RawSegment::new(
                        "HIRMG",
                        2,
                        2,
                        vec![Element::group(vec![
                            Element::text("9050"),
                            Element::Empty,
                            Element::text("Die Nachricht enthält Fehler."),
                        ])],
                    );
                    let hirms = RawSegment::new(
                        "HIRMS",
                        3,
                        2,
                        vec![Element::group(vec![
                            Element::text("9941"),
                            Element::Empty,
                            Element::text("TAN ungültig."),
                            Element::text(attempts_left.to_string()),
                        ])],
                    )
                    .with_reference(hktan.number);
                    return build_response_envelope(&dialog_id, req_msg_num, &[hirmg, hirms]);
                }
                Action::Lock9931 => {
                    dlg.pending_task = None;
                    dlg.ended = true;
                    let hirmg = RawSegment::new(
                        "HIRMG",
                        2,
                        2,
                        vec![
                            Element::group(vec![
                                Element::text("9050"),
                                Element::Empty,
                                Element::text("Die Nachricht enthält Fehler."),
                            ]),
                            Element::group(vec![
                                Element::text("9800"),
                                Element::Empty,
                                Element::text("Dialog abgebrochen."),
                            ]),
                        ],
                    );
                    let hirms = RawSegment::new(
                        "HIRMS",
                        3,
                        2,
                        vec![
                            Element::group(vec![
                                Element::text("9941"),
                                Element::Empty,
                                Element::text("TAN ungültig."),
                            ]),
                            Element::group(vec![
                                Element::text("9931"),
                                Element::Empty,
                                Element::text("Zugang gesperrt."),
                            ]),
                        ],
                    )
                    .with_reference(hktan.number);
                    return build_response_envelope(&dialog_id, req_msg_num, &[hirmg, hirms]);
                }
                Action::Pending3956 => {
                    let hirmg = RawSegment::new(
                        "HIRMG",
                        2,
                        2,
                        vec![Element::group(vec![
                            Element::text("0010"),
                            Element::Empty,
                            Element::text("Nachricht entgegengenommen."),
                        ])],
                    );
                    let hirms = RawSegment::new(
                        "HIRMS",
                        3,
                        2,
                        vec![Element::group(vec![
                            Element::text("3956"),
                            Element::Empty,
                            Element::text("Stark authentifizierte Freigabe steht noch aus."),
                        ])],
                    )
                    .with_reference(hktan.number);
                    let hitan = RawSegment::new(
                        "HITAN",
                        4,
                        hktan_ver,
                        vec![Element::text(proc), Element::Empty, Element::text(task_ref)],
                    )
                    .with_reference(hktan.number);
                    return build_response_envelope(&dialog_id, req_msg_num, &[hirmg, hirms, hitan]);
                }
            }
        }

        Err(TransportError::new(
            TransportErrorKind::Other,
            "testbank: unsupported request segments",
        ))
    }
}

impl Transport for TestBank {
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let result = self.handle_message(fints_message);
        Box::pin(async move { result })
    }
}

fn build_response_envelope(
    dialog_id: &str,
    message_number: u32,
    inner_segments: &[RawSegment],
) -> Result<Vec<u8>, TransportError> {
    let inner_bytes = serialize(inner_segments).map_err(|e| {
        TransportError::new(
            TransportErrorKind::Other,
            format!("testbank: failed serializing inner response: {e}"),
        )
    })?;

    let last_inner_num = inner_segments.last().map_or(2, |s| s.number);
    let hnhbs_num = last_inner_num + 1;
    let msg_num_str = message_number.to_string();

    let outer = vec![
        RawSegment::new(
            "HNHBK",
            1,
            3,
            vec![
                Element::text("000000000000"),
                Element::text("300"),
                Element::text(dialog_id),
                Element::text(msg_num_str.as_str()),
            ],
        ),
        RawSegment::new("HNVSD", 999, 1, vec![Element::binary(inner_bytes)]),
        RawSegment::new("HNHBS", hnhbs_num, 1, vec![Element::text(msg_num_str)]),
    ];

    let mut raw = serialize(&outer).map_err(|e| {
        TransportError::new(
            TransportErrorKind::Other,
            format!("testbank: failed serializing outer response: {e}"),
        )
    })?;

    let len_str = format!("{:012}", raw.len());
    raw[10..22].copy_from_slice(len_str.as_bytes());
    Ok(raw)
}
