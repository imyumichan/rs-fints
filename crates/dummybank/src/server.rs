//! Strict in-process FinTS 3.0 responder implementing [`rs_fints::Transport`].

use std::collections::HashMap;
use std::sync::Mutex;

use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{BoxFuture, Transport, TransportError, TransportErrorKind};

use crate::fixtures::{DummyBankConfig, LoginScaMode};

/// Summary of a validated incoming request recorded by [`DummyBank`].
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
    /// Touchdown token (`Aufsetzpunkt`) from `HKCAZ` DE 7 or `HKKAZ` DE 6, if present.
    pub touchdown: Option<String>,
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

#[derive(Debug, Clone)]
enum PendingTaskOutcome {
    Open {
        user_id: String,
    },
    SepaAccounts {
        version: u16,
    },
    Balance {
        version: u16,
        account_elem: Element,
    },
    CamtPage {
        account_elem: Element,
        camt_descriptor: String,
        booked_xmls: Vec<Vec<u8>>,
        pending_xml: Option<Vec<u8>>,
        next_touchdown: Option<String>,
    },
    Mt940Page {
        version: u16,
        booked_mt940: Option<Vec<u8>>,
        pending_mt942: Option<Vec<u8>>,
        next_touchdown: Option<String>,
    },
}

#[derive(Debug)]
struct PendingTask {
    task_reference: String,
    hktan_version: u16,
    outcome: PendingTaskOutcome,
    kind: PendingTaskKind,
}

#[derive(Debug)]
struct ActiveDialog {
    expected_msg_num: u32,
    ended: bool,
    pending_task: Option<PendingTask>,
    task_seq: u32,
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
pub struct DummyBank {
    config: DummyBankConfig,
    state: Mutex<ServerState>,
}

impl DummyBank {
    /// Create a new [`DummyBank`] using the provided [`DummyBankConfig`].
    #[must_use]
    pub fn new(config: DummyBankConfig) -> Self {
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
                format!("dummybank: invalid outer FinTS syntax: {e}"),
            )
        })?;

        let hnhbk = outer
            .first()
            .filter(|s| s.code == "HNHBK" && s.number == 1 && s.version == 3)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "dummybank: missing HNHBK:1:3")
            })?;

        let declared_len: usize = hnhbk
            .element(0)
            .and_then(Element::as_text)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "dummybank: invalid HNHBK declared length",
                )
            })?;
        if declared_len != raw.len() {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "dummybank: HNHBK declared length {declared_len} != actual length {}",
                    raw.len()
                ),
            ));
        }

        let req_dialog_id = hnhbk
            .element(2)
            .and_then(Element::as_text)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "dummybank: missing dialog_id")
            })?
            .to_owned();
        let req_msg_num: u32 = hnhbk
            .element(3)
            .and_then(Element::as_text)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "dummybank: invalid message_number",
                )
            })?;

        let _hnvsk = outer
            .get(1)
            .filter(|s| s.code == "HNVSK" && s.number == 998 && s.version == 3)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "dummybank: missing HNVSK:998:3")
            })?;

        let hnvsd = outer
            .get(2)
            .filter(|s| s.code == "HNVSD" && s.number == 999 && s.version == 1)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "dummybank: missing HNVSD:999:1")
            })?;

        let inner_bytes = hnvsd
            .element(0)
            .and_then(Element::as_binary)
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "dummybank: HNVSD missing binary payload",
                )
            })?;

        let inner = tokenize(inner_bytes).map_err(|e| {
            TransportError::new(
                TransportErrorKind::Other,
                format!("dummybank: invalid inner FinTS syntax: {e}"),
            )
        })?;

        if inner.len() < 3 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "dummybank: inner message must contain HNSHK, >=1 business segment, and HNSHA",
            ));
        }

        let hnshk = &inner[0];
        if hnshk.code != "HNSHK" || hnshk.number != 2 || hnshk.version != 4 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "dummybank: first inner segment must be HNSHK:2:4",
            ));
        }

        let sec_func = hnshk
            .element(1)
            .and_then(Element::as_text)
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "dummybank: HNSHK missing security function",
                )
            })?
            .to_owned();
        let sh_ctrl_ref = hnshk.element(2).and_then(Element::as_text).ok_or_else(|| {
            TransportError::new(
                TransportErrorKind::Other,
                "dummybank: HNSHK missing control_ref",
            )
        })?;

        let expected_last_inner_num = u16::try_from(inner.len() + 1).map_err(|_| {
            TransportError::new(
                TransportErrorKind::Other,
                "dummybank: segment count overflow",
            )
        })?;
        for (i, seg) in inner.iter().enumerate() {
            let expected_num = u16::try_from(i + 2).map_err(|_| {
                TransportError::new(TransportErrorKind::Other, "dummybank: segment num overflow")
            })?;
            if seg.number != expected_num {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "dummybank: inner segment {} has number {}, expected {expected_num}",
                        seg.code, seg.number
                    ),
                ));
            }
        }

        let hnsha = inner.last().ok_or_else(|| {
            TransportError::new(TransportErrorKind::Other, "dummybank: missing HNSHA")
        })?;
        if hnsha.code != "HNSHA" || hnsha.version != 2 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "dummybank: last inner segment must be HNSHA:<N>:2",
            ));
        }
        let ha_ctrl_ref = hnsha.element(0).and_then(Element::as_text).ok_or_else(|| {
            TransportError::new(
                TransportErrorKind::Other,
                "dummybank: HNSHA missing control_ref",
            )
        })?;
        if sh_ctrl_ref != ha_ctrl_ref {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "dummybank: HNSHK/HNSHA control_ref mismatch",
            ));
        }

        let hnhbs = outer
            .get(3)
            .filter(|s| s.code == "HNHBS" && s.version == 1)
            .ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "dummybank: missing HNHBS")
            })?;
        if hnhbs.number != expected_last_inner_num + 1 {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "dummybank: HNHBS segment number {} != last_inner_seg_num + 1 ({})",
                    hnhbs.number,
                    expected_last_inner_num + 1
                ),
            ));
        }
        let hnhbs_msg_num: u32 = hnhbs
            .element(0)
            .and_then(Element::as_text)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    "dummybank: missing or invalid HNHBS message_number",
                )
            })?;
        if hnhbs_msg_num != req_msg_num {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                format!(
                    "dummybank: HNHBS message_number {hnhbs_msg_num} != HNHBK message_number {req_msg_num}"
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
        let touchdown = business
            .iter()
            .find_map(|s| match s.code.as_str() {
                "HKCAZ" => s.element(6),
                "HKKAZ" => s.element(5),
                _ => None,
            })
            .and_then(Element::as_text)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut state = self.state.lock().map_err(|_| {
            TransportError::new(TransportErrorKind::Other, "dummybank: mutex poisoned")
        })?;

        let dialog_id = if req_dialog_id == "0" {
            if req_msg_num != 1 {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!("dummybank: dialog init must use msg_num 1, got {req_msg_num}"),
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
                    task_seq: 0,
                },
            );
            assigned
        } else {
            let dlg = state.dialogs.get_mut(&req_dialog_id).ok_or_else(|| {
                TransportError::new(
                    TransportErrorKind::Other,
                    format!("dummybank: unknown dialog_id '{req_dialog_id}'"),
                )
            })?;
            if dlg.ended {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!("dummybank: dialog '{req_dialog_id}' already ended"),
                ));
            }
            if dlg.expected_msg_num != req_msg_num {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "dummybank: expected msg_num {}, got {req_msg_num}",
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
            touchdown,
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
                resp_segs.extend(
                    self.config
                        .build_upd_segments(req_user_id, &mut next_seg_num),
                );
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
                    "dummybank: HKTAN for HKTAB discovery must not include tan_medium_name (DE 11)",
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
                resp_segs.extend(
                    self.config
                        .build_upd_segments(req_user_id, &mut next_seg_num),
                );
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
                                vec![
                                    Element::text("4"),
                                    Element::Empty,
                                    Element::Empty,
                                    Element::text("nochallenge"),
                                ],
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
                                outcome: PendingTaskOutcome::Open {
                                    user_id: req_user_id.clone(),
                                },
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
                                outcome: PendingTaskOutcome::Open {
                                    user_id: req_user_id.clone(),
                                },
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
            let proc = hktan.element(0).and_then(Element::as_text).unwrap_or("");
            let req_task_ref = hktan.element(4).and_then(Element::as_text).unwrap_or("");
            let cancel_flag = hktan.element(6).and_then(Element::as_text);

            let dlg = state.dialogs.get_mut(&dialog_id).ok_or_else(|| {
                TransportError::new(TransportErrorKind::Other, "dummybank: dialog disappeared")
            })?;
            let Some(pending) = dlg.pending_task.as_mut() else {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    "dummybank: received continuation HKTAN with no pending task",
                ));
            };
            if pending.task_reference != req_task_ref {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!(
                        "dummybank: HKTAN task_reference '{req_task_ref}' != expected '{}'",
                        pending.task_reference
                    ),
                ));
            }

            let hktan_ver = pending.hktan_version;
            let task_ref = pending.task_reference.clone();
            let outcome = pending.outcome.clone();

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
                            format!("dummybank: expected HKTAN process '2', got '{proc}'"),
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
                                "dummybank: expected decoupled poll process '{expected_proc}', got '{proc}'"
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

                    let mut hirms_elems = vec![Element::group(vec![
                        Element::text("0020"),
                        Element::Empty,
                        Element::text("Auftrag ausgeführt."),
                    ])];
                    let maybe_td = match &outcome {
                        PendingTaskOutcome::CamtPage { next_touchdown, .. }
                        | PendingTaskOutcome::Mt940Page { next_touchdown, .. } => {
                            next_touchdown.as_deref()
                        }
                        _ => None,
                    };
                    if let Some(td) = maybe_td {
                        hirms_elems.push(Element::group(vec![
                            Element::text("3040"),
                            Element::Empty,
                            Element::text("Es liegen weitere Informationen vor."),
                            Element::text(td),
                        ]));
                    }

                    resp_segs.push(
                        RawSegment::new("HIRMS", next_seg_num, 2, hirms_elems)
                            .with_reference(hktan.number),
                    );
                    next_seg_num += 1;

                    match outcome {
                        PendingTaskOutcome::Open { user_id } => {
                            resp_segs.extend(
                                self.config.build_upd_segments(&user_id, &mut next_seg_num),
                            );
                        }
                        PendingTaskOutcome::SepaAccounts { version } => {
                            resp_segs.push(self.config.build_hispa_segment(
                                next_seg_num,
                                version,
                                hktan.number,
                            ));
                            next_seg_num += 1;
                        }
                        PendingTaskOutcome::Balance {
                            version,
                            account_elem,
                        } => {
                            resp_segs.push(self.config.build_hisal_segment(
                                next_seg_num,
                                version,
                                hktan.number,
                                account_elem,
                            ));
                            next_seg_num += 1;
                        }
                        PendingTaskOutcome::CamtPage {
                            account_elem,
                            camt_descriptor,
                            booked_xmls,
                            pending_xml,
                            ..
                        } => {
                            resp_segs.push(DummyBankConfig::build_hicaz_segment(
                                next_seg_num,
                                hktan.number,
                                account_elem,
                                &camt_descriptor,
                                &booked_xmls,
                                pending_xml.as_deref(),
                            ));
                            next_seg_num += 1;
                        }
                        PendingTaskOutcome::Mt940Page {
                            version,
                            booked_mt940,
                            pending_mt942,
                            ..
                        } => {
                            resp_segs.push(DummyBankConfig::build_hikaz_segment(
                                next_seg_num,
                                version,
                                hktan.number,
                                booked_mt940.as_deref(),
                                pending_mt942.as_deref(),
                            ));
                            next_seg_num += 1;
                        }
                    }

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
                    return build_response_envelope(
                        &dialog_id,
                        req_msg_num,
                        &[hirmg, hirms, hitan],
                    );
                }
            }
        }

        // Dispatch HKSPA (SEPA accounts discovery)
        if let Some(hkspa) = business.iter().find(|s| s.code == "HKSPA") {
            let hktan = business.iter().find(|s| s.code == "HKTAN");
            if let Some(mode) = &self.config.hkspa_require_tan
                && let Some(hktan_seg) = hktan
                && !matches!(mode, LoginScaMode::Exempt)
            {
                return start_order_tan_challenge(
                    &mut state,
                    &dialog_id,
                    req_msg_num,
                    hktan_seg,
                    mode,
                    PendingTaskOutcome::SepaAccounts {
                        version: hkspa.version,
                    },
                );
            }

            let mut resp_segs = vec![
                RawSegment::new(
                    "HIRMG",
                    2,
                    2,
                    vec![Element::group(vec![
                        Element::text("0010"),
                        Element::Empty,
                        Element::text("Nachricht entgegengenommen."),
                    ])],
                ),
                RawSegment::new("HIRMS", 3, 2, build_order_ok_hirms(hktan.is_some(), None))
                    .with_reference(hkspa.number),
                self.config
                    .build_hispa_segment(4, hkspa.version, hkspa.number),
            ];
            if let Some(hktan_seg) = hktan {
                resp_segs.push(
                    RawSegment::new(
                        "HITAN",
                        5,
                        hktan_seg.version,
                        vec![
                            Element::text("4"),
                            Element::Empty,
                            Element::Empty,
                            Element::text("nochallenge"),
                        ],
                    )
                    .with_reference(hktan_seg.number),
                );
            }
            return build_response_envelope(&dialog_id, req_msg_num, &resp_segs);
        }

        // Dispatch HKSAL (account balance)
        if let Some(hksal) = business.iter().find(|s| s.code == "HKSAL") {
            let hktan = business.iter().find(|s| s.code == "HKTAN");
            if self.config.hksal_require_9075_if_no_hktan && hktan.is_none() {
                return build_9075_response(&dialog_id, req_msg_num, hksal.number);
            }

            let account_elem = hksal.element(0).cloned().unwrap_or(Element::Empty);
            if let Some(mode) = &self.config.hksal_require_tan
                && let Some(hktan_seg) = hktan
                && !matches!(mode, LoginScaMode::Exempt)
            {
                return start_order_tan_challenge(
                    &mut state,
                    &dialog_id,
                    req_msg_num,
                    hktan_seg,
                    mode,
                    PendingTaskOutcome::Balance {
                        version: hksal.version,
                        account_elem,
                    },
                );
            }

            let mut resp_segs = vec![
                RawSegment::new(
                    "HIRMG",
                    2,
                    2,
                    vec![Element::group(vec![
                        Element::text("0010"),
                        Element::Empty,
                        Element::text("Nachricht entgegengenommen."),
                    ])],
                ),
                RawSegment::new("HIRMS", 3, 2, build_order_ok_hirms(hktan.is_some(), None))
                    .with_reference(hksal.number),
                self.config
                    .build_hisal_segment(4, hksal.version, hksal.number, account_elem),
            ];
            if let Some(hktan_seg) = hktan {
                resp_segs.push(
                    RawSegment::new(
                        "HITAN",
                        5,
                        hktan_seg.version,
                        vec![
                            Element::text("4"),
                            Element::Empty,
                            Element::Empty,
                            Element::text("nochallenge"),
                        ],
                    )
                    .with_reference(hktan_seg.number),
                );
            }
            return build_response_envelope(&dialog_id, req_msg_num, &resp_segs);
        }

        // Dispatch HKCAZ (CAMT.052 transactions)
        if let Some(hkcaz) = business.iter().find(|s| s.code == "HKCAZ") {
            let hktan = business.iter().find(|s| s.code == "HKTAN");
            let account_elem = hkcaz.element(0).cloned().unwrap_or(Element::Empty);
            let req_desc = hkcaz
                .element(1)
                .and_then(Element::as_text)
                .unwrap_or("")
                .to_owned();
            if !self.config.camt_descriptors.iter().any(|d| d == &req_desc) {
                return Err(TransportError::new(
                    TransportErrorKind::Other,
                    format!("dummybank: HKCAZ descriptor '{req_desc}' not advertised in HICAZS"),
                ));
            }
            let req_td = hkcaz
                .element(6)
                .and_then(Element::as_text)
                .filter(|s| !s.is_empty());

            let page = self
                .config
                .camt_pages
                .iter()
                .find(|p| p.expected_touchdown.as_deref() == req_td);

            let Some(page) = page else {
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
                        Element::text("3010"),
                        Element::Empty,
                        Element::text("Keine Umsätze vorhanden."),
                    ])],
                )
                .with_reference(hkcaz.number);
                return build_response_envelope(&dialog_id, req_msg_num, &[hirmg, hirms]);
            };

            if page.reject_missing_hktan_with_9370 && !has_valid_hktan4(hktan, "HKCAZ") {
                return build_order_error_response(
                    &dialog_id,
                    req_msg_num,
                    hkcaz.number,
                    "9370",
                    "Auftrag ohne gültiges HKTAN:4 nicht zulässig.",
                );
            }

            if page.require_9075_if_no_hktan && !has_valid_hktan4(hktan, "HKCAZ") {
                return build_9075_response(&dialog_id, req_msg_num, hkcaz.number);
            }

            if let Some((code, text)) = &page.fail_with_code {
                return build_order_error_response(
                    &dialog_id,
                    req_msg_num,
                    hkcaz.number,
                    code,
                    text,
                );
            }

            if let Some(mode) = &page.require_tan
                && let Some(hktan_seg) = hktan
                && !matches!(mode, LoginScaMode::Exempt)
            {
                return start_order_tan_challenge(
                    &mut state,
                    &dialog_id,
                    req_msg_num,
                    hktan_seg,
                    mode,
                    PendingTaskOutcome::CamtPage {
                        account_elem,
                        camt_descriptor: req_desc,
                        booked_xmls: page.booked_xmls.clone(),
                        pending_xml: page.pending_xml.clone(),
                        next_touchdown: page.next_touchdown.clone(),
                    },
                );
            }

            return build_statement_ok_response(
                &dialog_id,
                req_msg_num,
                hkcaz.number,
                hktan,
                page.next_touchdown.as_deref(),
                |seg_num| {
                    DummyBankConfig::build_hicaz_segment(
                        seg_num,
                        hkcaz.number,
                        account_elem,
                        &req_desc,
                        &page.booked_xmls,
                        page.pending_xml.as_deref(),
                    )
                },
            );
        }

        // Dispatch HKKAZ (MT940/MT942 transactions)
        if let Some(hkkaz) = business.iter().find(|s| s.code == "HKKAZ") {
            let hktan = business.iter().find(|s| s.code == "HKTAN");
            let req_td = hkkaz
                .element(5)
                .and_then(Element::as_text)
                .filter(|s| !s.is_empty());

            let page = self
                .config
                .mt940_pages
                .iter()
                .find(|p| p.expected_touchdown.as_deref() == req_td);

            let Some(page) = page else {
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
                        Element::text("3010"),
                        Element::Empty,
                        Element::text("Keine Umsätze vorhanden."),
                    ])],
                )
                .with_reference(hkkaz.number);
                return build_response_envelope(&dialog_id, req_msg_num, &[hirmg, hirms]);
            };

            if page.reject_missing_hktan_with_9370 && !has_valid_hktan4(hktan, "HKKAZ") {
                return build_order_error_response(
                    &dialog_id,
                    req_msg_num,
                    hkkaz.number,
                    "9370",
                    "Auftrag ohne gültiges HKTAN:4 nicht zulässig.",
                );
            }

            if page.require_9075_if_no_hktan && !has_valid_hktan4(hktan, "HKKAZ") {
                return build_9075_response(&dialog_id, req_msg_num, hkkaz.number);
            }

            if let Some((code, text)) = &page.fail_with_code {
                return build_order_error_response(
                    &dialog_id,
                    req_msg_num,
                    hkkaz.number,
                    code,
                    text,
                );
            }

            if let Some(mode) = &page.require_tan
                && let Some(hktan_seg) = hktan
                && !matches!(mode, LoginScaMode::Exempt)
            {
                return start_order_tan_challenge(
                    &mut state,
                    &dialog_id,
                    req_msg_num,
                    hktan_seg,
                    mode,
                    PendingTaskOutcome::Mt940Page {
                        version: hkkaz.version,
                        booked_mt940: page.booked_mt940.clone(),
                        pending_mt942: page.pending_mt942.clone(),
                        next_touchdown: page.next_touchdown.clone(),
                    },
                );
            }

            return build_statement_ok_response(
                &dialog_id,
                req_msg_num,
                hkkaz.number,
                hktan,
                page.next_touchdown.as_deref(),
                |seg_num| {
                    DummyBankConfig::build_hikaz_segment(
                        seg_num,
                        hkkaz.version,
                        hkkaz.number,
                        page.booked_mt940.as_deref(),
                        page.pending_mt942.as_deref(),
                    )
                },
            );
        }

        Err(TransportError::new(
            TransportErrorKind::Other,
            "dummybank: unsupported request segments",
        ))
    }
}

fn has_valid_hktan4(hktan: Option<&RawSegment>, order_code: &str) -> bool {
    let Some(seg) = hktan else {
        return false;
    };
    seg.element(0).and_then(Element::as_text) == Some("4")
        && seg.element(1).and_then(Element::as_text) == Some(order_code)
}

fn build_statement_ok_response(
    dialog_id: &str,
    req_msg_num: u32,
    order_ref_num: u16,
    hktan: Option<&RawSegment>,
    next_touchdown: Option<&str>,
    build_data_seg: impl FnOnce(u16) -> RawSegment,
) -> Result<Vec<u8>, TransportError> {
    let mut next_seg_num: u16 = 2;
    let mut resp_segs = vec![RawSegment::new(
        "HIRMG",
        next_seg_num,
        2,
        vec![Element::group(vec![
            Element::text("0010"),
            Element::Empty,
            Element::text("Nachricht entgegengenommen."),
        ])],
    )];
    next_seg_num += 1;

    resp_segs.push(
        RawSegment::new(
            "HIRMS",
            next_seg_num,
            2,
            build_order_ok_hirms(false, next_touchdown),
        )
        .with_reference(order_ref_num),
    );
    next_seg_num += 1;

    if let Some(hktan_seg) = hktan {
        resp_segs.push(
            RawSegment::new(
                "HIRMS",
                next_seg_num,
                2,
                vec![Element::group(vec![
                    Element::text("3076"),
                    Element::Empty,
                    Element::text("SCA nicht erforderlich."),
                ])],
            )
            .with_reference(hktan_seg.number),
        );
        next_seg_num += 1;
    }

    resp_segs.push(build_data_seg(next_seg_num));
    next_seg_num += 1;

    if let Some(hktan_seg) = hktan {
        resp_segs.push(
            RawSegment::new(
                "HITAN",
                next_seg_num,
                hktan_seg.version,
                vec![
                    Element::text("4"),
                    Element::Empty,
                    Element::Empty,
                    Element::text("nochallenge"),
                ],
            )
            .with_reference(hktan_seg.number),
        );
    }

    build_response_envelope(dialog_id, req_msg_num, &resp_segs)
}

fn build_order_ok_hirms(has_hktan: bool, next_touchdown: Option<&str>) -> Vec<Element> {
    let mut elems = vec![Element::group(vec![
        Element::text("0020"),
        Element::Empty,
        Element::text("Auftrag ausgeführt."),
    ])];
    if has_hktan {
        elems.push(Element::group(vec![
            Element::text("3076"),
            Element::Empty,
            Element::text("SCA nicht erforderlich."),
        ]));
    }
    if let Some(td) = next_touchdown {
        elems.push(Element::group(vec![
            Element::text("3040"),
            Element::Empty,
            Element::text("Es liegen weitere Informationen vor."),
            Element::text(td),
        ]));
    }
    elems
}

fn build_9075_response(
    dialog_id: &str,
    req_msg_num: u32,
    order_ref_num: u16,
) -> Result<Vec<u8>, TransportError> {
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
            Element::text("9075"),
            Element::Empty,
            Element::text("Starke Kundenauthentifizierung erforderlich."),
        ])],
    )
    .with_reference(order_ref_num);
    build_response_envelope(dialog_id, req_msg_num, &[hirmg, hirms])
}

fn build_order_error_response(
    dialog_id: &str,
    req_msg_num: u32,
    order_ref_num: u16,
    code: &str,
    text: &str,
) -> Result<Vec<u8>, TransportError> {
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
            Element::text(code),
            Element::Empty,
            Element::text(text),
        ])],
    )
    .with_reference(order_ref_num);
    build_response_envelope(dialog_id, req_msg_num, &[hirmg, hirms])
}

fn start_order_tan_challenge(
    state: &mut ServerState,
    dialog_id: &str,
    req_msg_num: u32,
    hktan_seg: &RawSegment,
    mode: &LoginScaMode,
    outcome: PendingTaskOutcome,
) -> Result<Vec<u8>, TransportError> {
    let dlg = state.dialogs.get_mut(dialog_id).ok_or_else(|| {
        TransportError::new(TransportErrorKind::Other, "dummybank: dialog disappeared")
    })?;
    dlg.task_seq += 1;
    let task_ref = format!("ORD-{dialog_id}-{}", dlg.task_seq);

    let (code, status_text, hitan_elems, kind) = match mode {
        LoginScaMode::ManualTan {
            expected_tan,
            challenge_text,
            hhduc,
            max_wrong_attempts,
        } => (
            "0030",
            "Auftrag empfangen - bitte TAN eingeben.",
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text(task_ref.as_str()),
                Element::text(challenge_text.as_str()),
                hhduc
                    .as_ref()
                    .map_or(Element::Empty, |b| Element::binary(b.clone())),
            ],
            PendingTaskKind::ManualTan {
                expected_tan: expected_tan.clone(),
                wrong_attempts: 0,
                max_wrong_attempts: *max_wrong_attempts,
            },
        ),
        LoginScaMode::DecoupledPushTan {
            pending_polls,
            challenge_text,
        } => (
            "3955",
            "Bitte geben Sie den Auftrag in Ihrer Banking-App frei.",
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text(task_ref.as_str()),
                Element::text(challenge_text.as_str()),
            ],
            PendingTaskKind::Decoupled {
                polls_seen: 0,
                pending_polls: *pending_polls,
            },
        ),
        LoginScaMode::Exempt => {
            return Err(TransportError::new(
                TransportErrorKind::Other,
                "dummybank: unexpected Exempt in start_order_tan_challenge",
            ));
        }
    };

    dlg.pending_task = Some(PendingTask {
        task_reference: task_ref,
        hktan_version: hktan_seg.version,
        outcome,
        kind,
    });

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
            Element::text(code),
            Element::Empty,
            Element::text(status_text),
        ])],
    )
    .with_reference(hktan_seg.number);
    let hitan = RawSegment::new("HITAN", 4, hktan_seg.version, hitan_elems)
        .with_reference(hktan_seg.number);
    build_response_envelope(dialog_id, req_msg_num, &[hirmg, hirms, hitan])
}

impl Transport for DummyBank {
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
            format!("dummybank: failed serializing inner response: {e}"),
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
            format!("dummybank: failed serializing outer response: {e}"),
        )
    })?;

    let len_str = format!("{:012}", raw.len());
    raw[10..22].copy_from_slice(len_str.as_bytes());
    Ok(raw)
}
