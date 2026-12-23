//! Strict in-process FinTS 3.0 responder implementing [`rs_fints::Transport`].

use std::collections::HashMap;
use std::sync::Mutex;

use rs_fints::wire::{Element, RawSegment, serialize, tokenize};
use rs_fints::{BoxFuture, Transport, TransportError, TransportErrorKind};

use crate::fixtures::TestBankConfig;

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
}

#[derive(Debug)]
struct ActiveDialog {
    expected_msg_num: u32,
    ended: bool,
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

        // Extract PIN from HNSHA DE 3 (text `<pin>` or group `[<pin>, <tan>]`)
        let submitted_pin = match hnsha.element(2) {
            Some(Element::Text(p)) => p.as_str(),
            Some(Element::Group(items)) => items.first().and_then(Element::as_text).unwrap_or(""),
            _ => "",
        };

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

        Err(TransportError::new(
            TransportErrorKind::Other,
            "testbank: unsupported request segments in Wave 1",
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
