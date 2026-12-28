use super::*;
use crate::wire::{serialize, tokenize};

#[test]
fn encodes_hktan_v6_and_v7_processes_and_trims_trailing_empties() {
    // Process 4 with medium
    let mut p4 = HktanRequest::process_4(6, "HKIDN", Some("iPhone-Push".into()))
        .encode()
        .unwrap();
    p4.number = 5;
    assert_eq!(
        serialize(&[p4]).unwrap(),
        b"HKTAN:5:6+4+HKIDN+++++++++iPhone-Push'"
    );

    // Process 4 without medium (e.g., HKTAB discovery) trims trailing empty DEs
    let mut p4_no_med = HktanRequest::process_4(7, "HKTAB", None).encode().unwrap();
    p4_no_med.number = 5;
    assert_eq!(serialize(&[p4_no_med]).unwrap(), b"HKTAN:5:7+4+HKTAB'");

    // Process 2 (TAN submission / v6 poll)
    let mut p2 = HktanRequest::process_2(6, "REF-12345").encode().unwrap();
    p2.number = 3;
    assert_eq!(serialize(&[p2]).unwrap(), b"HKTAN:3:6+2++++REF-12345+N'");

    // Process S (v7 decoupled poll)
    let mut ps = HktanRequest::process_s(7, "REF-999").encode().unwrap();
    ps.number = 3;
    assert_eq!(serialize(&[ps]).unwrap(), b"HKTAN:3:7+S++++REF-999+N'");

    // Process S rejected on v6
    assert!(HktanRequest::process_s(6, "REF-999").encode().is_err());

    // Cancel sets DE 7 = J
    let mut cancel = HktanRequest::cancel(7, "REF-CANCEL").encode().unwrap();
    cancel.number = 3;
    assert_eq!(
        serialize(&[cancel]).unwrap(),
        b"HKTAN:3:7+2++++REF-CANCEL++J'"
    );

    // Unsupported version rejected
    assert!(HktanRequest::process_4(5, "HKIDN", None).encode().is_err());
}

#[test]
fn decodes_hitan_v6_and_v7_including_nochallenge_and_valid_until() {
    let png_stub = b"\x89PNG\r\n\x1a\n";
    let mut hhduc = Vec::new();
    let mime = b"image/png";
    hhduc.extend_from_slice(&(mime.len() as u16).to_be_bytes());
    hhduc.extend_from_slice(mime);
    hhduc.extend_from_slice(&(png_stub.len() as u16).to_be_bytes());
    hhduc.extend_from_slice(png_stub);

    let wire_seg = RawSegment::new(
        "HITAN",
        4,
        7,
        vec![
            Element::text("4"),
            Element::Empty,
            Element::text("TASK-42"),
            Element::text("Bitte scannen"),
            Element::binary(hhduc.clone()),
            Element::group(vec![Element::text("20261223"), Element::text("153045")]),
            Element::text("photoTAN-Gerät"),
        ],
    )
    .with_reference(5);
    let raw = serialize(&[wire_seg]).unwrap();
    let parsed = tokenize(&raw).unwrap();
    let hitan = decode_hitan(&parsed[0]).unwrap();

    assert_eq!(hitan.version, 7);
    assert_eq!(hitan.tan_process, TanProcess::Process4);
    assert_eq!(hitan.task_reference.as_deref(), Some("TASK-42"));
    assert_eq!(hitan.challenge_text.as_deref(), Some("Bitte scannen"));
    assert_eq!(hitan.challenge_hhduc.as_deref(), Some(hhduc.as_slice()));
    assert_eq!(
        hitan.valid_until,
        Some(DateTime::constant(2026, 12, 23, 15, 30, 45, 0))
    );
    assert_eq!(hitan.tan_medium_name.as_deref(), Some("photoTAN-Gerät"));

    // Literal "nochallenge" placeholder is normalized to None
    let nochal = tokenize(b"HITAN:4:6:5+4++REF-NC+nochallenge'").unwrap();
    let decoded = decode_hitan(&nochal[0]).unwrap();
    assert_eq!(decoded.version, 6);
    assert_eq!(decoded.task_reference.as_deref(), Some("REF-NC"));
    assert_eq!(decoded.challenge_text, None);
}

#[test]
fn decodes_hhduc_matrix_image_flicker_and_malformed_bounds() {
    // Matrix image
    let mut matrix = Vec::new();
    matrix.extend_from_slice(&(9u16).to_be_bytes());
    matrix.extend_from_slice(b"image/png");
    matrix.extend_from_slice(&(4u16).to_be_bytes());
    matrix.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(
        decode_hhduc(&matrix),
        Some(TanMedia::Image {
            mime_type: "image/png".into(),
            data: vec![0xDE, 0xAD, 0xBE, 0xEF],
        })
    );

    // Printable ASCII flicker code
    assert_eq!(
        decode_hhduc(b"  0F8105123456041234  \r\n"),
        Some(TanMedia::Flicker("0F8105123456041234".into()))
    );

    // Truncated matrix header with binary bytes -> None (no panic)
    let truncated = [0x00, 0x09, b'i', b'm', b'a', 0xFF];
    assert_eq!(decode_hhduc(&truncated), None);

    // Declared data length exceeds buffer -> None
    let mut bad_len = Vec::new();
    bad_len.extend_from_slice(&(9u16).to_be_bytes());
    bad_len.extend_from_slice(b"image/png");
    bad_len.extend_from_slice(&(50u16).to_be_bytes());
    bad_len.extend_from_slice(&[0x01, 0x02, 0xFF]);
    assert_eq!(decode_hhduc(&bad_len), None);

    // Empty input -> None
    assert_eq!(decode_hhduc(b""), None);
}

#[test]
fn encodes_hktab_and_decodes_hitab_v4_and_v5() {
    let mut h4 = HktabRequest::all(4).encode().unwrap();
    h4.number = 5;
    assert_eq!(serialize(&[h4]).unwrap(), b"HKTAB:5:4+0+A'");

    let mut h5 = HktabRequest::all(5).encode().unwrap();
    h5.number = 5;
    assert_eq!(serialize(&[h5]).unwrap(), b"HKTAB:5:5+0+A'");

    assert!(HktabRequest::all(3).encode().is_err());

    // HITAB:5 layout (offset +1 due to Sicherheitsfunktion at [2], KtvV3 at [6..=9],
    // dates at [10]/[11], TAN list at [12], name at [13], masked mobile at [14]).
    let hitab5_raw = b"HITAB:5:5:5+0+M:1:921::::::::20240101:20281231::iPhone-Push:?+49****890+G:2:922:123456:01:02::::::::chipTAN-Karte'";
    let segs = tokenize(hitab5_raw).unwrap();
    let hitab = decode_hitab(&segs[0]).unwrap();
    assert_eq!(hitab.version, 5);
    assert_eq!(hitab.usage_option, 0);
    assert_eq!(hitab.media.len(), 2);

    assert_eq!(hitab.media[0].name, "iPhone-Push");
    assert_eq!(hitab.media[0].class.as_deref(), Some("M"));
    assert_eq!(hitab.media[0].status, Some(1));
    assert_eq!(
        hitab.media[0]
            .security_function
            .as_ref()
            .map(SecurityFunction::as_str),
        Some("921")
    );
    assert_eq!(hitab.media[0].valid_from, Some(Date::constant(2024, 1, 1)));
    assert_eq!(hitab.media[0].valid_to, Some(Date::constant(2028, 12, 31)));
    assert_eq!(hitab.media[0].mobile_masked.as_deref(), Some("+49****890"));

    assert_eq!(hitab.media[1].name, "chipTAN-Karte");
    assert_eq!(hitab.media[1].class.as_deref(), Some("G"));
    assert_eq!(hitab.media[1].status, Some(2));
    assert_eq!(
        hitab.media[1]
            .security_function
            .as_ref()
            .map(SecurityFunction::as_str),
        Some("922")
    );
    assert_eq!(hitab.media[1].valid_from, None);

    // HITAB:4 layout (no Sicherheitsfunktion; KtvV3 at [5..=8], dates at [9]/[10],
    // TAN list at [11], name at [12], masked mobile at [13]).
    let hitab4_populated = b"HITAB:5:4:5+0+G:1:::::::::::BestSign-Device-1+M:2:99999999:::::::20250101:20291231::Mobile-App:?+49****123'";
    let segs4p = tokenize(hitab4_populated).unwrap();
    let hitab4p = decode_hitab(&segs4p[0]).unwrap();
    assert_eq!(hitab4p.version, 4);
    assert_eq!(hitab4p.media.len(), 2);
    assert_eq!(hitab4p.media[0].name, "BestSign-Device-1");
    assert_eq!(hitab4p.media[0].class.as_deref(), Some("G"));
    assert_eq!(hitab4p.media[0].status, Some(1));
    assert_eq!(hitab4p.media[0].security_function, None);
    assert_eq!(hitab4p.media[1].name, "Mobile-App");
    assert_eq!(hitab4p.media[1].class.as_deref(), Some("M"));
    assert_eq!(hitab4p.media[1].status, Some(2));
    assert_eq!(hitab4p.media[1].security_function, None);
    assert_eq!(
        hitab4p.media[1].valid_from,
        Some(Date::constant(2025, 1, 1))
    );
    assert_eq!(
        hitab4p.media[1].valid_to,
        Some(Date::constant(2029, 12, 31))
    );
    assert_eq!(
        hitab4p.media[1].mobile_masked.as_deref(),
        Some("+49****123")
    );

    // HITAB:4 with empty media list
    let hitab4_raw = b"HITAB:5:4:5+0'";
    let segs4 = tokenize(hitab4_raw).unwrap();
    let hitab4 = decode_hitab(&segs4[0]).unwrap();
    assert_eq!(hitab4.version, 4);
    assert!(hitab4.media.is_empty());
}

#[test]
fn tan_segment_codecs_hhduc_and_hitab_error_paths() {
    // --- TanProcess::from_wire ---
    assert_eq!(TanProcess::from_wire("4"), Some(TanProcess::Process4));
    assert_eq!(TanProcess::from_wire("2"), Some(TanProcess::Process2));
    assert_eq!(TanProcess::from_wire("S"), Some(TanProcess::ProcessS));
    assert_eq!(TanProcess::from_wire("1"), None);
    assert_eq!(TanProcess::from_wire(""), None);

    // --- HktanRequest::encode missing task_reference for process 2, S, cancel ---
    for req in [
        HktanRequest::process_2(6, ""),
        HktanRequest::process_2(7, "   "),
        HktanRequest::process_s(7, ""),
        HktanRequest::cancel(6, ""),
        HktanRequest {
            version: 7,
            tan_process: TanProcess::Process4,
            order_code: None,
            account_kti: None,
            order_hash: None,
            task_reference: None,
            further_tan_follows: None,
            cancel_order: Some(true),
            tan_medium_name: None,
        },
    ] {
        assert!(matches!(
            req.encode(),
            Err(CodecError::MissingField {
                field: "task_reference",
                ..
            })
        ));
    }

    // --- decode_hitan ---
    assert!(matches!(
        decode_hitan(&RawSegment::new("HKTAN", 3, 7, vec![])),
        Err(CodecError::UnexpectedSegment {
            expected: "HITAN",
            ..
        })
    ));
    assert!(matches!(
        decode_hitan(&RawSegment::new("HITAN", 3, 5, vec![])),
        Err(CodecError::UnsupportedVersion { version: 5, .. })
    ));
    assert!(matches!(
        decode_hitan(&RawSegment::new("HITAN", 3, 7, vec![Element::text("9")])),
        Err(CodecError::InvalidField {
            field: "tan_process",
            ..
        })
    ));

    // Binary order_hash, Text HHD_UC, nochallenge stripped, empty DEG valid_until
    let hitan_ok = decode_hitan(&RawSegment::new(
        "HITAN",
        3,
        7,
        vec![
            Element::text("4"),
            Element::binary(vec![0xDE, 0xAD]),
            Element::text("REF-1"),
            Element::text("nochallenge"),
            Element::text("1234ABCD"),
            Element::group(vec![]),
            Element::text("iPhone"),
        ],
    ))
    .unwrap();
    assert_eq!(hitan_ok.order_hash, Some(vec![0xDE, 0xAD]));
    assert_eq!(hitan_ok.challenge_text, None);
    assert_eq!(hitan_ok.challenge_hhduc, Some(b"1234ABCD".to_vec()));
    assert_eq!(hitan_ok.valid_until, None);
    assert_eq!(hitan_ok.tan_medium_name.as_deref(), Some("iPhone"));

    // Valid valid_until datetime
    let hitan_dt = decode_hitan(&RawSegment::new(
        "HITAN",
        3,
        6,
        vec![
            Element::text("4"),
            Element::Empty,
            Element::text("REF-2"),
            Element::Empty,
            Element::Empty,
            Element::group(vec![Element::text("20260315"), Element::text("143059")]),
        ],
    ))
    .unwrap();
    assert_eq!(
        hitan_dt.valid_until,
        Some(DateTime::constant(2026, 3, 15, 14, 30, 59, 0))
    );

    // Malformed valid_until date and time
    for (date, time, expected_field) in [
        ("20260230", "120000", "valid_until.date"),
        ("00000000", "120000", "valid_until.date"),
        ("202601", "120000", "valid_until.date"),
        ("20260315", "1200", "valid_until.time"),
        ("20260315", "12a000", "valid_until.time"),
        ("20260315", "250000", "valid_until"),
    ] {
        let seg = RawSegment::new(
            "HITAN",
            3,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::group(vec![Element::text(date), Element::text(time)]),
            ],
        );
        let err = decode_hitan(&seg).unwrap_err();
        assert!(
            matches!(err, CodecError::InvalidField { field, .. } if field == expected_field),
            "HITAN valid_until ({date}:{time}) expected {expected_field}, got {err:?}"
        );
    }

    // --- decode_hhduc malformed matrix image edge cases ---
    assert_eq!(decode_hhduc(&[]), None);
    // Truncated < 4 bytes with non-printable byte
    assert_eq!(decode_hhduc(&[0x00, 0x01, 0xFF]), None);
    // Zero mime length with non-printable payload
    assert_eq!(decode_hhduc(&[0x00, 0x00, 0x00, 0x01, 0xFF]), None);
    // Mime length exceeds buffer
    assert_eq!(decode_hhduc(&[0x00, 0x20, b'a', b'/', b'b', 0xFF]), None);
    // Bad mime (no slash)
    assert_eq!(
        decode_hhduc(&[0x00, 0x04, b't', b'e', b'x', b't', 0x00, 0x01, 0xFF]),
        None
    );
    // Data length == 0
    let mut zero_data = vec![0x00, 0x09];
    zero_data.extend_from_slice(b"image/png");
    zero_data.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(decode_hhduc(&zero_data), None);
    // Payload length mismatch (declared 10 bytes, only 2 bytes present)
    let mut short_data = vec![0x00, 0x09];
    short_data.extend_from_slice(b"image/png");
    short_data.extend_from_slice(&[0x00, 0x0A, 0x89, 0x50]);
    assert_eq!(decode_hhduc(&short_data), None);

    // Valid matrix image
    let mut valid_img = vec![0x00, 0x09];
    valid_img.extend_from_slice(b"image/png");
    valid_img.extend_from_slice(&[0x00, 0x02, 0x89, 0x50]);
    assert_eq!(
        decode_hhduc(&valid_img),
        Some(TanMedia::Image {
            mime_type: "image/png".into(),
            data: vec![0x89, 0x50],
        })
    );

    // --- decode_hitab ---
    assert!(matches!(
        decode_hitab(&RawSegment::new("HKTAB", 3, 5, vec![])),
        Err(CodecError::UnexpectedSegment {
            expected: "HITAB",
            ..
        })
    ));
    assert!(matches!(
        decode_hitab(&RawSegment::new("HITAB", 3, 3, vec![])),
        Err(CodecError::UnsupportedVersion { version: 3, .. })
    ));

    // Entry with missing status (None), invalid/short dates (None), and skipped empty/nameless entries
    let mut v5_entry = vec![Element::Empty; 15];
    v5_entry[0] = Element::text("M"); // class
    v5_entry[1] = Element::Empty; // missing status -> None
    v5_entry[2] = Element::text("921"); // sec_func
    v5_entry[10] = Element::text("00000000"); // invalid/zero valid_from -> None
    v5_entry[11] = Element::text("202602"); // short valid_to -> None
    v5_entry[13] = Element::text("pushTAN App"); // name (12 + 1)

    let hitab_ok = decode_hitab(&RawSegment::new(
        "HITAB",
        4,
        5,
        vec![
            Element::text("0"),
            Element::Empty,             // skipped (empty)
            Element::text("non-group"), // skipped (missing name at idx 13)
            Element::group(v5_entry),   // parsed
        ],
    ))
    .unwrap();
    assert_eq!(hitab_ok.media.len(), 1);
    assert_eq!(hitab_ok.media[0].name, "pushTAN App");
    assert_eq!(hitab_ok.media[0].status, None);
    assert_eq!(hitab_ok.media[0].valid_from, None);
    assert_eq!(hitab_ok.media[0].valid_to, None);

    // Invalid status code
    let mut bad_status = vec![Element::Empty; 14];
    bad_status[1] = Element::text("abc");
    bad_status[12] = Element::text("Device"); // v4 name idx = 12
    assert!(matches!(
        decode_hitab(&RawSegment::new(
            "HITAB",
            4,
            4,
            vec![Element::text("0"), Element::group(bad_status)],
        )),
        Err(CodecError::InvalidField {
            field: "status",
            ..
        })
    ));
}
