use super::*;
use crate::wire::tokenize;

fn make_v5_tuple(sf: &str, name: &str, include_field_21: bool) -> Vec<Element> {
    let mut v = vec![
        Element::text(sf),        // 0 sec_func
        Element::text("2"),       // 1 tan_process
        Element::text("chipTAN"), // 2 tech_id
        Element::text("HHD"),     // 3 zka_id
        Element::text("1.4"),     // 4 zka_ver
        Element::text(name),      // 5 name
        Element::text("6"),       // 6 max_tan_len
        Element::text("2"),       // 7 allowed_format
        Element::text("TAN"),     // 8 text_return_val
        Element::text("3"),       // 9 max_return_len
        Element::text("1"),       // 10 multi_tan
        Element::text("1"),       // 11 tan_time_dlg
        Element::text("1"),       // 12 tan_list_num
        Element::text("J"),       // 13 cancel_unused
        Element::text("J"),       // 14 cancel_allowed
        Element::text("0"),       // 15 sms_acct_req
        Element::text("0"),       // 16 order_acct_req
        Element::text("N"),       // 17 challenge_class_req
        Element::text("J"),       // 18 challenge_structured
        Element::text("00"),      // 19 init_mode
        Element::text("2"),       // 20 tan_medium_req
    ];
    if include_field_21 {
        v.push(Element::text("5")); // 21 supported_media_num
    }
    v
}

fn make_v6_tuple(
    sf: &str,
    name: &str,
    challenge_structured: &str,
    response_hhd_uc_required: &str,
    include_field_20: bool,
) -> Vec<Element> {
    let mut v = vec![
        Element::text(sf),                       // 0 sec_func
        Element::text("2"),                      // 1 tan_process
        Element::text("photoTAN"),               // 2 tech_id
        Element::text("HHD"),                    // 3 zka_id
        Element::text("1.4"),                    // 4 zka_ver
        Element::text(name),                     // 5 name
        Element::text("6"),                      // 6 max_tan_len
        Element::text("2"),                      // 7 allowed_format
        Element::text("TAN"),                    // 8 text_return_val
        Element::text("3"),                      // 9 max_return_len
        Element::text("1"),                      // 10 multi_tan
        Element::text("1"),                      // 11 tan_time_dlg
        Element::text("N"),                      // 12 cancel_allowed
        Element::text("0"),                      // 13 sms_acct_req
        Element::text("0"),                      // 14 order_acct_req
        Element::text("N"),                      // 15 challenge_class_req
        Element::text(challenge_structured),     // 16 challenge_structured
        Element::text("00"),                     // 17 init_mode
        Element::text("1"),                      // 18 tan_medium_req
        Element::text(response_hhd_uc_required), // 19 response_hhd_uc_required
    ];
    if include_field_20 {
        v.push(Element::text("3")); // 20 supported_media_num
    }
    v
}

fn make_v7_tuple(
    sf: &str,
    name: &str,
    challenge_structured: &str,
    response_hhd_uc_required: &str,
    decoupled_fields: Option<(u32, u32, u32, &str, &str)>,
) -> Vec<Element> {
    let mut v = make_v6_tuple(
        sf,
        name,
        challenge_structured,
        response_hhd_uc_required,
        decoupled_fields.is_some(),
    );
    if let Some((max_polls, first_wait, next_wait, manual, auto_poll)) = decoupled_fields {
        v.push(Element::text(max_polls.to_string())); // 21 max_polls
        v.push(Element::text(first_wait.to_string())); // 22 wait_before_first_poll
        v.push(Element::text(next_wait.to_string())); // 23 wait_before_next_poll
        v.push(Element::text(manual)); // 24 manual_confirmation_allowed
        v.push(Element::text(auto_poll)); // 25 auto_polling_allowed
    }
    v
}

#[test]
fn decode_hibpa_hikom_hipins_hispas_hicazs_hikazs() {
    let wire = concat!(
        "HIBPA:4:3+42+280:12030000+Test Bank+10+1:2+220:300+1000+60+600'",
        "HIKOM:5:4+280:12030000+1+3:https?://bank.example/fints::MIM:1'",
        "HIPINS:6:1+1+1+0+5:20:6:Login:Kunde:HKSAL:N:HKCAZ:J:HKKAZ:N'",
        "HISPAS:7:3+1+1+0+J:N:J:urn?:iso?:std?:iso?:20022?:tech?:xsd?:pain.001.001.03'",
        "HICAZS:8:1+1+1+0+90:J:N:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.08'",
        "HIKAZS:9:7+1+1+0+180:J:N'",
        "HISALS:10:7+1+1+0'",
        "HITABS:11:5+1+1+0'",
        "HIXXX:12:1+custom+extension'"
    );
    let segs = tokenize(wire.as_bytes()).unwrap();

    let hibpa = decode_hibpa(&segs[0]).unwrap();
    assert_eq!(hibpa.bpd_version, 42);
    assert_eq!(hibpa.blz.as_str(), "12030000");
    assert_eq!(hibpa.bank_name, "Test Bank");
    assert_eq!(hibpa.hbci_versions, vec![220, 300]);
    assert_eq!(hibpa.max_timeout, Some(600));

    let hikom = decode_hikom(&segs[1]).unwrap();
    assert_eq!(hikom.comm_params[0].address, "https://bank.example/fints");

    let hipins = decode_hipins(&segs[2]).unwrap();
    assert_eq!(hipins.min_pin_len, Some(5));
    assert_eq!(hipins.max_pin_len, Some(20));
    assert_eq!(hipins.job_tan_required.get("HKSAL"), Some(&false));
    assert_eq!(hipins.job_tan_required.get("HKCAZ"), Some(&true));

    let hispas = decode_hispas(&segs[3]).unwrap();
    assert!(hispas.single_account_query);
    assert!(!hispas.national_account_allowed);
    assert_eq!(hispas.structured_purpose, Some(true));
    assert_eq!(hispas.sepa_descriptors.len(), 1);

    let hicazs = decode_hicazs(&segs[4]).unwrap();
    assert_eq!(hicazs.days_stored, Some(90));
    assert_eq!(
        hicazs.camt_descriptors,
        vec!["urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"]
    );

    let hikazs = decode_hikazs(&segs[5]).unwrap();
    assert_eq!(hikazs.version, 7);
    assert_eq!(hikazs.days_stored, Some(180));

    let hisals = decode_hisals(&segs[6]).unwrap();
    assert_eq!(hisals.version, 7);

    let hitabs = decode_hitabs(&segs[7]).unwrap();
    assert_eq!(hitabs.version, 5);

    assert!(matches!(
        decode_param_segment(&segs[8]),
        ParsedSegment::Raw { error: None, .. }
    ));
}

#[test]
fn decode_hitans_v5_v6_v7_strides_and_trimmed_final_tuples() {
    // HITANS v5: stride 22, final tuple length 21 (supported_media_num omitted)
    let v5_tuple_full = "910:2:chipTAN:HHD:1.4:chipTAN optisch:6:1:TAN:6:1:N:0:N:J:N:N:N:J:00:2:5";
    let v5_tuple_short = "920:2:smsTAN:::smsTAN:6:1:TAN:6:1:N:0:N:N:N:N:N:N:00:1";
    let v5_wire = format!("HITANS:10:5+1+1+0+N:N:0:{v5_tuple_full}:{v5_tuple_short}'");
    let v5 = decode_hitans(&tokenize(v5_wire.as_bytes()).unwrap()[0]).unwrap();
    assert_eq!(v5.methods.len(), 2);
    assert_eq!(v5.methods[0].sec_func.as_str(), "910");
    assert_eq!(v5.methods[0].challenge_structured, Some(true));
    assert_eq!(v5.methods[0].tan_medium_req, 2);
    assert_eq!(v5.methods[0].supported_media_num, Some(5));
    assert_eq!(v5.methods[1].sec_func.as_str(), "920");
    assert_eq!(v5.methods[1].supported_media_num, None);

    // HITANS v6: stride 21 (first tuple full 21, second tuple trimmed 20 without supported_media_num)
    let v6_tuple_full = "921:2:pushTAN:Decoupled:1.0:pushTAN:6:1:TAN:6:N:0:J:N:N:N:J:00:2:N:5";
    let v6_tuple_short = "922:2:photoTAN:HHD:1.4:photoTAN:6:1:TAN:6:N:0:N:N:N:N:N:01:0:J";
    let v6_wire = format!("HITANS:11:6+1+1+0+N:N:0:{v6_tuple_full}:{v6_tuple_short}'");
    let v6 = decode_hitans(&tokenize(v6_wire.as_bytes()).unwrap()[0]).unwrap();
    assert_eq!(v6.methods.len(), 2);
    assert_eq!(v6.methods[0].sec_func.as_str(), "921");
    assert!(v6.methods[0].cancel_allowed);
    assert_eq!(v6.methods[0].challenge_structured, Some(true));
    assert_eq!(v6.methods[0].init_mode, "00");
    assert_eq!(v6.methods[0].tan_medium_req, 2);
    assert_eq!(v6.methods[0].response_hhd_uc_required, Some(false));
    assert_eq!(v6.methods[0].supported_media_num, Some(5));
    assert_eq!(v6.methods[1].sec_func.as_str(), "922");
    assert!(!v6.methods[1].cancel_allowed);
    assert_eq!(v6.methods[1].challenge_structured, Some(false));
    assert_eq!(v6.methods[1].init_mode, "01");
    assert_eq!(v6.methods[1].tan_medium_req, 0);
    assert_eq!(v6.methods[1].response_hhd_uc_required, Some(true));
    assert_eq!(v6.methods[1].supported_media_num, None);

    // HITANS v7: stride 26 (first tuple full 26, second tuple 20 with supported_media_num and decoupled fields omitted)
    let v7_decoupled =
        "940:2:AppTAN:Decoupled:1.0:App Freigabe:6:1:TAN:6:N:0:J:N:N:N:J:00:2:N:5:60:5:2:J:J";
    let v7_non_decoupled = "922:2:photoTAN:HHD:1.4:photoTAN:6:1:TAN:6:N:0:N:N:N:N:N:00:0:J";
    let v7_wire = format!("HITANS:12:7+1+1+0+N:N:0:{v7_decoupled}:{v7_non_decoupled}'");
    let v7 = decode_hitans(&tokenize(v7_wire.as_bytes()).unwrap()[0]).unwrap();
    assert_eq!(v7.methods.len(), 2);
    assert_eq!(v7.methods[0].sec_func.as_str(), "940");
    assert_eq!(v7.methods[0].challenge_structured, Some(true));
    assert_eq!(v7.methods[0].tan_medium_req, 2);
    assert_eq!(v7.methods[0].response_hhd_uc_required, Some(false));
    assert_eq!(v7.methods[0].supported_media_num, Some(5));
    assert_eq!(v7.methods[0].max_polls, Some(60));
    assert_eq!(v7.methods[0].wait_before_first_poll, Some(5));
    assert_eq!(v7.methods[0].wait_before_next_poll, Some(2));
    assert_eq!(v7.methods[0].manual_confirmation_allowed, Some(true));
    assert_eq!(v7.methods[0].auto_polling_allowed, Some(true));
    assert_eq!(v7.methods[1].sec_func.as_str(), "922");
    assert_eq!(v7.methods[1].challenge_structured, Some(false));
    assert_eq!(v7.methods[1].tan_medium_req, 0);
    assert_eq!(v7.methods[1].response_hhd_uc_required, Some(true));
    assert_eq!(v7.methods[1].supported_media_num, None);
    assert_eq!(v7.methods[1].max_polls, None);
    assert_eq!(v7.methods[1].auto_polling_allowed, None);
}

#[test]
fn decode_hiupa_and_hiupd() {
    let wire = concat!(
        "HIUPA:20:4+alice+7+0'",
        "HIUPD:21:6+000123456:01:280:12030000+DE89370400440532013000+alice+1+EUR+Max Mustermann++Girokonto++HKSAL:1+HKCAZ:1+HKKAZ:1'"
    );
    let segs = tokenize(wire.as_bytes()).unwrap();
    let hiupa = decode_hiupa(&segs[0]).unwrap();
    assert_eq!(hiupa.user_id.as_str(), "alice");
    assert_eq!(hiupa.upd_version, 7);
    assert_eq!(hiupa.upd_usage, 0);

    let hiupd = decode_hiupd(&segs[1]).unwrap();
    assert_eq!(hiupd.account_number.as_deref(), Some("000123456"));
    assert_eq!(hiupd.subaccount.as_deref(), Some("01"));
    assert_eq!(hiupd.blz.as_ref().map(Blz::as_str), Some("12030000"));
    assert_eq!(
        hiupd.iban.as_ref().map(Iban::as_str),
        Some("DE89370400440532013000")
    );
    assert_eq!(hiupd.currency.as_ref().map(Currency::as_str), Some("EUR"));
    assert_eq!(hiupd.owner_name_1.as_deref(), Some("Max Mustermann"));
    assert_eq!(hiupd.product_name.as_deref(), Some("Girokonto"));
    assert_eq!(hiupd.allowed_orders.len(), 3);
    assert_eq!(hiupd.allowed_orders[1].code, "HKCAZ");
}

#[test]
fn param_segments_dispatch_and_validation_error_paths() {
    // --- decode_param_segment dispatch for HIBPA, HIUPA, HIUPD, unknown, and malformed ---
    let hibpa_ok = tokenize(b"HIBPA:4:3+7+280:10000000+Test Bank+10+1+300'").unwrap();
    assert!(matches!(
        decode_param_segment(&hibpa_ok[0]),
        ParsedSegment::Typed(ParamSegment::Hibpa(_))
    ));

    let hiupa_ok = tokenize(b"HIUPA:5:4+alice+2+0'").unwrap();
    assert!(matches!(
        decode_param_segment(&hiupa_ok[0]),
        ParsedSegment::Typed(ParamSegment::Hiupa(_))
    ));

    let hiupd_ok =
        tokenize(b"HIUPD:6:6+0012345::280:10000000+DE00100000000000000001+alice+1+EUR'").unwrap();
    assert!(matches!(
        decode_param_segment(&hiupd_ok[0]),
        ParsedSegment::Typed(ParamSegment::Hiupd(_))
    ));

    let hibpa_malformed = RawSegment::new("HIBPA", 4, 3, vec![Element::text("1")]);
    assert!(matches!(
        decode_param_segment(&hibpa_malformed),
        ParsedSegment::Raw { error: Some(_), .. }
    ));

    let unknown_seg = RawSegment::new("HIZZZ", 9, 1, vec![Element::text("custom")]);
    assert!(matches!(
        decode_param_segment(&unknown_seg),
        ParsedSegment::Raw { error: None, .. }
    ));

    // --- decode_hibpa ---
    assert!(matches!(
        decode_hibpa(&RawSegment::new("HIBPA", 4, 3, vec![Element::text("1")])),
        Err(CodecError::MissingField { field: "kik", .. })
    ));
    assert!(matches!(
        decode_hibpa(&RawSegment::new(
            "HIBPA",
            4,
            3,
            vec![
                Element::text("1"),
                Element::group(vec![Element::text("280"), Element::text("BAD")]),
                Element::text("Bank"),
                Element::text("5"),
            ],
        )),
        Err(CodecError::InvalidField { field: "blz", .. })
    ));
    assert!(matches!(
        decode_hibpa(&RawSegment::new(
            "HIBPA",
            4,
            3,
            vec![
                Element::text("1"),
                Element::group(vec![Element::text("280"), Element::text("10000000")]),
                Element::text("Bank"),
                Element::text("5"),
                Element::group(vec![Element::text("notnum")]),
                Element::text("300"),
            ],
        )),
        Err(CodecError::InvalidField {
            field: "languages",
            ..
        })
    ));
    assert!(matches!(
        decode_hibpa(&RawSegment::new(
            "HIBPA",
            4,
            3,
            vec![
                Element::text("1"),
                Element::group(vec![Element::text("280"), Element::text("10000000")]),
                Element::text("Bank"),
                Element::text("5"),
                Element::text("1"),
                Element::group(vec![Element::text("300"), Element::text("xyz")]),
            ],
        )),
        Err(CodecError::InvalidField {
            field: "hbci_versions",
            ..
        })
    ));
    // Omitted languages / hbci_versions default to empty Vec
    let hibpa_min = decode_hibpa(&RawSegment::new(
        "HIBPA",
        4,
        3,
        vec![
            Element::text("1"),
            Element::group(vec![Element::text("280"), Element::text("10000000")]),
            Element::text("Bank"),
            Element::text("5"),
        ],
    ))
    .unwrap();
    assert!(hibpa_min.languages.is_empty());
    assert!(hibpa_min.hbci_versions.is_empty());

    // --- decode_hikom ---
    assert!(matches!(
        decode_hikom(&RawSegment::new("HIKOM", 5, 4, vec![])),
        Err(CodecError::MissingField { field: "kik", .. })
    ));
    assert!(matches!(
        decode_hikom(&RawSegment::new(
            "HIKOM",
            5,
            4,
            vec![Element::group(vec![
                Element::text("280"),
                Element::text("BADBLZ"),
            ])],
        )),
        Err(CodecError::InvalidField { field: "blz", .. })
    ));
    let hikom_skip = decode_hikom(&RawSegment::new(
        "HIKOM",
        5,
        4,
        vec![
            Element::group(vec![Element::text("280"), Element::text("10000000")]),
            Element::Empty,
            Element::Empty,
            Element::group(vec![]),
            Element::group(vec![
                Element::text("3"),
                Element::text("https://bank.example/fints"),
            ]),
        ],
    ))
    .unwrap();
    assert_eq!(hikom_skip.comm_params.len(), 1);
    assert_eq!(hikom_skip.comm_params[0].service, 3);

    // --- decode_hipins ---
    assert!(matches!(
        decode_hipins(&RawSegment::new(
            "HIPINS",
            6,
            1,
            vec![Element::text("1"), Element::text("1"), Element::text("0")],
        )),
        Err(CodecError::MissingField {
            field: "pin_tan_params",
            ..
        })
    ));

    // --- decode_hitans ---
    assert!(matches!(
        decode_hitans(&RawSegment::new(
            "HITANS",
            7,
            7,
            vec![Element::text("1"), Element::text("1"), Element::text("0")],
        )),
        Err(CodecError::MissingField {
            field: "tan_params",
            ..
        })
    ));
    assert!(matches!(
        decode_hitans(&RawSegment::new("HITANS", 7, 8, vec![])),
        Err(CodecError::UnsupportedVersion { version: 8, .. })
    ));
    assert!(matches!(
        decode_hitans(&RawSegment::new(
            "HITANS",
            7,
            7,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![Element::text("X"), Element::text("N")]),
            ],
        )),
        Err(CodecError::InvalidField {
            field: "one_step_allowed",
            ..
        })
    ));
    assert!(matches!(
        decode_hitans(&RawSegment::new(
            "HITANS",
            7,
            7,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![Element::text("N"), Element::text("Y")]),
            ],
        )),
        Err(CodecError::InvalidField {
            field: "multi_tan_allowed",
            ..
        })
    ));

    // Invalid sec_func, invalid J/N in tuple, and invalid tan_medium_req (not 0/1/2)
    let hitans_with_tuple = |version: u16, tuple: Vec<Element>| {
        let mut comps = vec![Element::text("N"), Element::text("N"), Element::text("0")];
        comps.extend(tuple);
        RawSegment::new(
            "HITANS",
            7,
            version,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(comps),
            ],
        )
    };

    let mut bad_sf = make_v6_tuple("922", "photoTAN", "J", "N", true);
    bad_sf[0] = Element::text("abc");
    assert!(matches!(
        decode_hitans(&hitans_with_tuple(6, bad_sf)),
        Err(CodecError::InvalidField {
            field: "sec_func",
            ..
        })
    ));

    let mut bad_cancel = make_v6_tuple("922", "photoTAN", "J", "N", true);
    bad_cancel[12] = Element::text("X");
    assert!(matches!(
        decode_hitans(&hitans_with_tuple(6, bad_cancel)),
        Err(CodecError::InvalidField {
            field: "cancel_allowed",
            ..
        })
    ));

    let mut bad_medium = make_v6_tuple("922", "photoTAN", "J", "N", true);
    bad_medium[18] = Element::text("3");
    assert!(matches!(
        decode_hitans(&hitans_with_tuple(6, bad_medium)),
        Err(CodecError::InvalidField {
            field: "tan_medium_req",
            ..
        })
    ));

    // Also cover tan_medium_req = "0" and invalid v5 cancel_allowed + v7 auto_polling_allowed
    let mut zero_medium = make_v5_tuple("910", "chipTAN", true);
    zero_medium[20] = Element::text("0");
    let decoded_zero = decode_hitans(&hitans_with_tuple(5, zero_medium)).unwrap();
    assert_eq!(decoded_zero.methods[0].tan_medium_req, 0);

    let mut bad_v5_cancel = make_v5_tuple("910", "chipTAN", true);
    bad_v5_cancel[14] = Element::text("?");
    assert!(matches!(
        decode_hitans(&hitans_with_tuple(5, bad_v5_cancel)),
        Err(CodecError::InvalidField {
            field: "cancel_allowed",
            ..
        })
    ));

    let bad_v7_auto = make_v7_tuple("921", "pushTAN", "J", "N", Some((10, 5, 2, "N", "Z")));
    assert!(matches!(
        decode_hitans(&hitans_with_tuple(7, bad_v7_auto)),
        Err(CodecError::InvalidField {
            field: "auto_polling_allowed",
            ..
        })
    ));

    // --- decode_hiupa ---
    assert!(matches!(
        decode_hiupa(&RawSegment::new(
            "HIUPA",
            8,
            4,
            vec![Element::Empty, Element::text("1"), Element::text("0")],
        )),
        Err(CodecError::MissingField {
            field: "user_id",
            ..
        })
    ));
    assert!(matches!(
        decode_hiupa(&RawSegment::new(
            "HIUPA",
            8,
            4,
            vec![Element::text("   "), Element::text("1"), Element::text("0")],
        )),
        Err(CodecError::InvalidField {
            field: "user_id",
            ..
        })
    ));

    // --- decode_hiupd ---
    // Missing KTV group (Empty) + missing IBAN + non-group/short/bad allowed-order entries skipped
    let hiupd_edge = decode_hiupd(&RawSegment::new(
        "HIUPD",
        9,
        6,
        vec![
            Element::Empty,         // 0: empty KTV
            Element::Empty,         // 1: missing IBAN
            Element::text("alice"), // 2: customer_id
            Element::Empty,         // 3: account_type
            Element::Empty,         // 4: currency
            Element::Empty,         // 5: owner_name_1
            Element::Empty,         // 6: owner_name_2
            Element::Empty,         // 7: product_name
            Element::Empty,         // 8: limit
            Element::text("trailing-non-group"),
            Element::group(vec![Element::Empty]),
            Element::group(vec![Element::text("A")]), // too short (<2)
            Element::group(vec![Element::text("hk_bad")]), // lowercase/underscore
            Element::group(vec![Element::text("TOOLONG")]), // >6 chars
            Element::group(vec![Element::text("HKSAL")]), // valid, default needed_signatures=1
        ],
    ))
    .unwrap();
    assert_eq!(hiupd_edge.blz, None);
    assert_eq!(hiupd_edge.iban, None);
    assert_eq!(hiupd_edge.allowed_orders.len(), 1);
    assert_eq!(hiupd_edge.allowed_orders[0].code, "HKSAL");
    assert_eq!(hiupd_edge.allowed_orders[0].needed_signatures, 1);

    // HIUPD with completely missing elements (no KTV at all -> missing customer_id)
    assert!(matches!(
        decode_hiupd(&RawSegment::new("HIUPD", 9, 6, vec![])),
        Err(CodecError::MissingField {
            field: "customer_id",
            ..
        })
    ));

    // HIUPD invalid BLZ, invalid IBAN, invalid currency
    assert!(matches!(
        decode_hiupd(&RawSegment::new(
            "HIUPD",
            9,
            6,
            vec![
                Element::group(vec![
                    Element::text("12345"),
                    Element::Empty,
                    Element::text("280"),
                    Element::text("BADBLZ"),
                ]),
                Element::Empty,
                Element::text("alice"),
            ],
        )),
        Err(CodecError::InvalidField { field: "blz", .. })
    ));
    assert!(matches!(
        decode_hiupd(&RawSegment::new(
            "HIUPD",
            9,
            6,
            vec![
                Element::Empty,
                Element::text("BADIBAN"),
                Element::text("alice"),
            ],
        )),
        Err(CodecError::InvalidField { field: "iban", .. })
    ));
    assert!(matches!(
        decode_hiupd(&RawSegment::new(
            "HIUPD",
            9,
            6,
            vec![
                Element::Empty,
                Element::Empty,
                Element::text("alice"),
                Element::Empty,
                Element::text("12"),
            ],
        )),
        Err(CodecError::InvalidField {
            field: "currency",
            ..
        })
    ));

    // --- decode_hispas ---
    assert!(matches!(
        decode_hispas(&RawSegment::new(
            "HISPAS",
            10,
            3,
            vec![Element::text("1"), Element::text("1"), Element::text("0")],
        )),
        Err(CodecError::MissingField {
            field: "sepa_params",
            ..
        })
    ));
    assert!(matches!(
        decode_hispas(&RawSegment::new(
            "HISPAS",
            10,
            3,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![Element::text("X"), Element::text("N")]),
            ],
        )),
        Err(CodecError::InvalidField {
            field: "single_account_query",
            ..
        })
    ));
    assert!(matches!(
        decode_hispas(&RawSegment::new(
            "HISPAS",
            10,
            3,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![Element::text("J"), Element::text("X")]),
            ],
        )),
        Err(CodecError::InvalidField {
            field: "national_account_allowed",
            ..
        })
    ));
    // HISPAS v1 vs v2/v3: v1 does not consume idx 2 as structured_purpose; v2/v3 distinguishes N vs omitted/other
    let hispas_v1 = decode_hispas(&RawSegment::new(
        "HISPAS",
        10,
        1,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(vec![
                Element::text("J"),
                Element::text("N"),
                Element::text("urn:pain.001"),
            ]),
        ],
    ))
    .unwrap();
    assert_eq!(hispas_v1.structured_purpose, None);
    assert_eq!(hispas_v1.sepa_descriptors, vec!["urn:pain.001"]);

    let hispas_v2_n = decode_hispas(&RawSegment::new(
        "HISPAS",
        10,
        2,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(vec![
                Element::text("J"),
                Element::text("J"),
                Element::text("N"),
                Element::text("urn:pain.001"),
            ]),
        ],
    ))
    .unwrap();
    assert_eq!(hispas_v2_n.structured_purpose, Some(false));
    assert_eq!(hispas_v2_n.sepa_descriptors, vec!["urn:pain.001"]);

    let hispas_v3_other = decode_hispas(&RawSegment::new(
        "HISPAS",
        10,
        3,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(vec![
                Element::text("J"),
                Element::text("N"),
                Element::text("urn:direct"),
            ]),
        ],
    ))
    .unwrap();
    assert_eq!(hispas_v3_other.structured_purpose, None);
    assert_eq!(hispas_v3_other.sepa_descriptors, vec!["urn:direct"]);

    // --- decode_hicazs & decode_hikazs & check_code_and_version ---
    assert!(matches!(
        decode_hicazs(&RawSegment::new("HIKAZS", 11, 1, vec![])),
        Err(CodecError::UnexpectedSegment {
            expected: "HICAZS",
            ..
        })
    ));
    assert!(matches!(
        decode_hicazs(&RawSegment::new("HICAZS", 11, 2, vec![])),
        Err(CodecError::UnsupportedVersion { version: 2, .. })
    ));
    assert!(matches!(
        decode_hicazs(&RawSegment::new(
            "HICAZS",
            11,
            1,
            vec![Element::text("1"), Element::text("1"), Element::text("0")],
        )),
        Err(CodecError::MissingField {
            field: "camt_params",
            ..
        })
    ));

    let hikazs_no_params = decode_hikazs(&RawSegment::new(
        "HIKAZS",
        12,
        6,
        vec![Element::text("1"), Element::text("1"), Element::text("0")],
    ))
    .unwrap();
    assert_eq!(hikazs_no_params.days_stored, None);
    assert_eq!(hikazs_no_params.entries_count_allowed, None);
    assert_eq!(hikazs_no_params.all_accounts_allowed, None);

    let hikazs_short_params = decode_hikazs(&RawSegment::new(
        "HIKAZS",
        12,
        5,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(vec![Element::text("90")]),
        ],
    ))
    .unwrap();
    assert_eq!(hikazs_short_params.days_stored, Some(90));
    assert_eq!(hikazs_short_params.entries_count_allowed, None);
    assert_eq!(hikazs_short_params.all_accounts_allowed, None);

    assert!(matches!(
        decode_hikazs(&RawSegment::new("HICAZS", 12, 6, vec![])),
        Err(CodecError::UnexpectedSegment {
            expected: "HIKAZS",
            ..
        })
    ));
    assert!(matches!(
        decode_hikazs(&RawSegment::new("HIKAZS", 12, 8, vec![])),
        Err(CodecError::UnsupportedVersion { version: 8, .. })
    ));
}
