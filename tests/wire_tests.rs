//! Golden FinTS 3.0 wire-codec, PIN/TAN envelope, segment codec, return-code priority,
//! and property-based fuzz tests.
#![cfg(feature = "tooling")]

use std::collections::HashMap;

use jiff::Timestamp;
use jiff::civil::Date;
use proptest::prelude::*;
use rs_fints::return_code::{ResponseCodes, ReturnCodeKind, ReturnCodeScope, classify};
use rs_fints::segments::params::decode_hitans;
use rs_fints::segments::transactions::encode_hkcaz;
use rs_fints::wire::envelope::{EnvelopeConfig, unwrap_pin_tan, wrap_pin_tan};
use rs_fints::wire::{Element, RawSegment, WireError, serialize, tokenize};
use rs_fints::{
    Account, AccountCapabilities, AccountKey, Bic, Blz, Currency, DateRange, ErrorCategory,
    FinTSError, Iban, Pin, SecurityFunction, SystemId, Tan, UserId,
};

fn dummy_envelope_config(sec_func: &str) -> EnvelopeConfig {
    EnvelopeConfig {
        blz: Blz::new("10000000").unwrap(),
        user_id: UserId::new("dummy_user").unwrap(),
        system_id: SystemId::new("DUMMY-SYS-1").unwrap(),
        dialog_id: "DUMMY-DLG-1".into(),
        message_number: 2,
        security_function: SecurityFunction::new(sec_func).unwrap(),
        control_ref: "12345678901234".into(),
        timestamp: Timestamp::from_second(1_773_576_000).unwrap(),
    }
}

fn dummy_account() -> Account {
    let blz = Blz::new("10000000").unwrap();
    let iban = Iban::new("DE00100000000000000001").unwrap();
    let bic = Bic::new("TESTDEFFXXX").unwrap();
    Account {
        key: AccountKey::national(blz.clone(), "0000000001", Some("00".into())).unwrap(),
        iban: Some(iban),
        bic: Some(bic),
        blz: Some(blz),
        account_number: Some("0000000001".into()),
        subaccount: Some("00".into()),
        currency: Some(Currency::new("EUR").unwrap()),
        owner_name: Some("Dummy Holder".into()),
        product_name: Some("Girokonto".into()),
        capabilities: AccountCapabilities::default(),
    }
}

#[test]
fn golden_wire_escaping_iso8859_1_trimming_and_unencodable_rejection() {
    // Given a segment containing all five FinTS syntax characters, ISO-8859-1 umlauts,
    // an embedded empty element, and trailing empty elements/group components
    let seg = RawSegment::new(
        "HKTST",
        3,
        1,
        vec![
            Element::text("a+b:c'd?e@f"),
            Element::text("ÄÖÜäöüß"),
            Element::Empty,
            Element::group(vec![
                Element::text("first"),
                Element::Empty,
                Element::text("third"),
                Element::Empty,
            ]),
            Element::Empty,
        ],
    );

    // When serialized to FinTS wire bytes
    let wire = serialize(&[seg]).unwrap();

    // Then escaping, ISO-8859-1 encoding, and H.1.5 trailing-empty trimming match byte-for-byte
    let mut expected = Vec::new();
    expected.extend_from_slice(b"HKTST:3:1+a?+b?:c?'d??e?@f+");
    expected.extend_from_slice(&[0xC4, 0xD6, 0xDC, 0xE4, 0xF6, 0xFC, 0xDF]);
    expected.extend_from_slice(b"++first::third'");
    assert_eq!(wire, expected);

    // And tokenizing round-trips cleanly
    let parsed = tokenize(&wire).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].elements.len(), 4);
    assert_eq!(parsed[0].elements[0], Element::text("a+b:c'd?e@f"));
    assert_eq!(parsed[0].elements[1], Element::text("ÄÖÜäöüß"));
    assert_eq!(parsed[0].elements[2], Element::Empty);
    assert_eq!(
        parsed[0].elements[3],
        Element::group(vec![
            Element::text("first"),
            Element::Empty,
            Element::text("third"),
        ])
    );

    // Characters outside ISO-8859-1 (e.g. '€' U+20AC) are rejected on outgoing wire
    let unencodable = RawSegment::new("HKTST", 3, 1, vec![Element::text("50 €")]);
    assert!(matches!(
        serialize(&[unencodable]),
        Err(WireError::UnencodableChar('€'))
    ));
}

#[test]
fn golden_wire_bounded_binary_payloads_and_error_cases() {
    // Zero-length binary and arbitrary raw bytes including syntax chars & NULs
    let raw_payload = b"\x00+:'?@\xFF\x01".to_vec();
    let seg = RawSegment::new(
        "HNVSD",
        999,
        1,
        vec![
            Element::binary(Vec::new()),
            Element::binary(raw_payload.clone()),
        ],
    );
    let wire = serialize(&[seg]).unwrap();
    assert_eq!(wire, b"HNVSD:999:1+@0@+@8@\x00+:'?@\xFF\x01'");

    let parsed = tokenize(&wire).unwrap();
    assert_eq!(parsed[0].elements[0], Element::binary(Vec::new()));
    assert_eq!(parsed[0].elements[1], Element::binary(raw_payload));

    // Malformed binary prefixes and delimiters fail with explicit WireError variants
    assert!(matches!(
        tokenize(b"HNVSD:999:1+@@'"),
        Err(WireError::InvalidBinaryLength(_))
    ));
    assert!(matches!(
        tokenize(b"HNVSD:999:1+@12x@abc'"),
        Err(WireError::InvalidBinaryLength(_))
    ));
    assert!(matches!(
        tokenize(b"HNVSD:999:1+@3@abcX'"),
        Err(WireError::MissingBinaryDelimiter(b'X'))
    ));
    assert!(matches!(
        tokenize(b"HNVSD:999:1+@999999999999999999999999999@a'"),
        Err(WireError::BinaryLengthOutOfBounds { .. })
    ));
    assert!(matches!(
        tokenize(b"HKIDN:3:2+bad?xescape'"),
        Err(WireError::InvalidEscape(b'x'))
    ));
}

#[test]
fn golden_envelope_hnhbk_backpatching_hnhbs_numbering_and_hnsha_pin_vs_pin_tan() {
    // 1. One-step PIN-only ("999") with 1 business segment -> HNSHK=2, biz=3, HNSHA=4, HNHBS=5
    let cfg_999 = dummy_envelope_config("999");
    let pin = Pin::new("p+i:n'9?8@7").unwrap();
    let biz_one = vec![RawSegment::new(
        "HKEND",
        99,
        1,
        vec![Element::text("DUMMY-DLG-1")],
    )];
    let msg_999 = wrap_pin_tan(&cfg_999, &biz_one, &pin, None).unwrap();

    let outer_999 = tokenize(&msg_999).unwrap();
    assert_eq!(outer_999.len(), 4);
    assert_eq!(outer_999[0].code, "HNHBK");
    assert_eq!(
        outer_999[0].element(0).and_then(Element::as_text),
        Some(format!("{:012}", msg_999.len()).as_str())
    );
    assert_eq!(outer_999[3].code, "HNHBS");
    assert_eq!(outer_999[3].number, 5);

    let inner_999_bytes = outer_999[2]
        .element(0)
        .and_then(Element::as_binary)
        .unwrap();
    let inner_999 = tokenize(inner_999_bytes).unwrap();
    assert_eq!(
        inner_999[0].element(0),
        Some(&Element::group(vec![
            Element::text("PIN"),
            Element::text("1")
        ]))
    );
    assert_eq!(inner_999[2].code, "HNSHA");
    assert_eq!(inner_999[2].number, 4);
    // PIN-only HNSHA DE 3 must be simple Element::Text with NO trailing ':' separator
    assert_eq!(inner_999[2].element(2), Some(&Element::text("p+i:n'9?8@7")));
    let hnsha_wire = serialize(std::slice::from_ref(&inner_999[2])).unwrap();
    assert_eq!(hnsha_wire, b"HNSHA:4:2+12345678901234++p?+i?:n?'9??8?@7'");

    // 2. Two-step PIN+TAN ("922") with 5 business segments -> biz=3..=7, HNSHA=8, HNHBS=9
    let cfg_922 = dummy_envelope_config("922");
    let tan = Tan::new("654321").unwrap();
    let biz_five: Vec<RawSegment> = (0..5)
        .map(|i| RawSegment::new("HKTST", 0, 1, vec![Element::text(format!("item{i}"))]))
        .collect();
    let msg_922 = wrap_pin_tan(&cfg_922, &biz_five, &pin, Some(&tan)).unwrap();

    let outer_922 = tokenize(&msg_922).unwrap();
    assert_eq!(
        outer_922[0].element(0).and_then(Element::as_text),
        Some(format!("{:012}", msg_922.len()).as_str())
    );
    assert_eq!(outer_922[3].code, "HNHBS");
    assert_eq!(outer_922[3].number, 9);

    let inner_922_bytes = outer_922[2]
        .element(0)
        .and_then(Element::as_binary)
        .unwrap();
    let inner_922 = tokenize(inner_922_bytes).unwrap();
    assert_eq!(
        inner_922[0].element(0),
        Some(&Element::group(vec![
            Element::text("PIN"),
            Element::text("2")
        ]))
    );
    assert_eq!(inner_922.last().unwrap().number, 8);
    assert_eq!(
        inner_922.last().unwrap().element(2),
        Some(&Element::group(vec![
            Element::text("p+i:n'9?8@7"),
            Element::text("654321"),
        ]))
    );
    let hnsha_pin_tan_wire = serialize(std::slice::from_ref(inner_922.last().unwrap())).unwrap();
    assert_eq!(
        hnsha_pin_tan_wire,
        b"HNSHA:8:2+12345678901234++p?+i?:n?'9??8?@7:654321'"
    );
}

#[test]
fn golden_hkcaz_escapes_camt_urn_and_honors_kti_national_account_flag() {
    let acct = dummy_account();
    let range = DateRange::new(
        Some(Date::constant(2026, 2, 1)),
        Some(Date::constant(2026, 2, 28)),
    )
    .unwrap();
    let urn = "urn:iso:std:iso:20022:tech:xsd:camt.052.001.08";

    // Without national account details in KTI
    let mut seg_iban_only = encode_hkcaz(&acct, false, urn, range, None, None).unwrap();
    seg_iban_only.number = 3;
    assert_eq!(
        serialize(&[seg_iban_only]).unwrap(),
        b"HKCAZ:3:1+DE00100000000000000001:TESTDEFFXXX+urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.08+N+20260201+20260228'"
    );

    // With national account details in KTI + max_entries + touchdown
    let mut seg_with_national =
        encode_hkcaz(&acct, true, urn, range, Some(100), Some("TD+01:A")).unwrap();
    seg_with_national.number = 3;
    assert_eq!(
        serialize(&[seg_with_national]).unwrap(),
        b"HKCAZ:3:1+DE00100000000000000001:TESTDEFFXXX:0000000001:00:280:10000000+urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.08+N+20260201+20260228+100+TD?+01?:A'"
    );
}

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
fn golden_multi_method_fi_shaped_hitans_v5_v6_v7_with_truncated_final_tuples() {
    // HITANS:5 — 2 methods: first full (22 fields), final truncated to 21 fields (no supported_media_num)
    let mut v5_comps = vec![Element::text("N"), Element::text("N"), Element::text("0")];
    v5_comps.extend(make_v5_tuple("910", "chipTAN optisch", true));
    v5_comps.extend(make_v5_tuple("911", "chipTAN QR", false));
    let v5_seg = RawSegment::new(
        "HITANS",
        10,
        5,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(v5_comps),
        ],
    );
    let v5_wire = serialize(&[v5_seg]).unwrap();
    let v5 = decode_hitans(&tokenize(&v5_wire).unwrap()[0]).unwrap();
    assert_eq!(v5.version, 5);
    assert_eq!(v5.methods.len(), 2);
    assert_eq!(v5.methods[0].sec_func.as_str(), "910");
    assert_eq!(v5.methods[0].challenge_structured, Some(true));
    assert_eq!(v5.methods[0].supported_media_num, Some(5));
    assert_eq!(v5.methods[1].sec_func.as_str(), "911");
    assert_eq!(v5.methods[1].tan_medium_req, 2);
    assert_eq!(v5.methods[1].supported_media_num, None);

    // HITANS:5 with final tuple truncated to 20 (< min 21) fails closed
    let mut v5_short = vec![Element::text("N"), Element::text("N"), Element::text("0")];
    v5_short.extend(make_v5_tuple("910", "chipTAN", false).into_iter().take(20));
    let v5_bad = RawSegment::new(
        "HITANS",
        10,
        5,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(v5_short),
        ],
    );
    assert!(decode_hitans(&v5_bad).is_err());

    // HITANS:6 — 2 methods: first full (21 fields), final truncated to 20 fields (no supported_media_num)
    let mut v6_comps = vec![Element::text("N"), Element::text("J"), Element::text("0")];
    v6_comps.extend(make_v6_tuple("920", "smsTAN", "J", "N", true));
    v6_comps.extend(make_v6_tuple("922", "photoTAN", "N", "J", false));
    let v6_seg = RawSegment::new(
        "HITANS",
        11,
        6,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(v6_comps),
        ],
    );
    let v6_wire = serialize(&[v6_seg]).unwrap();
    let v6 = decode_hitans(&tokenize(&v6_wire).unwrap()[0]).unwrap();
    assert_eq!(v6.version, 6);
    assert!(v6.multi_tan_allowed);
    assert_eq!(v6.methods.len(), 2);
    assert_eq!(v6.methods[0].sec_func.as_str(), "920");
    assert_eq!(v6.methods[0].challenge_structured, Some(true));
    assert_eq!(v6.methods[0].response_hhd_uc_required, Some(false));
    assert_eq!(v6.methods[0].supported_media_num, Some(3));
    assert_eq!(v6.methods[1].sec_func.as_str(), "922");
    assert_eq!(v6.methods[1].challenge_structured, Some(false));
    assert_eq!(v6.methods[1].response_hhd_uc_required, Some(true));
    assert_eq!(v6.methods[1].supported_media_num, None);

    // HITANS:6 final tuple truncated to 19 (< min 20) fails closed
    let mut v6_short = vec![Element::text("N"), Element::text("J"), Element::text("0")];
    v6_short.extend(
        make_v6_tuple("922", "photoTAN", "N", "J", false)
            .into_iter()
            .take(19),
    );
    let v6_bad = RawSegment::new(
        "HITANS",
        11,
        6,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(v6_short),
        ],
    );
    assert!(decode_hitans(&v6_bad).is_err());

    // HITANS:7 — 2 methods: first full decoupled (26 fields), final truncated to 20 fields (no supported_media_num or decoupled tail)
    let mut v7_comps = vec![Element::text("N"), Element::text("N"), Element::text("0")];
    v7_comps.extend(make_v7_tuple(
        "921",
        "pushTAN 2.0",
        "J",
        "N",
        Some((40, 5, 2, "N", "J")),
    ));
    v7_comps.extend(make_v7_tuple("922", "chipTAN-QR", "N", "J", None));
    let v7_seg = RawSegment::new(
        "HITANS",
        12,
        7,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(v7_comps),
        ],
    );
    let v7_wire = serialize(&[v7_seg]).unwrap();
    let v7 = decode_hitans(&tokenize(&v7_wire).unwrap()[0]).unwrap();
    assert_eq!(v7.version, 7);
    assert_eq!(v7.methods.len(), 2);
    assert_eq!(v7.methods[0].sec_func.as_str(), "921");
    assert_eq!(v7.methods[0].challenge_structured, Some(true));
    assert_eq!(v7.methods[0].response_hhd_uc_required, Some(false));
    assert_eq!(v7.methods[0].supported_media_num, Some(3));
    assert_eq!(v7.methods[0].max_polls, Some(40));
    assert_eq!(v7.methods[0].wait_before_first_poll, Some(5));
    assert_eq!(v7.methods[0].wait_before_next_poll, Some(2));
    assert_eq!(v7.methods[0].manual_confirmation_allowed, Some(false));
    assert_eq!(v7.methods[0].auto_polling_allowed, Some(true));
    assert_eq!(v7.methods[1].sec_func.as_str(), "922");
    assert_eq!(v7.methods[1].challenge_structured, Some(false));
    assert_eq!(v7.methods[1].response_hhd_uc_required, Some(true));
    assert_eq!(v7.methods[1].supported_media_num, None);
    assert_eq!(v7.methods[1].max_polls, None);
    assert_eq!(v7.methods[1].auto_polling_allowed, None);

    // HITANS:7 final tuple truncated to 19 (< min 20) fails closed
    let mut v7_short = vec![Element::text("N"), Element::text("N"), Element::text("0")];
    v7_short.extend(
        make_v7_tuple("922", "chipTAN", "N", "J", None)
            .into_iter()
            .take(19),
    );
    let v7_bad = RawSegment::new(
        "HITANS",
        12,
        7,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(v7_short),
        ],
    );
    assert!(decode_hitans(&v7_bad).is_err());
}

#[test]
fn return_code_priority_matrix_covers_all_tiers_and_categories() {
    // Tier 1: Every credential code beats 9391, specific segment 9xxx, message 9xxx, 9340, and 9010/9050/9800
    let cred_cases = [
        ("9942", ErrorCategory::WrongPin),
        ("9910", ErrorCategory::WrongPin),
        ("9930", ErrorCategory::AccountLocked),
        ("9931", ErrorCategory::AccountLocked),
        ("9941", ErrorCategory::WrongTan),
        ("9951", ErrorCategory::TanExpired),
        ("9943", ErrorCategory::TanAlreadyUsed),
    ];
    for (cred_code, expected_cat) in cred_cases {
        let wire = format!(
            "HIRMG:2:2+9050::Fehler+9010::Abgelehnt+9800::Abbruch+9040::Temp'\
             HIRMS:3:2:3+9340::Sig+9210::SegErr+9391::SysID+{cred_code}::CredErr'"
        );
        let rc = ResponseCodes::parse(&tokenize(wire.as_bytes()).unwrap()).unwrap();
        let primary = rc.primary_error().unwrap();
        assert_eq!(primary.code, cred_code);
        assert_eq!(classify(primary), expected_cat);
    }

    // Tier 2: 9391 beats specific segment, specific message, 9340, and generics
    let wire_t2 =
        b"HIRMG:2:2+9050::Msg+9040::Temp'HIRMS:3:2:3+9210::SegErr+9340::Sig+9391::BadSysId'";
    let rc_t2 = ResponseCodes::parse(&tokenize(wire_t2).unwrap()).unwrap();
    assert_eq!(rc_t2.primary_error().unwrap().code, "9391");
    assert_eq!(
        rc_t2.primary_error().unwrap().category(),
        ErrorCategory::InvalidSystemId
    );

    // Tier 3: Specific segment 9xxx beats specific message 9xxx, 9340, and generics (and enriches order_code)
    let wire_t3 = b"HIRMG:2:2+9050::Msg+9000::Unknown'HIRMS:3:2:4+9340::Sig+9075::SCA'";
    let orders = HashMap::from([(4u16, "HKSAL".to_owned())]);
    let rc_t3 =
        ResponseCodes::parse_with_request_orders(&tokenize(wire_t3).unwrap(), &orders).unwrap();
    let p3 = rc_t3.primary_error().unwrap();
    assert_eq!(p3.code, "9075");
    assert_eq!(p3.category(), ErrorCategory::ScaRequired);
    assert_eq!(
        p3.scope,
        ReturnCodeScope::Segment {
            number: 4,
            order_code: Some("HKSAL".to_owned()),
        }
    );

    // Tier 4: Specific message 9xxx beats 9340 and generics
    let wire_t4 = b"HIRMG:2:2+9050::Msg+9000::Unknown'HIRMS:3:2:3+9340::Sig+9010::Gen'";
    let rc_t4 = ResponseCodes::parse(&tokenize(wire_t4).unwrap()).unwrap();
    assert_eq!(rc_t4.primary_error().unwrap().code, "9000");
    assert_eq!(
        rc_t4.primary_error().unwrap().category(),
        ErrorCategory::OutcomeUnknown
    );

    // Tier 5: 9340 beats generic 9010/9050/9800
    let wire_t5 = b"HIRMG:2:2+9050::Msg+9800::Abort'HIRMS:3:2:3+9010::Gen+9340::Sig'";
    let rc_t5 = ResponseCodes::parse(&tokenize(wire_t5).unwrap()).unwrap();
    assert_eq!(rc_t5.primary_error().unwrap().code, "9340");

    // Tier 6: Generic fallback when only 9010/9050/9800 exist
    let wire_t6 = b"HIRMG:2:2+9050::Msg+9800::Abort'HIRMS:3:2:3+9010::Gen'";
    let rc_t6 = ResponseCodes::parse(&tokenize(wire_t6).unwrap()).unwrap();
    assert_eq!(rc_t6.primary_error().unwrap().code, "9050");
}

#[test]
fn fail_closed_on_missing_or_malformed_hirmg_hirms_and_envelope() {
    // Missing HIRMG
    let segs_no_hirmg = tokenize(b"HIRMS:2:2:3+0020::OK'").unwrap();
    assert!(matches!(
        ResponseCodes::parse(&segs_no_hirmg),
        Err(FinTSError::InvalidResponse(_))
    ));

    // Empty HIRMG, non-DEG HIRMG, invalid 4-digit code (4xxx-8xxx), HIRMS without reference
    for bad_wire in [
        &b"HIRMG:2:2'"[..],
        &b"HIRMG:2:2+0010'"[..],
        &b"HIRMG:2:2+4010::BadLeadDigit'"[..],
        &b"HIRMG:2:2+5010::BadLeadDigit'"[..],
        &b"HIRMG:2:2+999::TooShort'"[..],
        &b"HIRMG:2:2+0010::OK'HIRMS:3:2+0020::NoRef'"[..],
    ] {
        let segs = tokenize(bad_wire).unwrap();
        assert!(
            matches!(
                ResponseCodes::parse(&segs),
                Err(FinTSError::InvalidResponse(_))
            ),
            "expected InvalidResponse for {}",
            String::from_utf8_lossy(bad_wire)
        );
    }

    // 1xxx and 2xxx informational codes (e.g., 1040 BPD updated) parse as Success, not 3xxx notices or errors
    let info_segs =
        tokenize(b"HIRMG:2:2+0010::OK'HIRMS:3:2:3+1040::BPD aktualisiert+2010::Informational'")
            .unwrap();
    let info_rc = ResponseCodes::parse(&info_segs).unwrap();
    assert!(info_rc.primary_error().is_none());
    assert!(info_rc.unconsumed_notices(&[]).is_empty());
    for code in ["1040", "2010"] {
        let entry = info_rc.find_code(code).unwrap();
        assert_eq!(entry.kind(), ReturnCodeKind::Success);
        assert!(entry.is_success());
        assert!(!entry.is_warning());
        assert!(!entry.is_error());
    }

    // Missing HNHBK or missing/non-binary HNVSD fail closed
    assert!(matches!(
        unwrap_pin_tan(b"HNVSD:999:1+@17@HIRMG:2:2+0010::A'"),
        Err(FinTSError::InvalidResponse(_))
    ));
    assert!(matches!(
        unwrap_pin_tan(b"HNHBK:1:3+000000000044+300+DLG1+1'HNHBS:2:1+1'"),
        Err(FinTSError::InvalidResponse(_))
    ));
    assert!(matches!(
        unwrap_pin_tan(b"HNHBK:1:3+000000000048+300+DLG1+1'HNVSD:999:1+text'HNHBS:2:1+1'"),
        Err(FinTSError::InvalidResponse(_))
    ));

    // HNHBK declared length mismatch logs warning and continues cleanly
    let valid_inner = b"HIRMG:2:2+0010::OK'";
    let mismatched = format!(
        "HNHBK:1:3+000000009999+300+DLG1+1'HNVSD:999:1+@{}@{}'HNHBS:3:1+1'",
        valid_inner.len(),
        std::str::from_utf8(valid_inner).unwrap()
    );
    let unwrapped = unwrap_pin_tan(mismatched.as_bytes()).unwrap();
    assert_eq!(unwrapped.declared_length, 9999);
    assert_eq!(unwrapped.actual_length, mismatched.len());
    assert_eq!(unwrapped.dialog_id, "DLG1");
    assert_eq!(unwrapped.segments.len(), 1);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn fuzz_tokenize_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = tokenize(&data);
    }

    #[test]
    fn fuzz_unwrap_pin_tan_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        let _ = unwrap_pin_tan(&data);
    }

    #[test]
    fn fuzz_response_codes_parse_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..512)) {
        if let Ok(segs) = tokenize(&data) {
            let _ = ResponseCodes::parse(&segs);
        }
        // Also wrap arbitrary bytes inside a HIRMG/HIRMS-shaped input to exercise deeper parser branches
        let mut hirmg_framed = b"HIRMG:2:2+".to_vec();
        hirmg_framed.extend_from_slice(&data);
        hirmg_framed.push(b'\'');
        if let Ok(segs) = tokenize(&hirmg_framed) {
            let _ = ResponseCodes::parse(&segs);
        }
    }

    #[test]
    fn prop_wire_text_escape_roundtrip_iso8859_1(
        raw_bytes in proptest::collection::vec(any::<u8>(), 1..128)
    ) {
        // Every ISO-8859-1 string (code points U+0000..=U+00FF) round-trips losslessly through serialize -> tokenize
        let text: String = raw_bytes.iter().map(|&b| char::from(b)).collect();
        let seg = RawSegment::new("HKFUZ", 3, 1, vec![Element::text(text.clone())]);
        let wire = serialize(&[seg]).unwrap();
        let parsed = tokenize(&wire).unwrap();
        prop_assert_eq!(parsed.len(), 1);
        prop_assert_eq!(parsed[0].element(0).and_then(Element::as_text), Some(text.as_str()));
    }
}
