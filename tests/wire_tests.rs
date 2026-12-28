//! Golden FinTS 3.0 wire-codec, PIN/TAN envelope, segment codec, return-code priority,
//! and property-based fuzz tests.
#![cfg(feature = "tooling")]

use std::collections::HashMap;
use std::sync::Arc;

use jiff::Timestamp;
use jiff::civil::{Date, DateTime, Time};
use proptest::prelude::*;
use rs_fints::protocol::DialogCore;
use rs_fints::protocol::tan::{build_challenge, should_attach_hktan};
use rs_fints::return_code::{ResponseCodes, ReturnCode, ReturnCodeKind, ReturnCodeScope, classify};
use rs_fints::segments::balance::{decode_hisal, encode_hksal};
use rs_fints::segments::dialog::decode_hisyn;
use rs_fints::segments::params::{
    Hiupd, ParamSegment, decode_hibpa, decode_hicazs, decode_hikazs, decode_hikom, decode_hipins,
    decode_hispas, decode_hitans, decode_hiupa, decode_hiupd, decode_param_segment,
};
use rs_fints::segments::tan::{
    HitanResponse, HktanRequest, TanMedia, TanProcess, decode_hhduc, decode_hitab, decode_hitan,
};
use rs_fints::segments::transactions::{
    decode_hicaz, decode_hikaz, decode_hispa, encode_hkcaz, encode_hkkaz, encode_hkspa,
};
use rs_fints::segments::{
    CodecError, ParsedSegment, deg_components, opt_u16, opt_u32, parse_jn, req_str, req_u16,
};
use rs_fints::wire::envelope::{
    EnvelopeConfig, unwrap_pin_tan, unwrap_pin_tan_with_inner_transform, wrap_pin_tan,
};
use rs_fints::wire::{Element, RawSegment, WireError, serialize, serialize_segment_into, tokenize};
use rs_fints::{
    Account, AccountCapabilities, AccountKey, BankClient, BankConfig, Bic, Blz, BoxFuture, Bpd,
    Credentials, Currency, DateRange, ErrorCategory, FinTSError, Iban, Pin, ProductId,
    ProductVersion, QuirkPipeline, SecurityFunction, SessionState, SystemId, Tan, TanOverride,
    TaskReference, Transport, TransportError, Upd, UserId, accounts_from_upd,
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

#[test]
fn hksal_encode_validation_and_error_paths() {
    let base = dummy_account();

    // v5 and v6 require national BLZ and account_number
    for version in [5u16, 6] {
        let mut no_blz = base.clone();
        no_blz.blz = None;
        let err = encode_hksal(version, &no_blz, false).unwrap_err();
        assert!(
            matches!(err, FinTSError::Addressing(ref m) if m.contains("BLZ")),
            "v{version} missing BLZ: {err:?}"
        );

        let mut no_num = base.clone();
        no_num.account_number = None;
        let err = encode_hksal(version, &no_num, false).unwrap_err();
        assert!(
            matches!(err, FinTSError::Addressing(ref m) if m.contains("account_number")),
            "v{version} missing account_number: {err:?}"
        );
    }

    // v7 requires IBAN
    let mut no_iban = base.clone();
    no_iban.iban = None;
    let err = encode_hksal(7, &no_iban, false).unwrap_err();
    assert!(
        matches!(err, FinTSError::Addressing(ref m) if m.contains("IBAN")),
        "v7 missing IBAN: {err:?}"
    );

    // Unsupported versions (v4, v8)
    for version in [4u16, 8] {
        let err = encode_hksal(version, &base, false).unwrap_err();
        assert!(
            matches!(err, FinTSError::Codec(ref m) if m.contains("unsupported version")),
            "v{version} unsupported: {err:?}"
        );
    }
}

#[test]
fn hisal_decode_optional_balances_kti_fallback_and_error_paths() {
    // 1. Optional balances omitted (`None`) or `Element::Empty` / empty DEG
    let seg_min = RawSegment::new(
        "HISAL",
        4,
        7,
        vec![
            Element::group(vec![
                Element::text("DE00100000000000000001"),
                Element::text("TESTDEFFXXX"),
            ]),
            Element::Empty,
            Element::text("EUR"),
            Element::group(vec![
                Element::text("D"),
                Element::text("0,00"),
                Element::text("EUR"),
                Element::text("20260315"),
            ]),
        ],
    );
    let bal_min = decode_hisal(&seg_min).unwrap();
    assert_eq!(bal_min.product_name, None);
    assert!(bal_min.booked.money.amount.is_zero());
    assert_eq!(bal_min.booked.time, None);
    assert_eq!(bal_min.pending, None);
    assert_eq!(bal_min.credit_line, None);
    assert_eq!(bal_min.available, None);

    let seg_empty_optionals = RawSegment::new(
        "HISAL",
        4,
        7,
        vec![
            Element::group(vec![Element::text("DE00100000000000000001")]),
            Element::text("Giro"),
            Element::text("EUR"),
            Element::group(vec![
                Element::text("C"),
                Element::text("100,"),
                Element::text("EUR"),
                Element::text("20260315"),
                Element::text("093045"),
            ]),
            Element::Empty,
            Element::group(vec![Element::Empty]),
            Element::Empty,
        ],
    );
    let bal_empty = decode_hisal(&seg_empty_optionals).unwrap();
    assert_eq!(bal_empty.booked.time, Some(Time::constant(9, 30, 45, 0)));
    assert_eq!(bal_empty.pending, None);
    assert_eq!(bal_empty.credit_line, None);
    assert_eq!(bal_empty.available, None);

    // 2. KTI (v7) empty IBAN with valid national fallback (BLZ + account_number)
    let seg_kti_fallback = RawSegment::new(
        "HISAL",
        4,
        7,
        vec![
            Element::group(vec![
                Element::Empty,
                Element::Empty,
                Element::text("0012345678"),
                Element::text("00"),
                Element::text("280"),
                Element::text("10000000"),
            ]),
            Element::text("Giro"),
            Element::text("EUR"),
            Element::group(vec![
                Element::text("C"),
                Element::text("10,00"),
                Element::text("EUR"),
                Element::text("20260315"),
            ]),
        ],
    );
    let bal_kti = decode_hisal(&seg_kti_fallback).unwrap();
    assert_eq!(
        bal_kti.account_key,
        AccountKey::national(
            Blz::new("10000000").unwrap(),
            "0012345678",
            Some("00".into())
        )
        .unwrap()
    );

    // 3. KTV (v5/v6) valid decode
    let seg_ktv = RawSegment::new(
        "HISAL",
        4,
        6,
        vec![
            Element::group(vec![
                Element::text("0012345678"),
                Element::Empty,
                Element::text("280"),
                Element::text("10000000"),
            ]),
            Element::text("Giro"),
            Element::text("EUR"),
            Element::group(vec![
                Element::text("C"),
                Element::text("42,50"),
                Element::text("EUR"),
                Element::text("20260315"),
            ]),
        ],
    );
    assert_eq!(
        decode_hisal(&seg_ktv).unwrap().account_key,
        AccountKey::national(Blz::new("10000000").unwrap(), "0012345678", None).unwrap()
    );

    // 4. Table-driven error cases for decode_hisal
    let valid_kti = Element::group(vec![Element::text("DE00100000000000000001")]);
    let valid_booked = Element::group(vec![
        Element::text("C"),
        Element::text("10,00"),
        Element::text("EUR"),
        Element::text("20260315"),
    ]);

    let make_v7 = |acct: Element, ccy: &str, booked: Element, extra: Vec<Element>| {
        let mut elems = vec![acct, Element::text("Giro"), Element::text(ccy), booked];
        elems.extend(extra);
        RawSegment::new("HISAL", 4, 7, elems)
    };

    let cases: Vec<(&str, RawSegment, &str)> = vec![
        (
            "unexpected segment code",
            RawSegment::new("HKSAL", 4, 7, vec![]),
            "expected segment HISAL",
        ),
        (
            "unsupported version 4",
            RawSegment::new("HISAL", 4, 4, vec![]),
            "unsupported version 4",
        ),
        (
            "unsupported version 8",
            RawSegment::new("HISAL", 4, 8, vec![]),
            "unsupported version 8",
        ),
        (
            "missing account DE",
            RawSegment::new("HISAL", 4, 7, vec![]),
            "missing required field 'account'",
        ),
        (
            "invalid account currency",
            make_v7(valid_kti.clone(), "EU1", valid_booked.clone(), vec![]),
            "field 'currency'",
        ),
        (
            "missing booked_balance",
            RawSegment::new(
                "HISAL",
                4,
                7,
                vec![
                    valid_kti.clone(),
                    Element::text("Giro"),
                    Element::text("EUR"),
                ],
            ),
            "missing required field 'booked_balance'",
        ),
        // KTV (v6) errors
        (
            "ktv invalid blz",
            RawSegment::new(
                "HISAL",
                4,
                6,
                vec![
                    Element::group(vec![
                        Element::text("0012345678"),
                        Element::Empty,
                        Element::text("280"),
                        Element::text("1234"),
                    ]),
                    Element::Empty,
                    Element::text("EUR"),
                    valid_booked.clone(),
                ],
            ),
            "field 'blz'",
        ),
        (
            "ktv missing account_number",
            RawSegment::new(
                "HISAL",
                4,
                5,
                vec![
                    Element::group(vec![
                        Element::Empty,
                        Element::Empty,
                        Element::text("280"),
                        Element::text("10000000"),
                    ]),
                    Element::Empty,
                    Element::text("EUR"),
                    valid_booked.clone(),
                ],
            ),
            "missing required field 'account_number'",
        ),
        (
            "ktv whitespace account_number",
            RawSegment::new(
                "HISAL",
                4,
                6,
                vec![
                    Element::group(vec![
                        Element::text("   "),
                        Element::Empty,
                        Element::text("280"),
                        Element::text("10000000"),
                    ]),
                    Element::Empty,
                    Element::text("EUR"),
                    valid_booked.clone(),
                ],
            ),
            "field 'account_number'",
        ),
        // KTI (v7) errors
        (
            "kti invalid iban",
            make_v7(
                Element::group(vec![Element::text("NOTANIBAN")]),
                "EUR",
                valid_booked.clone(),
                vec![],
            ),
            "field 'iban'",
        ),
        (
            "kti invalid blz",
            make_v7(
                Element::group(vec![
                    Element::Empty,
                    Element::Empty,
                    Element::text("0012345678"),
                    Element::Empty,
                    Element::text("280"),
                    Element::text("BADBLZ"),
                ]),
                "EUR",
                valid_booked.clone(),
                vec![],
            ),
            "field 'blz'",
        ),
        (
            "kti whitespace national account_number",
            make_v7(
                Element::group(vec![
                    Element::Empty,
                    Element::Empty,
                    Element::text("   "),
                    Element::Empty,
                    Element::text("280"),
                    Element::text("10000000"),
                ]),
                "EUR",
                valid_booked.clone(),
                vec![],
            ),
            "field 'account_number'",
        ),
        (
            "kti missing both iban and national",
            make_v7(
                Element::group(vec![Element::Empty, Element::text("TESTDEFFXXX")]),
                "EUR",
                valid_booked.clone(),
                vec![],
            ),
            "missing required field 'account'",
        ),
        // Money / currency / decimal / date / time validation
        (
            "booked_balance invalid currency",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("10,00"),
                    Element::text("12"),
                    Element::text("20260315"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "credit_line invalid currency",
            make_v7(
                valid_kti.clone(),
                "EUR",
                valid_booked.clone(),
                vec![
                    Element::Empty,
                    Element::group(vec![Element::text("500,00"), Element::text("E1")]),
                ],
            ),
            "field 'credit_line'",
        ),
        (
            "available invalid currency",
            make_v7(
                valid_kti.clone(),
                "EUR",
                valid_booked.clone(),
                vec![
                    Element::Empty,
                    Element::Empty,
                    Element::group(vec![Element::text("500,00"), Element::text("999")]),
                ],
            ),
            "field 'available'",
        ),
        (
            "decimal whitespace empty",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("   "),
                    Element::text("EUR"),
                    Element::text("20260315"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "decimal comma-only",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text(","),
                    Element::text("EUR"),
                    Element::text("20260315"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "decimal non-numeric",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("12,ab"),
                    Element::text("EUR"),
                    Element::text("20260315"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "date wrong length",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("10,00"),
                    Element::text("EUR"),
                    Element::text("2026031"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "date non-numeric",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("10,00"),
                    Element::text("EUR"),
                    Element::text("2026ab15"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "date impossible calendar day",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("10,00"),
                    Element::text("EUR"),
                    Element::text("20260230"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "time wrong length",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("10,00"),
                    Element::text("EUR"),
                    Element::text("20260315"),
                    Element::text("10300"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "time non-numeric",
            make_v7(
                valid_kti.clone(),
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("10,00"),
                    Element::text("EUR"),
                    Element::text("20260315"),
                    Element::text("103x00"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
        (
            "time impossible clock value",
            make_v7(
                valid_kti,
                "EUR",
                Element::group(vec![
                    Element::text("C"),
                    Element::text("10,00"),
                    Element::text("EUR"),
                    Element::text("20260315"),
                    Element::text("259999"),
                ]),
                vec![],
            ),
            "field 'booked_balance'",
        ),
    ];

    for (label, seg, expected_substr) in cases {
        let err = decode_hisal(&seg).unwrap_err();
        assert!(
            matches!(err, FinTSError::Codec(ref m) if m.contains(expected_substr)),
            "case '{label}' expected Codec containing '{expected_substr}', got {err:?}"
        );
    }
}

#[test]
fn transactions_segment_codecs_validation_and_error_paths() {
    let base = dummy_account();

    // --- encode_hkspa ---
    for version in [0u16, 4] {
        let err = encode_hkspa(version).unwrap_err();
        assert!(
            matches!(err, FinTSError::Codec(ref m) if m.contains("unsupported version")),
            "HKSPA v{version}: {err:?}"
        );
    }
    for version in 1u16..=3 {
        assert_eq!(encode_hkspa(version).unwrap().version, version);
    }

    // --- decode_hispa ---
    let hispa_skip_and_none = RawSegment::new(
        "HISPA",
        4,
        3,
        vec![
            Element::Empty,
            Element::group(vec![]),
            Element::group(vec![
                Element::text("J"),
                Element::text("DE00100000000000000001"),
                Element::Empty, // missing BIC -> None
                Element::text("0000000001"),
                Element::Empty,
                Element::Empty,
                Element::Empty, // missing BLZ -> None
            ]),
        ],
    );
    let parsed_hispa = decode_hispa(&hispa_skip_and_none).unwrap();
    assert_eq!(parsed_hispa.len(), 1);
    assert!(parsed_hispa[0].sepa_usable);
    assert_eq!(parsed_hispa[0].bic, None);
    assert_eq!(parsed_hispa[0].blz, None);

    let hispa_err_cases: Vec<(&str, RawSegment, &str)> = vec![
        (
            "unexpected segment code",
            RawSegment::new("HKSPA", 4, 3, vec![]),
            "expected segment HISPA",
        ),
        (
            "unsupported version 0",
            RawSegment::new("HISPA", 4, 0, vec![]),
            "unsupported version 0",
        ),
        (
            "unsupported version 4",
            RawSegment::new("HISPA", 4, 4, vec![]),
            "unsupported version 4",
        ),
        (
            "invalid iban",
            RawSegment::new(
                "HISPA",
                4,
                3,
                vec![Element::group(vec![
                    Element::text("J"),
                    Element::text("BADIBAN"),
                ])],
            ),
            "field 'iban'",
        ),
        (
            "invalid bic",
            RawSegment::new(
                "HISPA",
                4,
                3,
                vec![Element::group(vec![
                    Element::text("J"),
                    Element::Empty,
                    Element::text("123"),
                ])],
            ),
            "field 'bic'",
        ),
        (
            "invalid blz",
            RawSegment::new(
                "HISPA",
                4,
                3,
                vec![Element::group(vec![
                    Element::text("N"),
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::text("280"),
                    Element::text("SHORT"),
                ])],
            ),
            "field 'blz'",
        ),
    ];
    for (label, seg, expected_substr) in hispa_err_cases {
        let err = decode_hispa(&seg).unwrap_err();
        assert!(
            matches!(err, FinTSError::Codec(ref m) if m.contains(expected_substr)),
            "HISPA case '{label}': {err:?}"
        );
    }

    // --- encode_hkcaz ---
    let mut no_iban = base.clone();
    no_iban.iban = None;
    let err = encode_hkcaz(
        &no_iban,
        false,
        "urn:iso:std:iso:20022:tech:xsd:camt.052.001.08",
        DateRange::unbounded(),
        None,
        None,
    )
    .unwrap_err();
    assert!(matches!(err, FinTSError::Addressing(ref m) if m.contains("IBAN")));

    // --- decode_hicaz ---
    let acct_elem = Element::group(vec![Element::text("DE00100000000000000001")]);
    let camt_urn = Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08");

    // None / Empty DE 3 and empty binary DE 4
    let hicaz_none_de3 = RawSegment::new("HICAZ", 4, 1, vec![acct_elem.clone(), camt_urn.clone()]);
    let r = decode_hicaz(&hicaz_none_de3).unwrap();
    assert!(r.booked_xmls.is_empty());
    assert_eq!(r.pending_xml, None);

    let hicaz_empty_de3_de4 = RawSegment::new(
        "HICAZ",
        4,
        1,
        vec![
            acct_elem.clone(),
            camt_urn.clone(),
            Element::Empty,
            Element::binary(Vec::new()),
        ],
    );
    let r = decode_hicaz(&hicaz_empty_de3_de4).unwrap();
    assert!(r.booked_xmls.is_empty());
    assert_eq!(r.pending_xml, None);

    let hicaz_empty_bin_de3 = RawSegment::new(
        "HICAZ",
        4,
        1,
        vec![
            acct_elem.clone(),
            camt_urn.clone(),
            Element::binary(Vec::new()),
        ],
    );
    let r = decode_hicaz(&hicaz_empty_bin_de3).unwrap();
    assert!(r.booked_xmls.is_empty());
    assert_eq!(r.pending_xml, None);

    // Group in DE 3 with Empty + empty Binary + non-empty Binary
    let hicaz_group_mixed = RawSegment::new(
        "HICAZ",
        4,
        1,
        vec![
            acct_elem.clone(),
            camt_urn.clone(),
            Element::group(vec![
                Element::Empty,
                Element::binary(Vec::new()),
                Element::binary(b"<camt/>".to_vec()),
            ]),
            Element::Empty,
        ],
    );
    let r = decode_hicaz(&hicaz_group_mixed).unwrap();
    assert_eq!(r.booked_xmls, vec![b"<camt/>".to_vec()]);
    assert_eq!(r.pending_xml, None);

    let hicaz_err_cases: Vec<(&str, RawSegment, &str)> = vec![
        (
            "unexpected segment code",
            RawSegment::new("HKCAZ", 4, 1, vec![]),
            "expected segment HICAZ",
        ),
        (
            "unsupported version",
            RawSegment::new("HICAZ", 4, 2, vec![]),
            "unsupported version 2",
        ),
        (
            "missing account (None)",
            RawSegment::new("HICAZ", 4, 1, vec![]),
            "missing required field 'account'",
        ),
        (
            "missing account (Empty)",
            RawSegment::new("HICAZ", 4, 1, vec![Element::Empty, camt_urn.clone()]),
            "missing required field 'account'",
        ),
        (
            "group with non-binary item in DE 3",
            RawSegment::new(
                "HICAZ",
                4,
                1,
                vec![
                    acct_elem.clone(),
                    camt_urn.clone(),
                    Element::group(vec![Element::text("not-binary")]),
                ],
            ),
            "field 'booked_xmls'",
        ),
        (
            "non-binary text in DE 3",
            RawSegment::new(
                "HICAZ",
                4,
                1,
                vec![acct_elem.clone(), camt_urn.clone(), Element::text("raw")],
            ),
            "field 'booked_xmls'",
        ),
        (
            "non-binary in DE 4",
            RawSegment::new(
                "HICAZ",
                4,
                1,
                vec![
                    acct_elem,
                    camt_urn,
                    Element::Empty,
                    Element::text("bad-pending"),
                ],
            ),
            "field 'pending_xml'",
        ),
    ];
    for (label, seg, expected_substr) in hicaz_err_cases {
        let err = decode_hicaz(&seg).unwrap_err();
        assert!(
            matches!(err, FinTSError::Codec(ref m) if m.contains(expected_substr)),
            "HICAZ case '{label}': {err:?}"
        );
    }

    // --- encode_hkkaz ---
    for version in [5u16, 6] {
        let mut no_blz = base.clone();
        no_blz.blz = None;
        let err =
            encode_hkkaz(version, &no_blz, false, DateRange::unbounded(), None, None).unwrap_err();
        assert!(
            matches!(err, FinTSError::Addressing(ref m) if m.contains("BLZ")),
            "HKKAZ v{version} missing BLZ: {err:?}"
        );

        let mut no_num = base.clone();
        no_num.account_number = None;
        let err =
            encode_hkkaz(version, &no_num, false, DateRange::unbounded(), None, None).unwrap_err();
        assert!(
            matches!(err, FinTSError::Addressing(ref m) if m.contains("account_number")),
            "HKKAZ v{version} missing account_number: {err:?}"
        );
    }

    let err = encode_hkkaz(7, &no_iban, false, DateRange::unbounded(), None, None).unwrap_err();
    assert!(matches!(err, FinTSError::Addressing(ref m) if m.contains("IBAN")));

    let hkkaz_v7 = encode_hkkaz(7, &base, true, DateRange::unbounded(), Some(25), None).unwrap();
    assert_eq!(hkkaz_v7.version, 7);

    for version in [4u16, 8] {
        let err =
            encode_hkkaz(version, &base, false, DateRange::unbounded(), None, None).unwrap_err();
        assert!(
            matches!(err, FinTSError::Codec(ref m) if m.contains("unsupported version")),
            "HKKAZ v{version}: {err:?}"
        );
    }

    // --- decode_hikaz ---
    let hikaz_empty_cases = [
        RawSegment::new("HIKAZ", 4, 6, vec![]),
        RawSegment::new("HIKAZ", 4, 6, vec![Element::Empty, Element::Empty]),
        RawSegment::new(
            "HIKAZ",
            4,
            7,
            vec![Element::binary(Vec::new()), Element::binary(Vec::new())],
        ),
    ];
    for seg in hikaz_empty_cases {
        let decoded = decode_hikaz(&seg).unwrap();
        assert_eq!(decoded.booked_mt940, None);
        assert_eq!(decoded.pending_mt942, None);
    }

    let hikaz_err_cases: Vec<(&str, RawSegment, &str)> = vec![
        (
            "unexpected segment code",
            RawSegment::new("HKKAZ", 4, 6, vec![]),
            "expected segment HIKAZ",
        ),
        (
            "unsupported version 4",
            RawSegment::new("HIKAZ", 4, 4, vec![]),
            "unsupported version 4",
        ),
        (
            "unsupported version 8",
            RawSegment::new("HIKAZ", 4, 8, vec![]),
            "unsupported version 8",
        ),
        (
            "non-binary DE 1",
            RawSegment::new("HIKAZ", 4, 6, vec![Element::text("not-binary")]),
            "field 'booked_mt940'",
        ),
        (
            "non-binary DE 2",
            RawSegment::new(
                "HIKAZ",
                4,
                6,
                vec![Element::Empty, Element::text("not-binary")],
            ),
            "field 'pending_mt942'",
        ),
    ];
    for (label, seg, expected_substr) in hikaz_err_cases {
        let err = decode_hikaz(&seg).unwrap_err();
        assert!(
            matches!(err, FinTSError::Codec(ref m) if m.contains(expected_substr)),
            "HIKAZ case '{label}': {err:?}"
        );
    }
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

#[test]
fn segment_helpers_and_hisyn_error_paths() {
    // segments::mod helpers
    assert!(deg_components(&Element::Empty).is_empty());
    assert_eq!(deg_components(&Element::text("x")), &[Element::text("x")]);

    let elems = vec![Element::Empty, Element::text("notnum"), Element::text("Z")];
    assert!(matches!(
        req_str(&elems, 0, "TST", "f"),
        Err(CodecError::MissingField { field: "f", .. })
    ));
    assert!(matches!(
        req_u16(&elems, 1, "TST", "u16f"),
        Err(CodecError::InvalidField { field: "u16f", .. })
    ));
    assert_eq!(opt_u16(&elems, 0, "TST", "u16f").unwrap(), None);
    assert_eq!(opt_u16(&elems, 99, "TST", "u16f").unwrap(), None);
    assert!(matches!(
        opt_u16(&elems, 1, "TST", "u16f"),
        Err(CodecError::InvalidField { field: "u16f", .. })
    ));
    assert!(matches!(
        opt_u32(&elems, 1, "TST", "u32f"),
        Err(CodecError::InvalidField { field: "u32f", .. })
    ));
    assert!(matches!(
        parse_jn("Z", "TST", "flag"),
        Err(CodecError::InvalidField { field: "flag", .. })
    ));

    // decode_hisyn error paths
    assert!(matches!(
        decode_hisyn(&RawSegment::new("HKSYN", 4, 4, vec![])),
        Err(CodecError::UnexpectedSegment {
            expected: "HISYN",
            ..
        })
    ));
    assert!(matches!(
        decode_hisyn(&RawSegment::new("HISYN", 4, 3, vec![])),
        Err(CodecError::UnsupportedVersion { version: 3, .. })
    ));
    assert!(matches!(
        decode_hisyn(&RawSegment::new("HISYN", 4, 4, vec![Element::Empty])),
        Err(CodecError::MissingField {
            field: "system_id",
            ..
        })
    ));
    assert!(matches!(
        decode_hisyn(&RawSegment::new("HISYN", 4, 4, vec![Element::text("   ")])),
        Err(CodecError::InvalidField {
            field: "system_id",
            ..
        })
    ));
}

#[test]
fn bpd_upd_resilience_camt_selection_and_account_derivation_fallbacks() {
    // 1. Bpd::from_segments preserves malformed known param segment as raw without failing
    let mut segs = tokenize(
        concat!(
            "HIBPA:4:3+12+280:10000000+Test Bank+10+1+300'",
            "HISPAS:5:3+1+1+0+BAD_JN:N'",
            "HICAZS:6:1+1+1+0+90:J:N:urn?:iso?:std?:iso?:20022?:tech?:xsd?:pain.001.001.03:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.01:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.09:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.bad'",
            "HIKAZS:7:7+1+1+0+180:J:N'",
        )
        .as_bytes(),
    )
    .unwrap();
    // Add HITANS:6 with method 922 so we can test negotiate_hktan_version fallback
    let mut hitans6_comps = vec![Element::text("N"), Element::text("N"), Element::text("0")];
    hitans6_comps.extend(make_v6_tuple("922", "photoTAN", "J", "N", true));
    segs.push(RawSegment::new(
        "HITANS",
        8,
        6,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(hitans6_comps),
        ],
    ));

    let bpd = Bpd::from_segments(&segs).unwrap().unwrap();
    assert_eq!(bpd.unparsed_segments.len(), 1);
    assert_eq!(bpd.unparsed_segments[0].code, "HISPAS");

    // Unknown sec_func not in HITANS falls back to OrderKind::Tan negotiation (6)
    let unknown_sf = SecurityFunction::new("998").unwrap();
    assert_eq!(bpd.negotiate_hktan_version(&unknown_sf).unwrap(), 6);

    // Out-of-range (.01, .09) and non-camt.052 descriptors are all skipped
    assert_eq!(bpd.select_supported_camt052_descriptor(), None);
    // While select_camt_descriptor (unbounded) picks .09
    assert_eq!(
        bpd.select_camt_descriptor(),
        Some("urn:iso:std:iso:20022:tech:xsd:camt.052.001.09")
    );

    // 2. Upd::from_segments skips unreadable HIUPD with warning instead of failing
    let upd_segs = tokenize(
        concat!(
            "HIUPA:9:4+alice+3+0'",
            "HIUPD:10:6+0012345::280:BADBLZ++alice'",
            "HIUPD:11:6++DE00100000000000000001+alice+1++Alice++Giro++HKKAZ:1'",
        )
        .as_bytes(),
    )
    .unwrap();
    let upd = Upd::from_segments(&upd_segs).unwrap().unwrap();
    assert_eq!(upd.accounts.len(), 1);
    assert_eq!(
        upd.accounts[0].iban.as_ref().map(Iban::as_str),
        Some("DE00100000000000000001")
    );

    // 3. accounts_from_upd fallback paths:
    //    - national key failing (whitespace account_number) with IBAN -> AccountKey::iban
    //    - national key failing (whitespace account_number) without IBAN -> skipped
    //    - IBAN-only entry without national fields -> AccountKey::iban + None currency preserved
    //    - entry with neither national nor IBAN -> skipped
    let synthetic_upd = Upd {
        user_id: UserId::new("alice").unwrap(),
        version: 3,
        usage: 1, // non-exhaustive -> all BPD orders allowed
        accounts: vec![
            Hiupd {
                account_number: Some("   ".into()),
                subaccount: Some("01".into()),
                blz: Some(Blz::new("10000000").unwrap()),
                iban: Some(Iban::new("DE00100000000000000001").unwrap()),
                customer_id: "alice".into(),
                account_type: None,
                currency: Some(Currency::new("EUR").unwrap()),
                owner_name_1: None,
                owner_name_2: Some("Secondary Only".into()),
                product_name: Some("Fallback".into()),
                allowed_orders: vec![],
            },
            Hiupd {
                account_number: Some("   ".into()),
                subaccount: None,
                blz: Some(Blz::new("10000000").unwrap()),
                iban: None,
                customer_id: "alice".into(),
                account_type: None,
                currency: None,
                owner_name_1: None,
                owner_name_2: None,
                product_name: None,
                allowed_orders: vec![],
            },
            Hiupd {
                account_number: None,
                subaccount: None,
                blz: None,
                iban: Some(Iban::new("DE00100000000000000002").unwrap()),
                customer_id: "alice".into(),
                account_type: None,
                currency: None,
                owner_name_1: Some("OnlyFirst".into()),
                owner_name_2: None,
                product_name: None,
                allowed_orders: vec![],
            },
            Hiupd {
                account_number: None,
                subaccount: None,
                blz: None,
                iban: None,
                customer_id: "alice".into(),
                account_type: None,
                currency: None,
                owner_name_1: None,
                owner_name_2: None,
                product_name: None,
                allowed_orders: vec![],
            },
        ],
    };

    let derived = accounts_from_upd(&bpd, &synthetic_upd);
    assert_eq!(derived.len(), 2);
    assert_eq!(
        derived[0].key,
        AccountKey::iban(
            Iban::new("DE00100000000000000001").unwrap(),
            Some("01".into()),
        )
    );
    assert_eq!(derived[0].owner_name.as_deref(), Some("Secondary Only"));
    assert_eq!(
        derived[0].currency.as_ref().map(Currency::as_str),
        Some("EUR")
    );
    assert_eq!(
        derived[1].key,
        AccountKey::iban(Iban::new("DE00100000000000000002").unwrap(), None)
    );
    assert_eq!(derived[1].owner_name.as_deref(), Some("OnlyFirst"));
    assert_eq!(derived[1].currency, None);
    assert!(derived[1].capabilities.camt);
    assert!(derived[1].capabilities.mt940);
    assert_eq!(derived[1].capabilities.days_stored, Some(90));
}

struct FixedResponseTransport(Vec<u8>);

impl Transport for FixedResponseTransport {
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        _fints_message: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
        let resp = self.0.clone();
        Box::pin(async move { Ok(resp) })
    }
}

#[tokio::test]
async fn protocol_client_dialog_core_and_tan_edge_cases() {
    // 1. BankClient Debug, bank() getter, and BankClientBuilder::with_quirks
    let inner = b"HIRMG:2:2+0010::OK'";
    let mismatched_msg_num_resp = format!(
        "HNHBK:1:3+000000000000+300+DLG-MISMATCH+99'HNVSD:999:1+@{}@{}'HNHBS:3:1+99'",
        inner.len(),
        std::str::from_utf8(inner).unwrap()
    )
    .into_bytes();

    let bank_cfg = BankConfig::new(
        Blz::new("10000000").unwrap(),
        "https://fints.example.invalid/fints",
    )
    .unwrap();
    let client = BankClient::builder(
        ProductId::new("TESTPROD1").unwrap(),
        ProductVersion::new("1.0").unwrap(),
        bank_cfg.clone(),
    )
    .with_quirks(QuirkPipeline::empty())
    .with_transport(Arc::new(FixedResponseTransport(mismatched_msg_num_resp)))
    .build()
    .unwrap();

    assert_eq!(client.bank(), &bank_cfg);
    let debug_str = format!("{client:?}");
    assert!(debug_str.contains("BankClient"));
    assert!(debug_str.contains("TESTPROD1"));
    assert!(debug_str.contains("fints.example.invalid"));

    // 2. DialogCore: system_id(), message_number mismatch continues cleanly, mark_ended() -> InvalidState
    let sys_id = SystemId::new("SYS-42").unwrap();
    let mut core = DialogCore::new(sys_id.clone(), SecurityFunction::pin_only());
    assert_eq!(core.system_id(), &sys_id);
    assert!(!core.is_ended());

    let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
    let hksyn = RawSegment::new("HKSYN", 0, 3, vec![Element::text("0")]);
    let resp = core
        .exchange_with_quirks(&client, &creds, std::slice::from_ref(&hksyn), None)
        .await
        .unwrap();
    assert_eq!(resp.dialog_id, "DLG-MISMATCH");
    assert_eq!(resp.message_number, 99);
    assert_eq!(core.dialog_id(), "DLG-MISMATCH");

    core.mark_ended();
    assert!(core.is_ended());
    let ended_err = core
        .exchange_with_quirks(&client, &creds, &[hksyn], None)
        .await
        .unwrap_err();
    assert!(matches!(ended_err, FinTSError::InvalidState(_)));

    // 3. TaskReference validation and Display
    assert!(matches!(
        TaskReference::new(""),
        Err(FinTSError::InvalidResponse(_))
    ));
    assert!(matches!(
        TaskReference::new("   "),
        Err(FinTSError::InvalidResponse(_))
    ));
    let tref = TaskReference::try_from("TASK-XYZ".to_owned()).unwrap();
    assert_eq!(format!("{tref}"), "TASK-XYZ");
    assert_eq!(String::from(tref), "TASK-XYZ");

    // 4. should_attach_hktan with TanOverride::Never (both HKIDN and business order)
    let mut bpd_segs = tokenize(
        concat!(
            "HIBPA:3:3+1+280:10000000+Test+10+1+300'",
            "HIPINS:4:1+1+1+0+5:20:6:UID:CID:HKCAZ:J'",
        )
        .as_bytes(),
    )
    .unwrap();
    let mut hitans7_comps = vec![Element::text("N"), Element::text("N"), Element::text("0")];
    hitans7_comps.extend(make_v7_tuple("921", "pushTAN", "J", "N", None));
    bpd_segs.push(RawSegment::new(
        "HITANS",
        5,
        7,
        vec![
            Element::text("1"),
            Element::text("1"),
            Element::text("0"),
            Element::group(hitans7_comps),
        ],
    ));
    let bpd = Bpd::from_segments(&bpd_segs).unwrap().unwrap();
    let session = SessionState::new(Blz::new("10000000").unwrap(), UserId::new("alice").unwrap());
    let two_step = SecurityFunction::new("921").unwrap();

    let mut profile_never = rs_fints::banks::default_profile();
    profile_never.tan_overrides = &[("HKIDN", TanOverride::Never), ("HKCAZ", TanOverride::Never)];
    assert!(!should_attach_hktan(
        &two_step,
        &profile_never,
        &session,
        Some(&bpd),
        "HKIDN"
    ));
    assert!(!should_attach_hktan(
        &two_step,
        &profile_never,
        &session,
        Some(&bpd),
        "HKCAZ"
    ));

    // 5. build_challenge missing task_reference -> InvalidResponse
    let hitan_no_ref = HitanResponse {
        version: 7,
        tan_process: TanProcess::Process4,
        order_hash: None,
        task_reference: None,
        challenge_text: Some("Prompt".into()),
        challenge_hhduc: None,
        valid_until: None,
        tan_medium_name: None,
    };
    let codes_0030 = ResponseCodes {
        codes: vec![ReturnCode {
            code: "0030".into(),
            text: "Auftrag empfangen".into(),
            scope: ReturnCodeScope::Segment {
                number: 3,
                order_code: None,
            },
            reference_element: None,
            parameters: vec![],
        }],
    };
    let err = build_challenge(
        &hitan_no_ref,
        &codes_0030,
        None,
        Timestamp::from_second(1_773_576_000).unwrap(),
    )
    .unwrap_err();
    assert!(matches!(err, FinTSError::InvalidResponse(_)));
}

#[test]
fn wire_envelope_tokenizer_and_serializer_edge_cases() {
    // 1. wrap_pin_tan with Element::Binary inside business segment
    let cfg = dummy_envelope_config("922");
    let pin = Pin::new("12345").unwrap();
    let biz_with_bin = vec![RawSegment::new(
        "HKTAN",
        0,
        7,
        vec![
            Element::text("4"),
            Element::text("HKSAL"),
            Element::Empty,
            Element::binary(vec![0x01, 0x02, 0x03, 0x04]),
        ],
    )];
    let wrapped = wrap_pin_tan(&cfg, &biz_with_bin, &pin, None).unwrap();
    let unwrapped = unwrap_pin_tan(&wrapped).unwrap();
    assert_eq!(unwrapped.segments[1].code, "HKTAN");
    assert_eq!(
        unwrapped.segments[1].element(3),
        Some(&Element::binary(vec![0x01, 0x02, 0x03, 0x04]))
    );

    // 2. unwrap_pin_tan_with_inner_transform malformed HNHBK cases & inner transform hook
    let inner = b"HIRMG:2:2+0010::OK'";
    let inner_str = std::str::from_utf8(inner).unwrap();
    let bad_hnhbk_cases = [
        (
            "missing declared length",
            format!(
                "HNHBK:1:3++300+DLG1+1'HNVSD:999:1+@{}@{}'",
                inner.len(),
                inner_str
            ),
            "missing declared length",
        ),
        (
            "non-numeric declared length",
            format!(
                "HNHBK:1:3+notanum+300+DLG1+1'HNVSD:999:1+@{}@{}'",
                inner.len(),
                inner_str
            ),
            "invalid declared length",
        ),
        (
            "missing dialog ID",
            format!(
                "HNHBK:1:3+000000000050+300++1'HNVSD:999:1+@{}@{}'",
                inner.len(),
                inner_str
            ),
            "missing dialog ID",
        ),
        (
            "missing message number",
            format!(
                "HNHBK:1:3+000000000050+300+DLG1'HNVSD:999:1+@{}@{}'",
                inner.len(),
                inner_str
            ),
            "missing message number",
        ),
        (
            "non-numeric message number",
            format!(
                "HNHBK:1:3+000000000050+300+DLG1+xyz'HNVSD:999:1+@{}@{}'",
                inner.len(),
                inner_str
            ),
            "invalid message number",
        ),
    ];
    for (label, raw, expected_substr) in bad_hnhbk_cases {
        let err = unwrap_pin_tan_with_inner_transform(raw.as_bytes(), |b| b.to_vec()).unwrap_err();
        assert!(
            matches!(err, FinTSError::InvalidResponse(ref m) if m.contains(expected_substr)),
            "HNHBK case '{label}': {err:?}"
        );
    }

    // Declared length mismatch with Stage-2 inner transform repairing inner payload
    let repaired_msg = format!(
        "HNHBK:1:3+000000008888+300+DLG2+7'HNVSD:999:1+@{}@{inner_str}\r\n'HNHBS:3:1+7'",
        inner.len() + 2,
    );
    let unwrapped_repaired = unwrap_pin_tan_with_inner_transform(repaired_msg.as_bytes(), |b| {
        b.strip_suffix(b"\r\n").unwrap_or(b).to_vec()
    })
    .unwrap();
    assert_eq!(unwrapped_repaired.declared_length, 8888);
    assert_eq!(unwrapped_repaired.dialog_id, "DLG2");
    assert_eq!(unwrapped_repaired.message_number, 7);
    assert_eq!(unwrapped_repaired.segments.len(), 1);

    // 3. tokenize EOF and malformed header edge cases
    assert!(matches!(
        tokenize(b"HKIDN:3:2"),
        Err(WireError::UnexpectedEof("segment header"))
    ));
    assert!(matches!(
        tokenize(b"HKIDN:3:2+"),
        Err(WireError::UnexpectedEof("data element"))
    ));
    assert!(matches!(
        tokenize(b"HKIDN:3:2+abc?"),
        Err(WireError::UnexpectedEof("escape sequence"))
    ));
    assert!(matches!(
        tokenize(b"HKIDN:3:2+abc"),
        Err(WireError::UnexpectedEof("element delimiter"))
    ));
    assert!(matches!(
        tokenize(b"HNVSD:999:1+@123"),
        Err(WireError::UnexpectedEof("binary length terminator '@'"))
    ));
    assert!(matches!(
        tokenize(b"HNVSD:999:1+@3@abc"),
        Err(WireError::UnexpectedEof("delimiter after binary payload"))
    ));
    assert!(matches!(
        tokenize(b"HNVSD:999:1+@10@abc'"),
        Err(WireError::BinaryLengthOutOfBounds {
            declared: 10,
            remaining: 4
        })
    ));

    // Malformed headers
    for bad_header in [
        &b"HKIDN:3'"[..],       // missing version
        &b"HKIDN:3:2:1:9'"[..], // too many parts
        &b"HKIDN:x:2'"[..],     // non-numeric seg num
        &b"HKIDN:3:x'"[..],     // non-numeric version
        &b"HIRMS:3:2:x'"[..],   // non-numeric ref
    ] {
        assert!(
            matches!(tokenize(bad_header), Err(WireError::InvalidHeader(_))),
            "expected InvalidHeader for {}",
            String::from_utf8_lossy(bad_header)
        );
    }
    assert!(matches!(
        tokenize(b"bad:3:2'"),
        Err(WireError::InvalidSegmentCode(_))
    ));

    // 4. serialize_segment_into with invalid segment codes
    for bad_code in ["", "H", "TOOLONG", "HK-ID", "hkidn"] {
        let mut out = Vec::new();
        let seg = RawSegment::new(bad_code, 1, 1, vec![]);
        assert!(
            matches!(
                serialize_segment_into(&seg, &mut out),
                Err(WireError::InvalidSegmentCode(_))
            ),
            "expected InvalidSegmentCode for '{bad_code}'"
        );
    }
}

#[test]
fn return_code_classify_temporary_and_parser_parameter_edge_cases() {
    // 1. classify Temporary (9040, 9955, 9999) and Unsupported (9030, 9160, 9370, 9380)
    for code in ["9040", "9955", "9999"] {
        let rc = ReturnCode {
            code: code.into(),
            text: "temp".into(),
            scope: ReturnCodeScope::Message,
            reference_element: None,
            parameters: vec![],
        };
        assert_eq!(classify(&rc), ErrorCategory::Temporary, "code {code}");
    }
    for code in ["9030", "9160", "9370", "9380"] {
        let rc = ReturnCode {
            code: code.into(),
            text: "unsupported".into(),
            scope: ReturnCodeScope::Message,
            reference_element: None,
            parameters: vec![],
        };
        assert_eq!(classify(&rc), ErrorCategory::Unsupported, "code {code}");
    }

    // 2. ResponseCodes::parse edge cases:
    //    - entry missing return code -> InvalidResponse
    let missing_code_seg = RawSegment::new(
        "HIRMG",
        2,
        2,
        vec![Element::group(vec![
            Element::Empty,
            Element::Empty,
            Element::text("no code"),
        ])],
    );
    assert!(matches!(
        ResponseCodes::parse(&[missing_code_seg]),
        Err(FinTSError::InvalidResponse(ref m)) if m.contains("missing return code")
    ));

    //    - Element::Binary and Element::Group parameters -> InvalidResponse
    for bad_param in [
        Element::binary(vec![0x01, 0x02]),
        Element::group(vec![Element::text("nested")]),
    ] {
        let seg = RawSegment::new(
            "HIRMG",
            2,
            2,
            vec![Element::group(vec![
                Element::text("0010"),
                Element::Empty,
                Element::text("OK"),
                bad_param,
            ])],
        );
        assert!(matches!(
            ResponseCodes::parse(&[seg]),
            Err(FinTSError::InvalidResponse(ref m)) if m.contains("non-text parameter")
        ));
    }

    //    - empty text, Element::Empty parameter pushed as "", and invalid 3920 params ignored
    let hirmg_edge = RawSegment::new(
        "HIRMG",
        2,
        2,
        vec![
            Element::group(vec![Element::text("0010"), Element::Empty]), // omitted text -> ""
            Element::group(vec![
                Element::text("3920"),
                Element::Empty,
                Element::text("Zugelassen"),
                Element::Empty,        // pushed as ""
                Element::text("921"),  // valid
                Element::text("abc"),  // non-numeric -> ignored
                Element::text("9999"), // >3 digits -> ignored
                Element::text("921"),  // duplicate -> deduplicated
                Element::text("922"),  // valid
            ]),
        ],
    );
    let parsed = ResponseCodes::parse(&[hirmg_edge]).unwrap();
    assert_eq!(parsed.codes[0].text, "");
    assert_eq!(parsed.codes[1].parameters[0], "");
    assert_eq!(
        parsed.allowed_security_functions(),
        vec![
            SecurityFunction::new("921").unwrap(),
            SecurityFunction::new("922").unwrap(),
        ]
    );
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
