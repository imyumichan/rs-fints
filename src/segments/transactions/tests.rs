use super::*;
use crate::types::{AccountCapabilities, AccountKey, Currency};
use crate::wire::{serialize, tokenize};

fn sample_account() -> Account {
    let blz = Blz::new("12030000").unwrap();
    let iban = Iban::new("DE89370400440532013000").unwrap();
    let bic = Bic::new("BYLADEM1001").unwrap();
    Account {
        key: AccountKey::national(blz.clone(), "0012345678", Some("00".into())).unwrap(),
        iban: Some(iban),
        bic: Some(bic),
        blz: Some(blz),
        account_number: Some("0012345678".into()),
        subaccount: Some("00".into()),
        currency: Some(Currency::new("EUR").unwrap()),
        owner_name: Some("Alice".into()),
        product_name: Some("Girokonto".into()),
        capabilities: AccountCapabilities::default(),
    }
}

#[test]
fn encodes_hkspa_and_decodes_hispa() {
    let mut req = encode_hkspa(3).unwrap();
    req.number = 3;
    assert_eq!(serialize(&[req]).unwrap(), b"HKSPA:3:3'");

    let wire = b"HISPA:4:3:3+J:DE89370400440532013000:BYLADEM1001:0012345678:00:280:12030000+N::COBADEFFXXX:998877::280:12030000'";
    let segs = tokenize(wire).unwrap();
    let parsed = decode_hispa(&segs[0]).unwrap();
    assert_eq!(parsed.len(), 2);
    assert!(parsed[0].sepa_usable);
    assert_eq!(
        parsed[0].iban.as_ref().map(Iban::as_str),
        Some("DE89370400440532013000")
    );
    assert_eq!(parsed[0].bic.as_ref().map(Bic::as_str), Some("BYLADEM1001"));
    assert!(!parsed[1].sepa_usable);
    assert_eq!(parsed[1].account_number.as_deref(), Some("998877"));
}

#[test]
fn encodes_hkcaz_escapes_urn_and_decodes_multi_and_single_hicaz() {
    let acct = sample_account();
    let range = DateRange::new(
        Some(Date::constant(2026, 1, 1)),
        Some(Date::constant(2026, 1, 31)),
    )
    .unwrap();
    let mut seg = encode_hkcaz(
        &acct,
        false,
        "urn:iso:std:iso:20022:tech:xsd:camt.052.001.08",
        range,
        Some(50),
        Some("TD-1"),
    )
    .unwrap();
    seg.number = 3;
    let wire = serialize(&[seg]).unwrap();
    assert_eq!(
        wire,
        b"HKCAZ:3:1+DE89370400440532013000:BYLADEM1001+urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.08+N+20260101+20260131+50+TD-1'"
    );

    // Multi-blob DEG + pending XML
    let hicaz_deg = RawSegment::new(
        "HICAZ",
        4,
        1,
        vec![
            Element::group(vec![Element::text("DE89370400440532013000")]),
            Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"),
            Element::group(vec![
                Element::binary(b"<doc1/>".to_vec()),
                Element::binary(b"<doc2/>".to_vec()),
            ]),
            Element::binary(b"<pend/>".to_vec()),
        ],
    );
    let bytes = serialize(&[hicaz_deg]).unwrap();
    let parsed = decode_hicaz(&tokenize(&bytes).unwrap()[0]).unwrap();
    assert_eq!(
        parsed.booked_xmls,
        vec![b"<doc1/>".to_vec(), b"<doc2/>".to_vec()]
    );
    assert_eq!(parsed.pending_xml, Some(b"<pend/>".to_vec()));

    // Single-blob DE (no DEG wrapper)
    let hicaz_single = RawSegment::new(
        "HICAZ",
        4,
        1,
        vec![
            Element::group(vec![Element::text("DE89370400440532013000")]),
            Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"),
            Element::binary(b"<only1/>".to_vec()),
        ],
    );
    let bytes2 = serialize(&[hicaz_single]).unwrap();
    let parsed2 = decode_hicaz(&tokenize(&bytes2).unwrap()[0]).unwrap();
    assert_eq!(parsed2.booked_xmls, vec![b"<only1/>".to_vec()]);
    assert_eq!(parsed2.pending_xml, None);
}

#[test]
fn encodes_hkkaz_and_decodes_hikaz() {
    let acct = sample_account();
    let mut s6 = encode_hkkaz(6, &acct, false, DateRange::unbounded(), None, Some("TD2")).unwrap();
    s6.number = 3;
    assert_eq!(
        serialize(&[s6]).unwrap(),
        b"HKKAZ:3:6+0012345678:00:280:12030000+N++++TD2'"
    );

    let hikaz = RawSegment::new(
        "HIKAZ",
        4,
        7,
        vec![
            Element::binary(b":20:MT940".to_vec()),
            Element::binary(b":20:MT942".to_vec()),
        ],
    );
    let bytes = serialize(&[hikaz]).unwrap();
    let parsed = decode_hikaz(&tokenize(&bytes).unwrap()[0]).unwrap();
    assert_eq!(parsed.booked_mt940, Some(b":20:MT940".to_vec()));
    assert_eq!(parsed.pending_mt942, Some(b":20:MT942".to_vec()));
}

#[test]
fn transactions_segment_codecs_validation_and_error_paths() {
    let base = sample_account();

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
