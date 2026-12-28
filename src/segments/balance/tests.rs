use super::*;
use crate::types::{AccountCapabilities, Bic};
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
fn encodes_hksal_v5_v6_v7_and_respects_national_flag() {
    let acct = sample_account();

    let mut s6 = encode_hksal(6, &acct, false).unwrap();
    s6.number = 3;
    assert_eq!(
        serialize(&[s6]).unwrap(),
        b"HKSAL:3:6+0012345678:00:280:12030000+N'"
    );

    let mut s7_no_nat = encode_hksal(7, &acct, false).unwrap();
    s7_no_nat.number = 3;
    assert_eq!(
        serialize(&[s7_no_nat]).unwrap(),
        b"HKSAL:3:7+DE89370400440532013000:BYLADEM1001+N'"
    );

    let mut s7_nat = encode_hksal(7, &acct, true).unwrap();
    s7_nat.number = 3;
    assert_eq!(
        serialize(&[s7_nat]).unwrap(),
        b"HKSAL:3:7+DE89370400440532013000:BYLADEM1001:0012345678:00:280:12030000+N'"
    );
}

#[test]
fn decodes_hisal_v7_and_v6_and_fails_closed_on_malformed() {
    let wire_v7 = b"HISAL:4:7:3+DE89370400440532013000:BYLADEM1001+Girokonto+EUR+C:1234,50:EUR:20260315:103000+D:25,00:EUR:20260315+500,00:EUR+1709,50:EUR'";
    let segs = tokenize(wire_v7).unwrap();
    let bal = decode_hisal(&segs[0]).unwrap();
    assert_eq!(bal.product_name.as_deref(), Some("Girokonto"));
    assert_eq!(bal.currency.as_str(), "EUR");
    assert_eq!(
        bal.booked.money.amount,
        Decimal::from_str("1234.50").unwrap()
    );
    assert_eq!(bal.booked.date, Date::constant(2026, 3, 15));
    assert_eq!(bal.booked.time, Some(Time::constant(10, 30, 0, 0)));
    assert_eq!(
        bal.pending.as_ref().unwrap().money.amount,
        Decimal::from_str("-25.00").unwrap()
    );
    assert_eq!(
        bal.credit_line.as_ref().unwrap().amount,
        Decimal::from_str("500.00").unwrap()
    );
    assert_eq!(
        bal.available.as_ref().unwrap().amount,
        Decimal::from_str("1709.50").unwrap()
    );

    let bad_wire =
        b"HISAL:4:7:3+DE89370400440532013000:BYLADEM1001+Girokonto+EUR+X:bad:EUR:20260315'";
    let bad_segs = tokenize(bad_wire).unwrap();
    assert!(matches!(
        decode_hisal(&bad_segs[0]),
        Err(FinTSError::Codec(_))
    ));
}

#[test]
fn hksal_encode_validation_and_error_paths() {
    let base = sample_account();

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
