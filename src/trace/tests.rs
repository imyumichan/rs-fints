use std::sync::Arc;

use jiff::Timestamp;

use super::*;
use crate::banks::BookingIdSource;
use crate::formats::camt052::parse_camt052;
use crate::formats::mt940::parse_mt940;
use crate::secret::{Pin, Tan};
use crate::types::{Blz, SecurityFunction, SystemId, UserId};
use crate::wire::envelope::{EnvelopeConfig, unwrap_pin_tan, wrap_pin_tan};

#[test]
fn masks_hnsha_pin_and_tan_preserving_presence_and_backpatches_hnhbk() {
    let cfg = EnvelopeConfig {
        blz: Blz::new("12030000").unwrap(),
        user_id: UserId::new("secret_alice").unwrap(),
        system_id: SystemId::new("REAL-SYS-999").unwrap(),
        dialog_id: "REAL-DLG-777".into(),
        message_number: 2,
        security_function: SecurityFunction::new("921").unwrap(),
        control_ref: "12345678901234".into(),
        timestamp: Timestamp::from_second(1_700_000_000).unwrap(),
    };
    let pin = Pin::new("S3cr3tP1n").unwrap();
    let tan = Tan::new("654321").unwrap();
    let biz = vec![RawSegment::new(
        "HKIDN",
        3,
        2,
        vec![
            Element::group(vec![Element::text("280"), Element::text("12030000")]),
            Element::text("secret_alice"),
            Element::text("REAL-SYS-999"),
            Element::text("1"),
        ],
    )];

    let mut masker = TraceMasker::new();

    // PIN-only (no TAN)
    let msg_pin_only = wrap_pin_tan(&cfg, &biz, &pin, None).unwrap();
    let masked_pin_only = mask_fints_message(&msg_pin_only, &mut masker).unwrap();
    let text_pin_only = String::from_utf8_lossy(&masked_pin_only);
    assert!(!text_pin_only.contains("S3cr3tP1n"));
    assert!(!text_pin_only.contains("secret_alice"));
    assert!(!text_pin_only.contains("REAL-SYS-999"));
    assert!(!text_pin_only.contains("REAL-DLG-777"));
    assert!(text_pin_only.contains("HNSHA:4:2+12345678901234++****'"));
    assert!(text_pin_only.contains("USER_001"));
    assert!(text_pin_only.contains("SYS_001"));
    assert!(text_pin_only.contains("DLG_001"));

    let unwrapped = unwrap_pin_tan(&masked_pin_only).unwrap();
    assert_eq!(unwrapped.declared_length, unwrapped.actual_length);
    assert_eq!(unwrapped.dialog_id, "DLG_001");

    // PIN + TAN
    let msg_with_tan = wrap_pin_tan(&cfg, &biz, &pin, Some(&tan)).unwrap();
    let masked_with_tan = mask_fints_message(&msg_with_tan, &mut masker).unwrap();
    let text_with_tan = String::from_utf8_lossy(&masked_with_tan);
    assert!(!text_with_tan.contains("S3cr3tP1n"));
    assert!(!text_with_tan.contains("654321"));
    assert!(text_with_tan.contains("HNSHA:4:2+12345678901234++****:****'"));
}

#[test]
fn masks_camt052_xml_preserving_structure_and_entry_count() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">
  <BkToCstmrAcctRpt>
    <GrpHdr><MsgId>MSG-SECRET-1</MsgId></GrpHdr>
    <Rpt>
      <Id>RPT-SECRET-1</Id>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">4219.95</Amt>
        <CdtDbtInd>DBIT</CdtDbtInd>
        <Sts><Cd>BOOK</Cd></Sts>
        <BookgDt><Dt>2026-03-14</Dt></BookgDt>
        <ValDt><Dt>2026-03-14</Dt></ValDt>
        <AcctSvcrRef>BANKREF-9991</AcctSvcrRef>
        <NtryDtls>
          <TxDtls>
            <Refs><EndToEndId>E2E-SECRET-42</EndToEndId><MndtId>MNDT-SECRET-9</MndtId></Refs>
            <RltdPties>
              <Cdtr><Pty><Nm>Acme &amp; Landlord GmbH</Nm></Pty><Id><PrvtId><Othr><Id>CRED-ID-77</Id></Othr></PrvtId></Id></Cdtr>
              <CdtrAcct><Id><IBAN>DE12500105170648489890</IBAN></Id></CdtrAcct>
            </RltdPties>
            <RmtInf><Ustrd>Rent March 2026 Apt 4B</Ustrd></RmtInf>
          </TxDtls>
        </NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

    let mut masker = TraceMasker::new();
    let masked = mask_camt052_xml(xml, &mut masker).unwrap();
    let masked_str = String::from_utf8(masked.clone()).unwrap();

    for secret in [
        "DE89370400440532013000",
        "DE12500105170648489890",
        "Acme Landlord GmbH",
        "Acme",
        "Landlord GmbH",
        "&amp;",
        "Rent March 2026 Apt 4B",
        "4219.95",
        "E2E-SECRET-42",
        "BANKREF-9991",
        "MNDT-SECRET-9",
        "CRED-ID-77",
        "MSG-SECRET-1",
        "RPT-SECRET-1",
    ] {
        assert!(!masked_str.contains(secret), "leaked secret: {secret}");
    }

    let txns = parse_camt052(&masked, false, BookingIdSource::CamtEntryAcctSvcrRef).unwrap();
    assert_eq!(txns.len(), 1);
    assert_eq!(txns[0].amount.to_string(), "-10.00");
    assert_eq!(txns[0].currency.as_ref().map(|c| c.as_str()), Some("EUR"));
    assert_eq!(txns[0].remittance.as_deref(), Some("REDACTED REMITTANCE"));
}

#[test]
fn masks_mt940_preserving_structure_and_entry_count() {
    let mt940 = b":20:STARTUMS\r\n:25:12030000/0012345678\r\n:28C:00001/001\r\n:60F:C260301EUR9876,54\r\n:61:2603140314D550,00NMSCE2E-SECRET//BANKREF-88\r\n:86:166?00SEPA-UEBERWEISUNG?20SVWZ+Secret Rent Payment?31DE12500105170648489890?32Max Mustermann\r\n:62F:C260314EUR9326,54\r\n-\r\n";

    let mut masker = TraceMasker::new();
    let masked = mask_mt940_bytes(mt940, &mut masker);
    let masked_str = String::from_utf8(masked.clone()).unwrap();

    for secret in [
        "0012345678",
        "9876,54",
        "9326,54",
        "550,00",
        "E2E-SECRET",
        "BANKREF-88",
        "Secret Rent Payment",
        "DE12500105170648489890",
        "Max Mustermann",
    ] {
        assert!(!masked_str.contains(secret), "leaked secret: {secret}");
    }

    let txns = parse_mt940(&masked, false).unwrap();
    assert_eq!(txns.len(), 1);
    assert_eq!(txns[0].amount.to_string(), "-10.00");
    assert_eq!(txns[0].currency.as_ref().map(|c| c.as_str()), Some("EUR"));
}

#[test]
fn replay_transport_validates_format_tag() {
    let bad_json = r#"{"format":"wrong/99","exchanges":[]}"#;
    let err = ReplayTransport::from_json(bad_json).unwrap_err();
    assert!(matches!(err, FinTSError::StateFormat(_)));
}

fn deg(parts: &[&str]) -> Element {
    Element::group(
        parts
            .iter()
            .map(|s| {
                if s.is_empty() {
                    Element::Empty
                } else {
                    Element::text(*s)
                }
            })
            .collect(),
    )
}

fn wrap_inner(inner_segs: &[RawSegment]) -> Vec<u8> {
    let inner = serialize(inner_segs).unwrap();
    let outer = vec![
        RawSegment::new(
            "HNHBK",
            1,
            3,
            vec![
                Element::text("000000000000"),
                Element::text("300"),
                Element::text("DLG_RAW"),
                Element::text("1"),
            ],
        ),
        RawSegment::new("HNVSD", 999, 1, vec![Element::binary(inner)]),
        RawSegment::new("HNHBS", 99, 1, vec![Element::text("1")]),
    ];
    let mut out = serialize(&outer).unwrap();
    backpatch_hnhbk_length(&mut out).unwrap();
    out
}

fn unwrap_inner(raw: &[u8]) -> (Vec<RawSegment>, Vec<RawSegment>) {
    let outer = tokenize(raw).unwrap();
    let declared: usize = outer[0]
        .element(0)
        .unwrap()
        .as_text()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(declared, raw.len());
    let hnvsd = outer.iter().find(|s| s.code == "HNVSD").unwrap();
    let inner = tokenize(hnvsd.element(0).unwrap().as_binary().unwrap()).unwrap();
    (outer, inner)
}

#[test]
fn masks_unknown_segments_recursively_while_preserving_allowlisted_structural_segments() {
    const ALLOWLISTED: &[&str] = &[
        "HKSYN", "HKTAB", "HKSPA", "HIBPA", "HIKOM", "HIPINS", "HITANS", "HISPAS", "HISALS",
        "HICAZS", "HIKAZS", "HITABS",
    ];

    let mut inner: Vec<RawSegment> = ALLOWLISTED
        .iter()
        .enumerate()
        .map(|(i, c)| RawSegment::new(*c, (i as u16) + 2, 1, vec![Element::text(format!("S_{c}"))]))
        .collect();
    inner.push(
        RawSegment::new(
            "HKXZZ",
            50,
            3,
            vec![
                Element::text("SECRET_TEXT"),
                Element::Empty,
                Element::binary(b"SECRET_BIN".to_vec()),
                Element::group(vec![
                    Element::text("SECRET_G1"),
                    Element::Empty,
                    Element::binary(b"SECRET_G2".to_vec()),
                ]),
            ],
        )
        .with_reference(7),
    );

    let mut masker = TraceMasker::new();
    let masked = mask_fints_message(&wrap_inner(&inner), &mut masker).unwrap();
    let masked_str = String::from_utf8_lossy(&masked);
    for s in ["SECRET_TEXT", "SECRET_BIN", "SECRET_G1", "SECRET_G2"] {
        assert!(!masked_str.contains(s), "leaked {s}");
    }

    let (outer, masked_inner) = unwrap_inner(&masked);
    assert_eq!(outer.last().unwrap().code, "HNHBS");
    assert_eq!(
        outer.last().unwrap().element(0).and_then(Element::as_text),
        Some("1")
    );
    for (i, c) in ALLOWLISTED.iter().enumerate() {
        assert_eq!(masked_inner[i].code, *c);
        assert_eq!(
            masked_inner[i].element(0).and_then(Element::as_text),
            Some(format!("S_{c}").as_str())
        );
    }
    let u = masked_inner.last().unwrap();
    assert_eq!(
        (u.code.as_str(), u.number, u.version, u.reference),
        ("HKXZZ", 50, 3, Some(7))
    );
    assert_eq!(
        u.elements,
        vec![
            Element::text("REDACTED"),
            Element::Empty,
            Element::binary(b"REDACTED".to_vec()),
            Element::group(vec![
                Element::text("REDACTED"),
                Element::Empty,
                Element::binary(b"REDACTED".to_vec())
            ]),
        ]
    );
}

#[test]
fn masks_hirmg_and_hirms_parameters_by_code_and_correlates_touchdowns() {
    let resp = wrap_inner(&[
        RawSegment::new(
            "HIRMG",
            2,
            2,
            vec![
                deg(&[
                    "3072",
                    "",
                    "Benutzer geaendert",
                    "new_uid",
                    "new_cid",
                    "EXTRA_3072",
                ]),
                deg(&["3060", "2", "Warnung", "SECRET_3060"]),
            ],
        ),
        RawSegment::new(
            "HIRMS",
            3,
            2,
            vec![
                deg(&["3040", "1", "Weitere Daten", "REAL_TD_99", "EXTRA_3040"]),
                deg(&[
                    "3920",
                    "",
                    "Zugelassene Verfahren",
                    "921",
                    "922",
                    "BAD_SF",
                    "12345",
                ]),
                deg(&["9941", "", "TAN falsch", "2", "SECRET_HINT"]),
                deg(&["0940", "4", "Bankhinweis", "SECRET_0940"]),
            ],
        ),
    ]);
    let req = wrap_inner(&[
        RawSegment::new(
            "HKCAZ",
            3,
            1,
            vec![
                deg(&["DE89370400440532013000"]),
                Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"),
                Element::text("N"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::text("REAL_TD_99"),
            ],
        ),
        RawSegment::new(
            "HKKAZ",
            4,
            7,
            vec![
                deg(&["DE89370400440532013000"]),
                Element::text("N"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::text("REAL_TD_99"),
            ],
        ),
    ]);

    let mut masker = TraceMasker::new();
    let masked_resp = mask_fints_message(&resp, &mut masker).unwrap();
    let masked_req = mask_fints_message(&req, &mut masker).unwrap();
    let resp_str = String::from_utf8_lossy(&masked_resp);
    for s in [
        "new_uid",
        "new_cid",
        "EXTRA_3072",
        "SECRET_3060",
        "REAL_TD_99",
        "EXTRA_3040",
        "BAD_SF",
        "12345",
        "SECRET_HINT",
        "SECRET_0940",
    ] {
        assert!(!resp_str.contains(s), "leaked {s}");
    }

    let (_, ri) = unwrap_inner(&masked_resp);
    assert_eq!(
        ri[0].elements,
        vec![
            deg(&["3072", "", "REDACTED", "USER_001", "USER_002", "REDACTED"]),
            deg(&["3060", "2", "REDACTED", "REDACTED"]),
        ]
    );
    assert_eq!(
        ri[1].elements,
        vec![
            deg(&["3040", "1", "REDACTED", "TD_001", "REDACTED"]),
            deg(&["3920", "", "REDACTED", "921", "922", "REDACTED", "REDACTED"]),
            deg(&["9941", "", "REDACTED", "2", "REDACTED"]),
            deg(&["0940", "4", "REDACTED", "REDACTED"]),
        ]
    );
    let (_, qi) = unwrap_inner(&masked_req);
    assert_eq!(qi[0].element(6).and_then(Element::as_text), Some("TD_001"));
    assert_eq!(qi[1].element(5).and_then(Element::as_text), Some("TD_001"));
}

#[test]
fn masks_hitan_and_hktan_fields_hhduc_variants_and_correlates_hashes_and_task_refs() {
    let mut raw_img = Vec::new();
    raw_img.extend_from_slice(&(9u16).to_be_bytes());
    raw_img.extend_from_slice(b"image/png");
    raw_img.extend_from_slice(&(11u16).to_be_bytes());
    raw_img.extend_from_slice(b"SECRET_PNG!");

    let resp = wrap_inner(&[
        RawSegment::new(
            "HITAN",
            2,
            7,
            vec![
                Element::text("4"),
                Element::binary(b"SECRET_HASH_99".to_vec()),
                Element::text("SECRET_TASK_42"),
                Element::text("Confirm 999 EUR to Bob"),
                Element::binary(raw_img),
                Element::Empty,
                Element::text("My-Secret-Phone"),
                Element::text("SECRET_HITAN_EXT"),
            ],
        ),
        RawSegment::new(
            "HITAN",
            3,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text("SECRET_TASK_42"),
                Element::text("NoChallenge"),
                Element::binary(b"0F8105123456041234".to_vec()),
            ],
        ),
        RawSegment::new(
            "HITAN",
            4,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::text("0F8105123456041234"),
            ],
        ),
        RawSegment::new(
            "HITAN",
            5,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::binary(vec![0xFF, 0xFE, 0x01, 0x02, 0x03]),
            ],
        ),
    ]);
    let req = wrap_inner(&[RawSegment::new(
        "HKTAN",
        3,
        7,
        vec![
            Element::text("2"),
            Element::Empty,
            deg(&["DE89370400440532013000"]),
            Element::binary(b"SECRET_HASH_99".to_vec()),
            Element::text("SECRET_TASK_42"),
            Element::text("N"),
            Element::Empty,
            Element::text("SECRET_SMS"),
            Element::text("1"),
            Element::text("SECRET_CPARAM"),
            Element::text("My-Secret-Phone"),
            Element::text("SECRET_HKTAN_EXT"),
        ],
    )]);

    let mut masker = TraceMasker::new();
    let (_, ri) = unwrap_inner(&mask_fints_message(&resp, &mut masker).unwrap());
    let (_, qi) = unwrap_inner(&mask_fints_message(&req, &mut masker).unwrap());

    assert_eq!(
        ri[0].element(1),
        Some(&Element::binary(b"HASH_001".to_vec()))
    );
    assert_eq!(
        ri[0].element(2).and_then(Element::as_text),
        Some("TASK_001")
    );
    assert_eq!(
        ri[0].element(3).and_then(Element::as_text),
        Some("REDACTED CHALLENGE")
    );
    assert_eq!(
        decode_hhduc(ri[0].element(4).and_then(Element::as_binary).unwrap()),
        Some(TanMedia::Image {
            mime_type: "image/png".into(),
            data: b"REDACTED_IMAGE".to_vec()
        })
    );
    assert_eq!(
        ri[0].element(6).and_then(Element::as_text),
        Some("TAN_MEDIUM_001")
    );
    assert_eq!(
        ri[0].element(7).and_then(Element::as_text),
        Some("REDACTED")
    );

    assert_eq!(
        ri[1].element(3).and_then(Element::as_text),
        Some("NoChallenge")
    );
    assert_eq!(
        ri[1].element(4),
        Some(&Element::binary(b"00000000".to_vec()))
    );
    assert_eq!(ri[2].element(4), Some(&Element::text("00000000")));

    let raw_undef = ri[3].element(4).and_then(Element::as_binary).unwrap();
    assert_eq!(raw_undef, &[0x00; 4]);
    assert_eq!(decode_hhduc(raw_undef), None);
    assert_eq!(
        crate::segments::tan::decode_hitan(&ri[3])
            .unwrap()
            .challenge_hhduc,
        Some(vec![0x00; 4])
    );

    let hk = &qi[0];
    assert_eq!(hk.element(3), Some(&Element::binary(b"HASH_001".to_vec())));
    assert_eq!(hk.element(4).and_then(Element::as_text), Some("TASK_001"));
    assert_eq!(hk.element(7).and_then(Element::as_text), Some("REDACTED"));
    assert_eq!(hk.element(9).and_then(Element::as_text), Some("REDACTED"));
    assert_eq!(
        hk.element(10).and_then(Element::as_text),
        Some("TAN_MEDIUM_001")
    );
    assert_eq!(hk.element(11).and_then(Element::as_text), Some("REDACTED"));
}

#[test]
fn masks_camt052_xml_allowlist_attributes_cdata_comments_pi_and_date_validation() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!-- SECRET_COMMENT --><?bank-pi secret="SECRET_PI"?>
<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:schemaLocation="urn:keep" data-bank="SECRET_DOC_ATTR">
  <BkToCstmrAcctRpt>
    <GrpHdr><MsgId>MSG-1</MsgId><CreDtTm>2026-03-15T09:00:00Z</CreDtTm></GrpHdr>
    <Rpt custom="SECRET_START_ATTR"><Id>RPT-1</Id><CreDtTm>2026-03-15T10:00:00Z</CreDtTm>
      <CustomEmpty secret="SECRET_EMPTY_ATTR" Ccy="EUR"/>
      <Acct><Id><IBAN>DE89370400440532013000</IBAN></Id><Ccy>EUR</Ccy></Acct>
      <Ntry>
        <Amt Ccy="EUR">4219.95</Amt><CdtDbtInd>DBIT</CdtDbtInd><RvslInd>false</RvslInd>
        <Sts><Cd>BOOK</Cd></Sts><BookgDt><Dt>2026-03-14</Dt></BookgDt><ValDt><DtTm>2026-03-14T12:30:00</DtTm></ValDt>
        <BkTxCd><Domn><Cd>PMNT</Cd></Domn></BkTxCd><Other><Dt>2026-03-14</Dt></Other>
        <AddtlNtryInf><![CDATA[SECRET_CDATA_NOTE]]></AddtlNtryInf>
        <NtryDtls><TxDtls>
          <Refs><EndToEndId>E2E-SECRET</EndToEndId></Refs>
          <RltdPties><Cdtr><Pty><Nm>Secret Merchant</Nm><CtctDtls><EmailAdr>alice@secret.example</EmailAdr></CtctDtls></Pty></Cdtr></RltdPties>
          <RltdAgts><CdtrAgt><FinInstnId><BICFI>BYLADEM1001</BICFI><Othr><SchmeNm><Prtry>SECRET_PRTRY</Prtry></SchmeNm></Othr></FinInstnId></CdtrAgt></RltdAgts>
          <Purp><Cd>SALA</Cd></Purp><RmtInf><Ustrd><![CDATA[SECRET_CDATA_REMIT]]></Ustrd></RmtInf>
        </TxDtls></NtryDtls>
      </Ntry>
      <Ntry>
        <Amt Ccy="EUR">55.00</Amt><CdtDbtInd>CRDT</CdtDbtInd><Sts>PDNG</Sts><BookgDt><Dt>2026-03-15</Dt></BookgDt>
        <NtryDtls><TxDtls><RltdAgts><DbtrAgt><FinInstnId><BIC>COBADEFFXXX</BIC></FinInstnId></DbtrAgt></RltdAgts></TxDtls></NtryDtls>
      </Ntry>
    </Rpt>
  </BkToCstmrAcctRpt>
</Document>"#;

    let mut masker = TraceMasker::new();
    let masked = mask_camt052_xml(xml, &mut masker).unwrap();
    let s = String::from_utf8(masked.clone()).unwrap();
    for secret in [
        "SECRET_COMMENT",
        "SECRET_PI",
        "SECRET_DOC_ATTR",
        "SECRET_START_ATTR",
        "SECRET_EMPTY_ATTR",
        "SECRET_CDATA_NOTE",
        "SECRET_CDATA_REMIT",
        "alice@secret.example",
        "SECRET_PRTRY",
        "PMNT",
        "2026-03-15T09:00:00Z",
        "BYLADEM1001",
        "COBADEFFXXX",
    ] {
        assert!(!s.contains(secret), "leaked {secret}");
    }
    assert!(s.contains(r#"xsi:schemaLocation="urn:keep""#));
    assert!(s.contains(r#"<Rpt custom="REDACTED">"#));
    assert!(s.contains(r#"<CustomEmpty secret="REDACTED" Ccy="EUR"/>"#));
    assert!(s.contains("<GrpHdr><MsgId>REF_001</MsgId><CreDtTm>REDACTED</CreDtTm></GrpHdr>"));
    assert!(s.contains("<Other><Dt>REDACTED</Dt></Other>"));
    assert!(s.contains("<CreDtTm>2026-03-15T10:00:00Z</CreDtTm>"));
    assert!(s.contains("<BICFI>BANKDEFFXXX</BICFI>") && s.contains("<BIC>BANKDEFFXXX</BIC>"));

    let txns = parse_camt052(&masked, false, BookingIdSource::CamtEntryAcctSvcrRef).unwrap();
    assert_eq!(txns.len(), 2);
    assert_eq!(txns[0].currency.as_ref().map(|c| c.as_str()), Some("EUR"));
    assert_eq!(txns[0].purpose_code.as_deref(), Some("SALA"));
    assert_eq!(
        txns[0].booking_date.map(|d| d.to_string()).as_deref(),
        Some("2026-03-14")
    );
    assert_eq!(
        txns[0].value_date.map(|d| d.to_string()).as_deref(),
        Some("2026-03-14")
    );
    assert_eq!(
        txns[0].counterparty.as_ref().and_then(|c| c.bic.as_deref()),
        Some("BANKDEFFXXX")
    );
    assert_eq!(txns[0].remittance.as_deref(), Some("REDACTED REMITTANCE"));
    assert_eq!(
        txns[1].counterparty.as_ref().and_then(|c| c.bic.as_deref()),
        Some("BANKDEFFXXX")
    );

    let bad_date = br#"<?xml version="1.0" encoding="UTF-8"?><Rpt><CreDtTm>BAD_TS</CreDtTm><BookgDt><Dt>NOT_ISO</Dt></BookgDt><ValDt><DtTm>BAD_DT</DtTm></ValDt></Rpt>"#;
    assert_eq!(
        String::from_utf8(mask_camt052_xml(bad_date, &mut masker).unwrap()).unwrap(),
        r#"<?xml version="1.0" encoding="UTF-8"?><Rpt><CreDtTm>REDACTED</CreDtTm><BookgDt><Dt>REDACTED</Dt></BookgDt><ValDt><DtTm>REDACTED</DtTm></ValDt></Rpt>"#
    );
}

#[test]
fn masks_mt940_edge_cases_for_tag25_tag28c_and_tag61() {
    let mt = concat!(
        ":25:DE89370400440532013000/EUR\r\n",
        ":25:CUSTOMACCT99/EUR\r\n",
        ":25:12030000/0012345678 SECRET_TRAIL\r\n",
        ":25:CUSTOMACCT88/NOT_CCY\r\n",
        ":28C:SECRET/ABC\r\n",
        ":61:SECRETD100,00NMSCBADREF\r\n-\r\n",
    );
    let mut masker = TraceMasker::new();
    let masked = String::from_utf8(mask_mt940_bytes(mt.as_bytes(), &mut masker)).unwrap();
    for s in [
        "DE89370400440532013000",
        "CUSTOMACCT99",
        "0012345678",
        "SECRET_TRAIL",
        "CUSTOMACCT88",
        "NOT_CCY",
        "SECRET",
        "ABC",
        "BADREF",
    ] {
        assert!(!masked.contains(s), "leaked {s}");
    }
    for exp in [
        ":25:DE00000000000000000001/EUR\r\n",
        ":25:ACCT_001/EUR\r\n",
        ":25:12030000/ACCT_002\r\n",
        ":25:ACCT_003\r\n",
        ":28C:00001/001\r\n",
        ":61:260101C10,00NMSCNONREF\r\n",
    ] {
        assert!(masked.contains(exp), "missing {exp} in:\n{masked}");
    }
}

#[test]
fn masks_hiupa_user_name_and_extensions() {
    let resp = wrap_inner(&[RawSegment::new(
        "HIUPA",
        5,
        4,
        vec![
            Element::text("secret_uid"),
            Element::text("19"),
            Element::text("0"),
            Element::text("Alice Secret Customer"),
            Element::text("BANK_CUSTOM_EXT_1"),
            Element::group(vec![
                Element::text("BANK_CUSTOM_EXT_2"),
                Element::text("BANK_CUSTOM_EXT_3"),
            ]),
        ],
    )]);

    let mut masker = TraceMasker::new();
    let masked = mask_fints_message(&resp, &mut masker).unwrap();
    let masked_str = String::from_utf8_lossy(&masked);
    for secret in [
        "secret_uid",
        "Alice Secret Customer",
        "BANK_CUSTOM_EXT_1",
        "BANK_CUSTOM_EXT_2",
        "BANK_CUSTOM_EXT_3",
    ] {
        assert!(!masked_str.contains(secret), "leaked {secret}");
    }

    let (_, inner) = unwrap_inner(&masked);
    assert_eq!(
        inner[0].element(0).and_then(Element::as_text),
        Some("USER_001")
    );
    assert_eq!(inner[0].element(1).and_then(Element::as_text), Some("19"));
    assert_eq!(inner[0].element(2).and_then(Element::as_text), Some("0"));
    assert_eq!(
        inner[0].element(3).and_then(Element::as_text),
        Some("NAME_001")
    );
    assert_eq!(
        inner[0].element(4).and_then(Element::as_text),
        Some("REDACTED")
    );
    assert_eq!(
        inner[0].element(5),
        Some(&Element::group(vec![
            Element::text("REDACTED"),
            Element::text("REDACTED"),
        ]))
    );
}

#[test]
fn masks_hitab_v4_and_v5_and_correlates_tan_medium_with_hktan() {
    // HITAB:4 (no Sicherheitsfunktion): name at [12], card at [2], KtvV3 acct at [5],
    // TAN list at [11], mobiles at [13]/[14], SMS IBAN at [15], SMS acct at [17].
    let hitab4 = RawSegment::new(
        "HITAB",
        57,
        4,
        vec![
            Element::text("0"),
            deg(&[
                "G",
                "1",
                "CARD_V4",
                "01",
                "02",
                "11223344",
                "EUR",
                "280",
                "10077777",
                "20240101",
                "20281231",
                "LIST_V4",
                "BestSign-Phone-1",
                "+49***1111",
                "+491701111111",
                "DE89370400440532013000",
                "COBADEFFXXX",
                "0532013000",
            ]),
            deg(&[
                "G",
                "1",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "BestSign-Phone-2",
            ]),
        ],
    );
    // HITAB:5 (Sicherheitsfunktion at [2]): all subsequent indices shift by +1.
    let hitab5 = RawSegment::new(
        "HITAB",
        58,
        5,
        vec![
            Element::text("0"),
            deg(&[
                "M",
                "1",
                "921",
                "CARD_V5",
                "01",
                "02",
                "55667788",
                "EUR",
                "280",
                "12030000",
                "20240101",
                "20281231",
                "LIST_V5",
                "iPhone-Push-V5",
                "+49***2222",
                "+491702222222",
                "DE44500105175407324931",
                "INGDDEFFXXX",
                "5407324931",
                "",
                "",
                "",
                "",
                "",
                "",
                "EXTRA_TRAILING_SECRET",
            ]),
        ],
    );
    let hktan = RawSegment::new(
        "HKTAN",
        5,
        7,
        vec![
            Element::text("4"),
            Element::text("HKIDN"),
            Element::Empty,
            Element::Empty,
            Element::Empty,
            Element::Empty,
            Element::Empty,
            Element::Empty,
            Element::Empty,
            Element::Empty,
            Element::text("BestSign-Phone-1"),
        ],
    );

    let mut masker = TraceMasker::new();
    let masked_resp = mask_fints_message(&wrap_inner(&[hitab4, hitab5]), &mut masker).unwrap();
    let masked_req = mask_fints_message(&wrap_inner(&[hktan]), &mut masker).unwrap();

    let resp_str = String::from_utf8_lossy(&masked_resp);
    for secret in [
        "CARD_V4",
        "11223344",
        "LIST_V4",
        "BestSign-Phone-1",
        "BestSign-Phone-2",
        "+49***1111",
        "+491701111111",
        "DE89370400440532013000",
        "0532013000",
        "CARD_V5",
        "55667788",
        "LIST_V5",
        "iPhone-Push-V5",
        "+49***2222",
        "+491702222222",
        "DE44500105175407324931",
        "5407324931",
        "EXTRA_TRAILING_SECRET",
    ] {
        assert!(!resp_str.contains(secret), "leaked {secret}");
    }

    let (_, ri) = unwrap_inner(&masked_resp);
    let (_, qi) = unwrap_inner(&masked_req);

    // Decoded masked HITAB:4 preserves both media with TAN_MEDIUM_* names matching HKTAN.
    let decoded4 = crate::segments::tan::decode_hitab(&ri[0]).unwrap();
    assert_eq!(decoded4.media.len(), 2);
    assert_eq!(decoded4.media[0].name, "TAN_MEDIUM_001");
    assert_eq!(
        decoded4.media[0].mobile_masked.as_deref(),
        Some("+49***0000")
    );
    assert_eq!(decoded4.media[1].name, "TAN_MEDIUM_002");
    assert_eq!(
        qi[0].element(10).and_then(Element::as_text),
        Some("TAN_MEDIUM_001")
    );

    // Decoded masked HITAB:5 preserves security function and masked TAN medium name.
    let decoded5 = crate::segments::tan::decode_hitab(&ri[1]).unwrap();
    assert_eq!(decoded5.media.len(), 1);
    assert_eq!(decoded5.media[0].name, "TAN_MEDIUM_003");
    assert_eq!(
        decoded5.media[0]
            .security_function
            .as_ref()
            .map(SecurityFunction::as_str),
        Some("921")
    );
    assert_eq!(
        decoded5.media[0].mobile_masked.as_deref(),
        Some("+49***0000")
    );
}

#[test]
fn masked_trace_default_json_base64_errors_and_zero_account_normalization() {
    let def = MaskedTrace::default();
    assert_eq!(def, MaskedTrace::new());
    assert_eq!(def.format, TRACE_FORMAT);
    assert!(def.exchanges.is_empty());

    // Invalid JSON and unsupported format tag
    assert!(matches!(
        MaskedTrace::from_json("{not valid json"),
        Err(FinTSError::StateFormat(ref m)) if m.contains("parse MaskedTrace JSON")
    ));
    assert!(matches!(
        MaskedTrace::from_json(r#"{"format":"rs-fints-trace/99","exchanges":[]}"#),
        Err(FinTSError::StateFormat(ref m)) if m.contains("unsupported MaskedTrace format")
    ));

    // Invalid base64 in request_bytes / response_bytes
    let bad_ex = MaskedExchange {
        request_segments: vec![],
        response_segments: vec![],
        request_b64: "!!!not-base64!!!".into(),
        response_b64: "!!!not-base64!!!".into(),
    };
    assert!(matches!(
        bad_ex.request_bytes(),
        Err(FinTSError::StateFormat(ref m)) if m.contains("invalid request_b64")
    ));
    assert!(matches!(
        bad_ex.response_bytes(),
        Err(FinTSError::StateFormat(ref m)) if m.contains("invalid response_b64")
    ));

    // All-zero account numbers normalize to "0", distinct from empty string
    let mut masker = TraceMasker::new();
    let zero_a = masker.mask_account_number("0000");
    let zero_b = masker.mask_account_number("0");
    assert_eq!(zero_a, "ACCT_001");
    assert_eq!(zero_a, zero_b);
    assert_eq!(masker.mask_account_number(""), "ACCT_002");
}

#[test]
fn masks_v6_ktv_segments_hicaz_group_hikaz_mt942_hitab_edges_and_hnsha_binary() {
    let xml1 = br#"<?xml version="1.0" encoding="UTF-8"?><Document><Rpt><Ntry><Amt Ccy="EUR">11.11</Amt><NtryDtls><TxDtls><RltdPties><Cdtr><Pty><Nm>AliceOne</Nm></Pty></Cdtr></RltdPties></TxDtls></NtryDtls></Ntry></Rpt></Document>"#.to_vec();
    let xml2 = br#"<?xml version="1.0" encoding="UTF-8"?><Document><Rpt><Ntry><Amt Ccy="EUR">22.22</Amt><NtryDtls><TxDtls><RltdPties><Cdtr><Pty><Nm>BobTwo</Nm></Pty></Cdtr></RltdPties></TxDtls></NtryDtls></Ntry></Rpt></Document>"#.to_vec();
    let mt940 = b":20:REF1\r\n:25:12030000/0012345678\r\n:60F:C260301EUR500,00\r\n-\r\n".to_vec();
    let mt942 = b":20:PENDREF\r\n:25:12030000/0012345678\r\n:61:260314C75,00NMSCSECRET//BK942\r\n:86:Private pending text\r\n-\r\n".to_vec();

    let msg = wrap_inner(&[
        // HNSHA with binary signature (DE 3) and another with Empty DE 3
        RawSegment::new(
            "HNSHA",
            2,
            2,
            vec![
                Element::text("12345"),
                Element::Empty,
                Element::binary(b"SECRET_BIN_PIN".to_vec()),
            ],
        ),
        RawSegment::new(
            "HNSHA",
            3,
            2,
            vec![Element::text("12345"), Element::Empty, Element::Empty],
        ),
        // HKSAL:6, HKKAZ:6, HISAL:6 (version <= 6 -> KTV masking)
        RawSegment::new(
            "HKSAL",
            4,
            6,
            vec![deg(&["0012345678", "00", "280", "12030000"])],
        ),
        RawSegment::new(
            "HKKAZ",
            5,
            6,
            vec![
                deg(&["0012345678", "00", "280", "12030000"]),
                Element::text("N"),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::text("TD_V6_SECRET"),
            ],
        ),
        RawSegment::new(
            "HISAL",
            6,
            6,
            vec![
                deg(&["0012345678", "00", "280", "12030000"]),
                Element::text("Secret Giro"),
                Element::text("EUR"),
                deg(&["C", "9999,99", "EUR", "20260315"]),
                deg(&["D", "88,88", "EUR", "20260315"]),
                deg(&["5000,00", "EUR"]),
                deg(&["14911,11", "EUR"]),
            ],
        ),
        // HICAZ with Element::Group containing multiple binaries + empty binary + non-binary
        RawSegment::new(
            "HICAZ",
            7,
            1,
            vec![
                deg(&["DE89370400440532013000"]),
                Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"),
                Element::group(vec![
                    Element::binary(xml1),
                    Element::binary(Vec::new()),
                    Element::Empty,
                    Element::binary(xml2.clone()),
                ]),
                Element::binary(xml2),
            ],
        ),
        // HIKAZ with booked MT940 (DE 1) and pending MT942 (DE 2)
        RawSegment::new(
            "HIKAZ",
            8,
            7,
            vec![Element::binary(mt940), Element::binary(mt942)],
        ),
        // HITAB unsupported versions (v3 and v6) -> full redaction
        RawSegment::new(
            "HITAB",
            9,
            3,
            vec![Element::text("0"), Element::text("SECRET_HITAB_V3")],
        ),
        RawSegment::new(
            "HITAB",
            10,
            6,
            vec![Element::text("0"), deg(&["SECRET_HITAB_V6", "EXTRA_V6"])],
        ),
        // HITAB:5 edge cases: non-group entry, invalid sf text, non-text sf, non-IBAN SMS acct
        RawSegment::new(
            "HITAB",
            11,
            5,
            vec![
                Element::text("0"),
                Element::text("NON_GROUP_ENTRY_SECRET"),
                Element::group(vec![
                    Element::text("M"),
                    Element::text("1"),
                    Element::text("NOT_A_SF"),
                    Element::text("CARD_BADSF"),
                    Element::Empty,
                    Element::Empty,
                    Element::text("0012345678"),
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::Empty,
                    Element::text("Phone-BadSf"),
                    Element::Empty,
                    Element::Empty,
                    Element::text("0099887766"),
                ]),
                Element::group(vec![
                    Element::text("M"),
                    Element::text("1"),
                    Element::binary(b"BIN_SF_SECRET".to_vec()),
                ]),
            ],
        ),
    ]);

    let mut masker = TraceMasker::new();
    let masked = mask_fints_message(&msg, &mut masker).unwrap();
    let s = String::from_utf8_lossy(&masked);
    for secret in [
        "SECRET_BIN_PIN",
        "0012345678",
        "TD_V6_SECRET",
        "Secret Giro",
        "9999,99",
        "AliceOne",
        "BobTwo",
        "PENDREF",
        "BK942",
        "Private pending text",
        "SECRET_HITAB_V3",
        "SECRET_HITAB_V6",
        "NON_GROUP_ENTRY_SECRET",
        "NOT_A_SF",
        "CARD_BADSF",
        "Phone-BadSf",
        "0099887766",
        "BIN_SF_SECRET",
    ] {
        assert!(!s.contains(secret), "leaked {secret}");
    }

    let (_, inner) = unwrap_inner(&masked);
    // HNSHA binary -> "****", empty trailing DE 3 stays absent after serialization
    assert_eq!(inner[0].element(2), Some(&Element::text("****")));
    assert_eq!(inner[1].element(2), None);
    // HKSAL:6, HKKAZ:6, HISAL:6 share ACCT_001
    assert_eq!(
        inner[2]
            .element(0)
            .and_then(Element::as_group)
            .and_then(|g| g.first())
            .and_then(Element::as_text),
        Some("ACCT_001")
    );
    assert_eq!(
        inner[3]
            .element(0)
            .and_then(Element::as_group)
            .and_then(|g| g.first())
            .and_then(Element::as_text),
        Some("ACCT_001")
    );
    assert_eq!(
        inner[3].element(5).and_then(Element::as_text),
        Some("TD_001")
    );
    assert_eq!(
        inner[4]
            .element(0)
            .and_then(Element::as_group)
            .and_then(|g| g.first())
            .and_then(Element::as_text),
        Some("ACCT_001")
    );
    // HICAZ group preserved count and masked both XMLs + pending XML
    let hicaz_group = inner[5].element(2).and_then(Element::as_group).unwrap();
    assert_eq!(hicaz_group.len(), 4);
    assert!(String::from_utf8_lossy(hicaz_group[0].as_binary().unwrap()).contains("NAME_001"));
    assert_eq!(hicaz_group[1], Element::binary(Vec::new()));
    assert_eq!(hicaz_group[2], Element::Empty);
    assert!(String::from_utf8_lossy(hicaz_group[3].as_binary().unwrap()).contains("NAME_002"));
    // HIKAZ pending MT942 masked
    let mt942_masked =
        String::from_utf8_lossy(inner[6].element(1).and_then(Element::as_binary).unwrap());
    assert!(mt942_masked.contains(":86:REDACTED"));
    // HITAB v3 & v6 fully redacted
    assert_eq!(inner[7].element(0), Some(&Element::text("REDACTED")));
    assert_eq!(inner[7].element(1), Some(&Element::text("REDACTED")));
    assert_eq!(inner[8].element(1), Some(&deg(&["REDACTED", "REDACTED"])));
    // HITAB:5 edge cases
    assert_eq!(inner[9].element(1), Some(&Element::text("REDACTED")));
    let entry_badsf = inner[9].element(2).and_then(Element::as_group).unwrap();
    assert_eq!(entry_badsf[2], Element::text("REDACTED"));
    assert_eq!(entry_badsf[6], Element::text("ACCT_001"));
    assert_eq!(entry_badsf[16], Element::text("ACCT_002"));
    let entry_binsf = inner[9].element(3).and_then(Element::as_group).unwrap();
    assert_eq!(entry_binsf[2], Element::binary(b"REDACTED".to_vec()));
}

#[test]
fn masks_order_hash_hhduc_return_code_and_hiupd_order_deg_via_fints_message() {
    let msg = wrap_inner(&[
        // 1. HKTAN DE 4 text order hash
        RawSegment::new(
            "HKTAN",
            2,
            7,
            vec![
                Element::text("4"),
                Element::text("HKSAL"),
                Element::Empty,
                Element::text("SECRET_TEXT_HASH"),
            ],
        ),
        // 2. HITAN DE 2 group order hash + DE 5 empty binary HHDUC
        RawSegment::new(
            "HITAN",
            3,
            7,
            vec![
                Element::text("4"),
                deg(&["SECRET_GRP_HASH", "EXTRA_HASH"]),
                Element::text("REF_1"),
                Element::text("nochallenge"),
                Element::binary(Vec::new()),
            ],
        ),
        // 3. HITAN DE 5 text matrix-image HHDUC
        RawSegment::new(
            "HITAN",
            4,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text("REF_2"),
                Element::text("nochallenge"),
                Element::text("\u{0000}\u{0009}image/png\u{0000}\u{0004}DATA"),
            ],
        ),
        // 4. HITAN DE 5 text opaque HHDUC
        RawSegment::new(
            "HITAN",
            5,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text("REF_3"),
                Element::text("nochallenge"),
                Element::text("opaque\u{0001}data"),
            ],
        ),
        // 5. HITAN DE 5 group HHDUC
        RawSegment::new(
            "HITAN",
            6,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text("REF_4"),
                Element::text("nochallenge"),
                deg(&["SECRET_HHDUC", "PART2"]),
            ],
        ),
        // 6. HITAN DE 5 opaque binary HHDUC + empty DE 5 (followed by DE 7 tan medium)
        RawSegment::new(
            "HITAN",
            7,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text("REF_5"),
                Element::text("nochallenge"),
                Element::binary(b"\xFF\xFE\xFD\xFC".to_vec()),
            ],
        ),
        RawSegment::new(
            "HITAN",
            8,
            7,
            vec![
                Element::text("4"),
                Element::Empty,
                Element::text("REF_6"),
                Element::text("nochallenge"),
                Element::Empty,
                Element::Empty,
                Element::text("MyPhone"),
            ],
        ),
        // 7. HIRMG / HIRMS malformed DEGs: non-group, and binary/empty params for 3040/3072/3920/9941
        RawSegment::new(
            "HIRMG",
            9,
            2,
            vec![
                Element::text("SECRET_NON_GROUP"),
                Element::group(vec![
                    Element::text("3040"),
                    Element::Empty,
                    Element::text("Notice"),
                    Element::binary(b"SECRET_TD_BIN".to_vec()),
                ]),
                Element::group(vec![
                    Element::text("3072"),
                    Element::Empty,
                    Element::text("Notice"),
                    Element::binary(b"SECRET_UID_BIN".to_vec()),
                    Element::Empty,
                    Element::text("EXTRA_3072"),
                ]),
                Element::group(vec![
                    Element::text("3920"),
                    Element::Empty,
                    Element::text("Notice"),
                    Element::binary(b"SECRET_SF_BIN".to_vec()),
                    Element::Empty,
                    Element::text("BAD_SF"),
                ]),
                Element::group(vec![
                    Element::text("9941"),
                    Element::Empty,
                    Element::text("Notice"),
                    Element::binary(b"SECRET_ATT_BIN".to_vec()),
                    Element::Empty,
                    Element::text("not-a-u32"),
                ]),
            ],
        ),
        // 8. HIUPA covering mask_text_or_redact non-text binary and Empty branches
        RawSegment::new(
            "HIUPA",
            10,
            4,
            vec![
                Element::binary(b"SECRET_FIELD".to_vec()),
                Element::text("1"),
                Element::text("0"),
                Element::Empty,
                Element::text("TRAILER"),
            ],
        ),
        // 9. HIUPD covering is_allowed_order_deg branches on DE 10+ (index 9+)
        RawSegment::new(
            "HIUPD",
            11,
            6,
            vec![
                deg(&["0012345678", "00", "280", "12030000"]),
                Element::text("DE89370400440532013000"),
                Element::text("alice"),
                Element::text("1"),
                Element::text("EUR"),
                Element::text("Owner1"),
                Element::text("Owner2"),
                Element::text("Giro"),
                Element::text("5000,00"),
                // DE 10.. allowed-order DEGs:
                Element::group(vec![Element::Empty, Element::text("1")]), // [9] missing code
                Element::group(vec![Element::binary(b"HKSAL".to_vec()), Element::text("1")]), // [10] binary code
                deg(&["A", "1"]),       // [11] too short
                deg(&["TOOLONG", "1"]), // [12] too long
                deg(&["hksal", "1"]),   // [13] lowercase
                Element::group(vec![
                    Element::text("HKSAL"),
                    Element::Empty,
                    Element::text("5000,00"),
                ]), // [14] valid empty sig + limit truncated away
                deg(&["HKKAZ", "1", "9999,00"]), // [15] valid numeric + limit
                deg(&["HKSAL", "X"]),   // [16] non-numeric sig
                Element::group(vec![Element::text("HKSAL"), Element::binary(b"1".to_vec())]), // [17] binary sig
                deg(&["HISAL", "1"]), // [18] trailing valid sentinel
            ],
        ),
    ]);

    let mut masker = TraceMasker::new();
    let masked = mask_fints_message(&msg, &mut masker).unwrap();
    let s = String::from_utf8_lossy(&masked);
    for secret in [
        "SECRET_TEXT_HASH",
        "SECRET_GRP_HASH",
        "EXTRA_HASH",
        "SECRET_HHDUC",
        "SECRET_NON_GROUP",
        "SECRET_TD_BIN",
        "SECRET_UID_BIN",
        "EXTRA_3072",
        "SECRET_SF_BIN",
        "BAD_SF",
        "SECRET_ATT_BIN",
        "not-a-u32",
        "SECRET_FIELD",
        "5000,00",
        "9999,00",
        "TOOLONG",
        "hksal",
    ] {
        assert!(!s.contains(secret), "leaked {secret}");
    }

    let (_, inner) = unwrap_inner(&masked);

    // 1. HKTAN text order hash
    assert_eq!(inner[0].element(3), Some(&Element::text("HASH_001")));
    // 2. HITAN group order hash + empty binary HHDUC
    assert_eq!(inner[1].element(1), Some(&deg(&["REDACTED", "REDACTED"])));
    assert_eq!(inner[1].element(4), Some(&Element::binary(Vec::new())));
    // 3. HITAN text matrix-image HHDUC
    let img_bytes = inner[2].element(4).and_then(Element::as_binary).unwrap();
    assert_eq!(
        decode_hhduc(img_bytes),
        Some(TanMedia::Image {
            mime_type: "image/png".into(),
            data: b"REDACTED_IMAGE".to_vec(),
        })
    );
    // 4. HITAN text opaque HHDUC
    assert_eq!(inner[3].element(4), Some(&Element::binary(vec![0x00; 4])));
    // 5. HITAN group HHDUC
    assert_eq!(inner[4].element(4), Some(&deg(&["REDACTED", "REDACTED"])));
    // 6. HITAN opaque binary HHDUC + empty DE 5
    assert_eq!(inner[5].element(4), Some(&Element::binary(vec![0x00; 4])));
    assert_eq!(inner[6].element(4), Some(&Element::Empty));
    // 7. HIRMG malformed DEGs
    assert_eq!(inner[7].element(0), Some(&Element::text("REDACTED")));
    assert_eq!(
        inner[7].element(1).and_then(Element::as_group).unwrap()[3],
        Element::binary(b"REDACTED".to_vec())
    );
    let rc_3072 = inner[7].element(2).and_then(Element::as_group).unwrap();
    assert_eq!(rc_3072[3], Element::binary(b"REDACTED".to_vec()));
    assert_eq!(rc_3072[4], Element::Empty);
    assert_eq!(rc_3072[5], Element::text("REDACTED"));
    let rc_3920 = inner[7].element(3).and_then(Element::as_group).unwrap();
    assert_eq!(rc_3920[3], Element::binary(b"REDACTED".to_vec()));
    assert_eq!(rc_3920[4], Element::Empty);
    assert_eq!(rc_3920[5], Element::text("REDACTED"));
    let rc_9941 = inner[7].element(4).and_then(Element::as_group).unwrap();
    assert_eq!(rc_9941[3], Element::binary(b"REDACTED".to_vec()));
    assert_eq!(rc_9941[4], Element::Empty);
    assert_eq!(rc_9941[5], Element::text("REDACTED"));
    // 8. HIUPA mask_text_or_redact
    assert_eq!(
        inner[8].element(0),
        Some(&Element::binary(b"REDACTED".to_vec()))
    );
    assert_eq!(inner[8].element(3), Some(&Element::Empty));
    // 9. HIUPD allowed-order DEG filtering & truncation
    let hiupd = &inner[9];
    for rejected_idx in [9, 10, 11, 12, 13, 16, 17] {
        assert_eq!(
            hiupd.element(rejected_idx),
            Some(&Element::Empty),
            "HIUPD element[{rejected_idx}] should be stripped"
        );
    }
    assert_eq!(hiupd.element(14), Some(&Element::text("HKSAL")));
    assert_eq!(hiupd.element(15), Some(&deg(&["HKKAZ", "1"])));
    assert_eq!(hiupd.element(18), Some(&deg(&["HISAL", "1"])));
}

#[test]
fn masks_camt052_prefixed_tags_booleans_entities_standalone_decl_and_malformed_xml() {
    let xml = concat!(
        r#"<?xml version="1.0" encoding="ISO-8859-1" standalone="yes"?>"#,
        r#"<ns:Document xmlns:ns="urn:iso:std:iso:20022:tech:xsd:camt.052.001.08">"#,
        r#"<ns:BkToCstmrAcctRpt><ns:Rpt><ns:Ntry>"#,
        r#"<ns:Amt Ccy="EUR">99.95</ns:Amt>"#,
        r#"<ns:CdtDbtInd><![CDATA[CRDT]]></ns:CdtDbtInd>"#,
        r#"<ns:RvslInd>1</ns:RvslInd>"#,
        r#"<ns:NtryDtls><ns:TxDtls>"#,
        r#"<ns:RltdPties><ns:Dbtr><ns:Pty><ns:Nm>Alice &amp; Bob</ns:Nm></ns:Pty></ns:Dbtr></ns:RltdPties>"#,
        r#"<ns:RmtInf><ns:Ustrd>Invoice &amp; Receipt</ns:Ustrd></ns:RmtInf>"#,
        r#"</ns:TxDtls></ns:NtryDtls>"#,
        r#"</ns:Ntry>"#,
        r#"<ns:Ntry><ns:Amt Ccy="EUR">12.00</ns:Amt><ns:RvslInd>0</ns:RvslInd></ns:Ntry>"#,
        r#"</ns:Rpt></ns:BkToCstmrAcctRpt></ns:Document>"#,
    );

    let wrap_hicaz = |payload: &[u8]| {
        wrap_inner(&[RawSegment::new(
            "HICAZ",
            2,
            1,
            vec![
                deg(&["DE89370400440532013000"]),
                Element::text("urn:iso:std:iso:20022:tech:xsd:camt.052.001.08"),
                Element::binary(payload.to_vec()),
            ],
        )])
    };

    let mut masker = TraceMasker::new();
    let masked_msg = mask_fints_message(&wrap_hicaz(xml.as_bytes()), &mut masker).unwrap();
    let (_, inner) = unwrap_inner(&masked_msg);
    let masked_xml = inner[0].element(2).and_then(Element::as_binary).unwrap();
    let s = std::str::from_utf8(masked_xml).unwrap();
    assert!(s.contains(r#"encoding="UTF-8" standalone="yes""#));
    assert!(s.contains("<ns:RvslInd>1</ns:RvslInd>"));
    assert!(s.contains("<ns:RvslInd>0</ns:RvslInd>"));
    assert!(s.contains("<ns:CdtDbtInd><![CDATA[CRDT]]></ns:CdtDbtInd>"));
    assert!(s.contains("<ns:Amt Ccy=\"EUR\">10.00</ns:Amt>"));
    assert!(!s.contains("Alice"));
    assert!(!s.contains("Bob"));
    assert!(!s.contains("Invoice"));
    assert!(!s.contains("Receipt"));

    // Malformed XML -> FinTSError::Parse
    let bad_xml = br#"<?xml version="1.0" encoding="UTF-8"?><Document><Ntry></Document>"#;
    assert!(matches!(
        mask_fints_message(&wrap_hicaz(bad_xml), &mut masker),
        Err(FinTSError::Parse(_))
    ));
    let bad_attr = br#"<Document bad="unclosed>"#;
    assert!(matches!(
        mask_fints_message(&wrap_hicaz(bad_attr), &mut masker),
        Err(FinTSError::Parse(_))
    ));
}

#[test]
fn masks_mt940_unknown_tags_continuations_tag25_balance_tag61_and_tag86_fallbacks() {
    let mt = concat!(
        "LEADING_FRAGMENT_SECRET\r\n",
        ":25:12030000/0012345678 EUR\r\n",
        ":25:DE89370400440532013000\r\n",
        ":25:0098765432\r\n",
        ":60F:SHORT\r\n",
        ":61:2603140314RCR123,45NMSCCUST1//BANKREF1\r\n",
        "CONTINUATION_61_SECRET\r\n",
        ":61:260314RDE50,00NTRFNONREF\r\n",
        ":61:2603140314X50,00NMSC\r\n",
        ":61:260314C50,00!@#$CUST\r\n",
        ":61:SHORT\r\n",
        ":86:166?00LASTSCHRIFT?20SECRET_LINE1\r\n",
        "CONTINUATION_86_SECRET\r\n",
        ":86:Unstructured private memo\r\n",
        ":99:CUSTOM_TAG_SECRET\r\n",
        "CONTINUATION_99_SECRET\r\n",
        "-}\r\n",
    );

    let msg = wrap_inner(&[RawSegment::new(
        "HIKAZ",
        2,
        7,
        vec![Element::binary(mt.as_bytes().to_vec())],
    )]);

    let mut masker = TraceMasker::new();
    let masked_msg = mask_fints_message(&msg, &mut masker).unwrap();
    let (_, inner) = unwrap_inner(&masked_msg);
    let masked = std::str::from_utf8(inner[0].element(0).and_then(Element::as_binary).unwrap())
        .unwrap()
        .to_owned();

    for secret in [
        "LEADING_FRAGMENT_SECRET",
        "0012345678",
        "DE89370400440532013000",
        "0098765432",
        "123,45",
        "CUST1",
        "BANKREF1",
        "CONTINUATION_61_SECRET",
        "SECRET_LINE1",
        "CONTINUATION_86_SECRET",
        "Unstructured private memo",
        "CUSTOM_TAG_SECRET",
        "CONTINUATION_99_SECRET",
    ] {
        assert!(!masked.contains(secret), "leaked {secret}");
    }

    for expected in [
        ":25:12030000/ACCT_001 EUR\r\n",
        ":25:DE00000000000000000001\r\n",
        ":25:ACCT_002\r\n",
        ":60F:C260101EUR0,00\r\n",
        ":61:2603140314RCR10,00NMSCNONREF//REF_001\r\n",
        ":61:260314RDE10,00NTRFNONREF\r\n",
        ":61:260101C10,00NMSCNONREF\r\n",
        ":61:260314C10,00NMSCNONREF\r\n",
        ":86:166?00MASKED?20REDACTED?32COUNTERPARTY\r\n",
        ":86:REDACTED\r\n",
        ":99:MASKED\r\n",
        "-}\r\n",
    ] {
        assert!(
            masked.contains(expected),
            "missing {expected} in:\n{masked}"
        );
    }
}

struct ConstantTransport(Vec<u8>);

impl Transport for ConstantTransport {
    fn exchange<'a>(
        &'a self,
        _url: &'a str,
        _fints_message: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>> {
        let resp = self.0.clone();
        Box::pin(async move { Ok(resp) })
    }
}

#[tokio::test]
async fn covers_recording_and_replay_transport_debug_and_error_guards() {
    let valid_req = wrap_inner(&[RawSegment::new(
        "HKSAL",
        3,
        7,
        vec![deg(&["DE89370400440532013000"])],
    )]);
    let valid_resp = wrap_inner(&[RawSegment::new(
        "HIRMG",
        2,
        2,
        vec![deg(&["0010", "", "OK"])],
    )]);
    let bad_wire = b"HNHBK:1:3+@99999@truncated".to_vec();

    // 1. RecordingTransport Debug & error when outgoing message cannot be masked
    let rec_ok = RecordingTransport::new(Arc::new(ConstantTransport(valid_resp.clone())));
    let rec_dbg = format!("{rec_ok:?}");
    assert!(rec_dbg.contains("RecordingTransport"));
    assert!(rec_dbg.contains("recorded_exchanges: 0"));

    let err = rec_ok
        .exchange("https://example.invalid/fints", &bad_wire)
        .await
        .unwrap_err();
    assert!(
        err.message
            .contains("failed to mask outgoing FinTS message")
    );
    assert!(rec_ok.trace().exchanges.is_empty());

    // 2. RecordingTransport error when incoming response cannot be masked
    let rec_bad_resp = RecordingTransport::new(Arc::new(ConstantTransport(bad_wire.clone())));
    let err = rec_bad_resp
        .exchange("https://example.invalid/fints", &valid_req)
        .await
        .unwrap_err();
    assert!(
        err.message
            .contains("failed to mask incoming FinTS message")
    );
    assert!(rec_bad_resp.trace().exchanges.is_empty());

    // 3. ReplayTransport Debug & invalid outgoing wire bytes
    let empty_replay = ReplayTransport::new(MaskedTrace::new()).unwrap();
    let rep_dbg = format!("{empty_replay:?}");
    assert!(rep_dbg.contains("ReplayTransport"));
    assert!(rep_dbg.contains("remaining: 0"));

    let err = empty_replay
        .exchange("https://example.invalid/fints", &bad_wire)
        .await
        .unwrap_err();
    assert!(
        err.message
            .contains("failed to parse outgoing FinTS message")
    );

    // 4. ReplayTransport invalid recorded request_b64
    let replay_bad_req_b64 = ReplayTransport::new(MaskedTrace {
        format: TRACE_FORMAT.to_owned(),
        exchanges: vec![MaskedExchange {
            request_segments: vec!["HKSAL".into()],
            response_segments: vec![],
            request_b64: "!!!bad-b64!!!".into(),
            response_b64: STANDARD.encode(&valid_resp),
        }],
    })
    .unwrap();
    let err = replay_bad_req_b64
        .exchange("https://example.invalid/fints", &valid_req)
        .await
        .unwrap_err();
    assert_eq!(err.kind, TransportErrorKind::Base64Decode);
    assert!(err.message.contains("recorded request_b64"));

    // 5. ReplayTransport unparseable recorded request_b64
    let replay_unparseable_req = ReplayTransport::new(MaskedTrace {
        format: TRACE_FORMAT.to_owned(),
        exchanges: vec![MaskedExchange {
            request_segments: vec!["HKSAL".into()],
            response_segments: vec![],
            request_b64: STANDARD.encode(&bad_wire),
            response_b64: STANDARD.encode(&valid_resp),
        }],
    })
    .unwrap();
    let err = replay_unparseable_req
        .exchange("https://example.invalid/fints", &valid_req)
        .await
        .unwrap_err();
    assert!(err.message.contains("failed to parse recorded request_b64"));

    // 6. ReplayTransport invalid recorded response_b64
    let replay_bad_resp_b64 = ReplayTransport::new(MaskedTrace {
        format: TRACE_FORMAT.to_owned(),
        exchanges: vec![MaskedExchange {
            request_segments: vec!["HKSAL".into()],
            response_segments: vec![],
            request_b64: STANDARD.encode(&valid_req),
            response_b64: "!!!bad-resp-b64!!!".into(),
        }],
    })
    .unwrap();
    let err = replay_bad_resp_b64
        .exchange("https://example.invalid/fints", &valid_req)
        .await
        .unwrap_err();
    assert_eq!(err.kind, TransportErrorKind::Base64Decode);
    assert!(err.message.contains("recorded response_b64"));

    // 7. ReplayTransport request signature segment count mismatch & segment code mismatch
    let two_seg_req = wrap_inner(&[
        RawSegment::new("HKSAL", 3, 7, vec![deg(&["DE89370400440532013000"])]),
        RawSegment::new("HKTAN", 4, 7, vec![Element::text("4")]),
    ]);
    let replay_count_mismatch = ReplayTransport::new(MaskedTrace {
        format: TRACE_FORMAT.to_owned(),
        exchanges: vec![MaskedExchange {
            request_segments: vec!["HKSAL".into()],
            response_segments: vec![],
            request_b64: STANDARD.encode(&two_seg_req),
            response_b64: STANDARD.encode(&valid_resp),
        }],
    })
    .unwrap();
    let err = replay_count_mismatch
        .exchange("https://example.invalid/fints", &valid_req)
        .await
        .unwrap_err();
    assert!(err.message.contains("request segment count mismatch"));

    let other_code_req = wrap_inner(&[RawSegment::new("HKSPA", 3, 3, vec![])]);
    let replay_code_mismatch = ReplayTransport::new(MaskedTrace {
        format: TRACE_FORMAT.to_owned(),
        exchanges: vec![MaskedExchange {
            request_segments: vec!["HKSAL".into()],
            response_segments: vec![],
            request_b64: STANDARD.encode(&other_code_req),
            response_b64: STANDARD.encode(&valid_resp),
        }],
    })
    .unwrap();
    let err = replay_code_mismatch
        .exchange("https://example.invalid/fints", &valid_req)
        .await
        .unwrap_err();
    assert!(err.message.contains("code mismatch"));
}
