//! FinTS 3.0 SEPA account discovery (`HKSPA`/`HISPA`) and statement segment codecs
//! (`HKCAZ:1`/`HICAZ:1`, `HKKAZ:5–7`/`HIKAZ:5–7`).

use jiff::civil::Date;
use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, Result};
use crate::segments::{
    CodecError, deg_components, format_kti, format_ktv, opt_str, parse_jn, req_str,
};
use crate::types::{Account, Bic, Blz, DateRange, Iban};
use crate::wire::{Element, RawSegment};

/// Single SEPA account connection entry decoded from `HISPA:1–3`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SepaAccount {
    /// Whether this account is SEPA-usable (`J`/`N`).
    pub sepa_usable: bool,
    /// Account IBAN, if provided.
    pub iban: Option<Iban>,
    /// Account BIC, if provided.
    pub bic: Option<Bic>,
    /// National account number, if provided.
    pub account_number: Option<String>,
    /// Subaccount discriminator (`Unterkontomerkmal`), if provided.
    pub subaccount: Option<String>,
    /// German Bankleitzahl, if provided.
    pub blz: Option<Blz>,
}

/// Encode `HKSPA:1`, `HKSPA:2`, or `HKSPA:3` (SEPA-Kontoverbindung anfordern, no DEs).
pub fn encode_hkspa(version: u16) -> Result<RawSegment> {
    if !matches!(version, 1..=3) {
        return Err(CodecError::UnsupportedVersion {
            segment: "HKSPA".into(),
            version,
        }
        .into());
    }
    Ok(RawSegment::new("HKSPA", 0, version, Vec::new()))
}

/// Decode `HISPA:1`, `HISPA:2`, or `HISPA:3` repeating SEPA account DEGs.
pub fn decode_hispa(seg: &RawSegment) -> Result<Vec<SepaAccount>> {
    if seg.code != "HISPA" {
        return Err(CodecError::UnexpectedSegment {
            expected: "HISPA",
            found: seg.code.clone(),
        }
        .into());
    }
    if !matches!(seg.version, 1..=3) {
        return Err(CodecError::UnsupportedVersion {
            segment: seg.code.clone(),
            version: seg.version,
        }
        .into());
    }

    let mut accounts = Vec::new();
    for elem in &seg.elements {
        let comps = deg_components(elem);
        if comps.is_empty() {
            continue;
        }

        let raw_flag = req_str(comps, 0, "HISPA", "sepa_usable")?;
        let sepa_usable = parse_jn(raw_flag, "HISPA", "sepa_usable")?;

        let iban = match opt_str(comps, 1) {
            None => None,
            Some(raw) => Some(Iban::new(raw).map_err(|_| CodecError::InvalidField {
                segment: "HISPA".into(),
                field: "iban",
                value: raw.to_owned(),
            })?),
        };

        let bic = match opt_str(comps, 2) {
            None => None,
            Some(raw) => Some(Bic::new(raw).map_err(|_| CodecError::InvalidField {
                segment: "HISPA".into(),
                field: "bic",
                value: raw.to_owned(),
            })?),
        };

        let account_number = opt_str(comps, 3).map(str::to_owned);
        let subaccount = opt_str(comps, 4).map(str::to_owned);
        let blz = match opt_str(comps, 6) {
            None => None,
            Some(raw) => Some(Blz::new(raw).map_err(|_| CodecError::InvalidField {
                segment: "HISPA".into(),
                field: "blz",
                value: raw.to_owned(),
            })?),
        };

        accounts.push(SepaAccount {
            sepa_usable,
            iban,
            bic,
            account_number,
            subaccount,
            blz,
        });
    }

    Ok(accounts)
}

/// Encode `HKCAZ:1` (Kontoumsätze/Zeitraum camt anfordern).
///
/// DE 1 = `KTI`, DE 2 = exact bank CAMT URN echoed from `HICAZS` (wire serializer escapes
/// `:` as `?:` automatically), DE 3 = `"N"`, DE 4 = optional `from_date` (`YYYYMMDD`),
/// DE 5 = optional `to_date` (`YYYYMMDD`), DE 6 = optional `max_entries`, DE 7 = optional `touchdown`.
pub fn encode_hkcaz(
    account: &Account,
    include_national_in_kti: bool,
    camt_descriptor: &str,
    range: DateRange,
    max_entries: Option<u32>,
    touchdown: Option<&str>,
) -> Result<RawSegment> {
    let iban = account
        .iban
        .as_ref()
        .ok_or_else(|| FinTSError::Addressing("HKCAZ:1 requires an account IBAN (KTI)".into()))?;

    let kti = format_kti(
        Some(iban),
        account.bic.as_ref(),
        account.blz.as_ref(),
        account.account_number.as_deref(),
        account.subaccount.as_deref(),
        include_national_in_kti,
    );

    Ok(RawSegment::new(
        "HKCAZ",
        0,
        1,
        vec![
            kti,
            Element::text(camt_descriptor),
            Element::text("N"),
            opt_date_elem(range.from()),
            opt_date_elem(range.to()),
            max_entries.map_or(Element::Empty, |n| Element::text(n.to_string())),
            touchdown
                .filter(|t| !t.is_empty())
                .map_or(Element::Empty, Element::text),
        ],
    ))
}

/// Decoded `HICAZ:1` response containing booked and optional pending CAMT XML documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HicazResponse {
    /// CAMT descriptor echoed by the bank (DE 2).
    pub camt_descriptor: String,
    /// Booked CAMT.052 XML documents from DE 3 (0 or more binary blobs).
    pub booked_xmls: Vec<Vec<u8>>,
    /// Optional pending / intraday CAMT.052 XML document from DE 4.
    pub pending_xml: Option<Vec<u8>>,
}

/// Decode `HICAZ:1` (Kontoumsätze/Zeitraum camt rückmelden).
pub fn decode_hicaz(seg: &RawSegment) -> Result<HicazResponse> {
    if seg.code != "HICAZ" {
        return Err(CodecError::UnexpectedSegment {
            expected: "HICAZ",
            found: seg.code.clone(),
        }
        .into());
    }
    if seg.version != 1 {
        return Err(CodecError::UnsupportedVersion {
            segment: seg.code.clone(),
            version: seg.version,
        }
        .into());
    }

    if seg.element(0).is_none_or(Element::is_empty) {
        return Err(CodecError::MissingField {
            segment: "HICAZ".into(),
            field: "account",
        }
        .into());
    }

    let camt_descriptor = req_str(&seg.elements, 1, "HICAZ", "camt_descriptor")?.to_owned();

    let mut booked_xmls = Vec::new();
    match seg.element(2) {
        None | Some(Element::Empty) => {}
        Some(Element::Binary(bytes)) => {
            if !bytes.is_empty() {
                booked_xmls.push(bytes.clone());
            }
        }
        Some(Element::Group(items)) => {
            for item in items {
                match item {
                    Element::Binary(bytes) if !bytes.is_empty() => booked_xmls.push(bytes.clone()),
                    Element::Empty => {}
                    Element::Binary(_) => {}
                    _ => {
                        return Err(CodecError::InvalidField {
                            segment: "HICAZ".into(),
                            field: "booked_xmls",
                            value: "non-binary element in booked CAMT DEG".into(),
                        }
                        .into());
                    }
                }
            }
        }
        Some(Element::Text(_)) => {
            return Err(CodecError::InvalidField {
                segment: "HICAZ".into(),
                field: "booked_xmls",
                value: "expected binary CAMT payload in DE 3".into(),
            }
            .into());
        }
    }

    let pending_xml = match seg.element(3) {
        None | Some(Element::Empty) => None,
        Some(Element::Binary(bytes)) if !bytes.is_empty() => Some(bytes.clone()),
        Some(Element::Binary(_)) => None,
        Some(_) => {
            return Err(CodecError::InvalidField {
                segment: "HICAZ".into(),
                field: "pending_xml",
                value: "expected binary CAMT payload in DE 4".into(),
            }
            .into());
        }
    };

    Ok(HicazResponse {
        camt_descriptor,
        booked_xmls,
        pending_xml,
    })
}

/// Encode `HKKAZ:5`, `HKKAZ:6` (KTV), or `HKKAZ:7` (KTI) MT940 statement request.
///
/// DE 1 = account (`KTV` for v5/v6, `KTI` for v7), DE 2 = `"N"`, DE 3 = optional `from_date`,
/// DE 4 = optional `to_date`, DE 5 = optional `max_entries`, DE 6 = optional `touchdown`.
pub fn encode_hkkaz(
    version: u16,
    account: &Account,
    include_national_in_kti: bool,
    range: DateRange,
    max_entries: Option<u32>,
    touchdown: Option<&str>,
) -> Result<RawSegment> {
    let account_elem = match version {
        5 | 6 => {
            let blz = account.blz.as_ref().ok_or_else(|| {
                FinTSError::Addressing(format!("HKKAZ:{version} requires national BLZ (KTV)"))
            })?;
            let number = account.account_number.as_deref().ok_or_else(|| {
                FinTSError::Addressing(format!(
                    "HKKAZ:{version} requires national account_number (KTV)"
                ))
            })?;
            format_ktv(blz, number, account.subaccount.as_deref())
        }
        7 => {
            let iban = account.iban.as_ref().ok_or_else(|| {
                FinTSError::Addressing("HKKAZ:7 requires an account IBAN (KTI)".into())
            })?;
            format_kti(
                Some(iban),
                account.bic.as_ref(),
                account.blz.as_ref(),
                account.account_number.as_deref(),
                account.subaccount.as_deref(),
                include_national_in_kti,
            )
        }
        other => {
            return Err(CodecError::UnsupportedVersion {
                segment: "HKKAZ".into(),
                version: other,
            }
            .into());
        }
    };

    Ok(RawSegment::new(
        "HKKAZ",
        0,
        version,
        vec![
            account_elem,
            Element::text("N"),
            opt_date_elem(range.from()),
            opt_date_elem(range.to()),
            max_entries.map_or(Element::Empty, |n| Element::text(n.to_string())),
            touchdown
                .filter(|t| !t.is_empty())
                .map_or(Element::Empty, Element::text),
        ],
    ))
}

/// Decoded `HIKAZ:5`, `HIKAZ:6`, or `HIKAZ:7` MT940/MT942 response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HikazResponse {
    /// Optional raw MT940 booked bytes from DE 1.
    pub booked_mt940: Option<Vec<u8>>,
    /// Optional raw MT942 pending bytes from DE 2.
    pub pending_mt942: Option<Vec<u8>>,
}

/// Decode `HIKAZ:5`, `HIKAZ:6`, or `HIKAZ:7` (Kontoumsätze/Zeitraum MT940 rückmelden).
pub fn decode_hikaz(seg: &RawSegment) -> Result<HikazResponse> {
    if seg.code != "HIKAZ" {
        return Err(CodecError::UnexpectedSegment {
            expected: "HIKAZ",
            found: seg.code.clone(),
        }
        .into());
    }
    if !matches!(seg.version, 5..=7) {
        return Err(CodecError::UnsupportedVersion {
            segment: seg.code.clone(),
            version: seg.version,
        }
        .into());
    }

    let booked_mt940 = match seg.element(0) {
        None | Some(Element::Empty) => None,
        Some(Element::Binary(bytes)) if !bytes.is_empty() => Some(bytes.clone()),
        Some(Element::Binary(_)) => None,
        Some(_) => {
            return Err(CodecError::InvalidField {
                segment: "HIKAZ".into(),
                field: "booked_mt940",
                value: "expected binary MT940 payload in DE 1".into(),
            }
            .into());
        }
    };

    let pending_mt942 = match seg.element(1) {
        None | Some(Element::Empty) => None,
        Some(Element::Binary(bytes)) if !bytes.is_empty() => Some(bytes.clone()),
        Some(Element::Binary(_)) => None,
        Some(_) => {
            return Err(CodecError::InvalidField {
                segment: "HIKAZ".into(),
                field: "pending_mt942",
                value: "expected binary MT942 payload in DE 2".into(),
            }
            .into());
        }
    };

    Ok(HikazResponse {
        booked_mt940,
        pending_mt942,
    })
}

fn opt_date_elem(date: Option<Date>) -> Element {
    date.map_or(Element::Empty, |d| {
        Element::text(format!(
            "{:04}{:02}{:02}",
            d.year(),
            d.month(),
            d.day()
        ))
    })
}

#[cfg(test)]
mod tests {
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
        assert_eq!(parsed.booked_xmls, vec![b"<doc1/>".to_vec(), b"<doc2/>".to_vec()]);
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
}
