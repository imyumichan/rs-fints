//! FinTS 3.0 dialog initialization, synchronisation, and termination segment codecs
//! (`HKIDN`, `HKVVB`, `HKSYN`, `HISYN`, `HKEND`).

use crate::segments::{CodecError, req_str};
use crate::types::{Blz, ProductId, ProductVersion, SystemId, UserId};
use crate::wire::{Element, RawSegment};

const COUNTRY_CODE_DE: &str = "280";

/// Encode `HKIDN:2` (Identifikation: `280:<blz>+<customer_id>+<system_id>+1`).
#[must_use]
pub fn encode_hkidn(blz: &Blz, customer_id: &UserId, system_id: &SystemId) -> RawSegment {
    RawSegment::new(
        "HKIDN",
        0,
        2,
        vec![
            Element::group(vec![
                Element::text(COUNTRY_CODE_DE),
                Element::text(blz.as_str()),
            ]),
            Element::text(customer_id.as_str()),
            Element::text(system_id.as_str()),
            Element::text("1"),
        ],
    )
}

/// Encode `HKVVB:3` (Verarbeitungsvorbereitung: `<bpd_ver>+<upd_ver>+0+<product_id>+<product_ver>`).
#[must_use]
pub fn encode_hkvvb(
    bpd_version: u32,
    upd_version: u32,
    product_id: &ProductId,
    product_version: &ProductVersion,
) -> RawSegment {
    RawSegment::new(
        "HKVVB",
        0,
        3,
        vec![
            Element::text(bpd_version.to_string()),
            Element::text(upd_version.to_string()),
            Element::text("0"),
            Element::text(product_id.as_str()),
            Element::text(product_version.as_str()),
        ],
    )
}

/// Encode `HKSYN:3` (Synchronisierung, mode `0` = request new `system_id`).
#[must_use]
pub fn encode_hksyn() -> RawSegment {
    RawSegment::new("HKSYN", 0, 3, vec![Element::text("0")])
}

/// Encode `HKEND:1` (Dialogende: `<dialog_id>`).
#[must_use]
pub fn encode_hkend(dialog_id: &str) -> RawSegment {
    RawSegment::new("HKEND", 0, 1, vec![Element::text(dialog_id)])
}

/// Decoded `HISYN:4` response containing the bank-assigned [`SystemId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hisyn {
    /// Bank-assigned `Kundensystem-ID`.
    pub system_id: SystemId,
}

/// Decode `HISYN:4` (Synchronisierungsantwort).
pub fn decode_hisyn(seg: &RawSegment) -> Result<Hisyn, CodecError> {
    if seg.code != "HISYN" {
        return Err(CodecError::UnexpectedSegment {
            expected: "HISYN",
            found: seg.code.clone(),
        });
    }
    if seg.version != 4 {
        return Err(CodecError::UnsupportedVersion {
            segment: seg.code.clone(),
            version: seg.version,
        });
    }

    let raw_id = req_str(&seg.elements, 0, "HISYN", "system_id")?;
    let system_id = SystemId::new(raw_id).map_err(|_| CodecError::InvalidField {
        segment: "HISYN".into(),
        field: "system_id",
        value: raw_id.to_owned(),
    })?;

    Ok(Hisyn { system_id })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{serialize, tokenize};

    #[test]
    fn dialog_encoders_match_fints3_wire_format() {
        let blz = Blz::new("12030000").unwrap();
        let uid = UserId::new("alice").unwrap();
        let pid = ProductId::new("TESTPROD123").unwrap();
        let pver = ProductVersion::new("0.1").unwrap();

        let mut hkidn = encode_hkidn(&blz, &uid, &SystemId::unassigned());
        hkidn.number = 3;
        assert_eq!(
            serialize(&[hkidn]).unwrap(),
            b"HKIDN:3:2+280:12030000+alice+0+1'"
        );

        let mut hkvvb = encode_hkvvb(0, 0, &pid, &pver);
        hkvvb.number = 4;
        assert_eq!(
            serialize(&[hkvvb]).unwrap(),
            b"HKVVB:4:3+0+0+0+TESTPROD123+0.1'"
        );

        let mut hksyn = encode_hksyn();
        hksyn.number = 5;
        assert_eq!(serialize(&[hksyn]).unwrap(), b"HKSYN:5:3+0'");

        let mut hkend = encode_hkend("DLG42");
        hkend.number = 3;
        assert_eq!(serialize(&[hkend]).unwrap(), b"HKEND:3:1+DLG42'");
    }

    #[test]
    fn decode_hisyn_v4() {
        let segs = tokenize(b"HISYN:4:4:5+SYS987654321'").unwrap();
        let hisyn = decode_hisyn(&segs[0]).unwrap();
        assert_eq!(hisyn.system_id.as_str(), "SYS987654321");
    }

    #[test]
    fn decode_hisyn_error_paths() {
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
}
