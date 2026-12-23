//! FinTS 3.0 BPD and UPD parameter segment decoders
//! (`HIBPA`, `HIKOM`, `HIPINS`, `HITANS`, `HIUPA`, `HIUPD`, `HISPAS`, `HISALS`, `HICAZS`,
//! `HIKAZS`, `HITABS`).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::segments::{
    CodecError, ParsedSegment, deg_components, opt_jn, opt_str, opt_u16, opt_u32, parse_jn,
    req_str, req_u16, req_u32,
};
use crate::types::{Blz, Currency, Iban, SecurityFunction, UserId};
use crate::wire::encoding::decode_iso8859_1_as_bank_text;
use crate::wire::{Element, RawSegment};

/// Decoded `HIBPA:3` (Allgemeine Bankparameterdaten).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hibpa {
    /// Current BPD version advertised by the bank.
    pub bpd_version: u32,
    /// Bankleitzahl (`KIK`).
    pub blz: Blz,
    /// Bank display name (`Kreditinstitutsbezeichnung`).
    pub bank_name: String,
    /// Maximum business transactions per message.
    pub max_transactions: u32,
    /// Supported dialog language codes.
    pub languages: Vec<u16>,
    /// Supported HBCI/FinTS versions (e.g., `220`, `300`).
    pub hbci_versions: Vec<u16>,
    /// Optional maximum message size in kilobytes.
    pub max_msg_size: Option<u32>,
    /// Optional minimum dialog inactivity timeout in seconds.
    pub min_timeout: Option<u32>,
    /// Optional maximum dialog inactivity timeout in seconds.
    pub max_timeout: Option<u32>,
}

/// Single communication endpoint entry from `HIKOM:4` (for inspection only — never auto-followed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommParam {
    /// Communication service code (e.g., `3` = HTTPS).
    pub service: u16,
    /// Bank-advertised endpoint address or URL.
    pub address: String,
    /// Optional address suffix.
    pub address_suffix: Option<String>,
    /// Optional transport filter (e.g., `"MIM"`).
    pub filter: Option<String>,
    /// Optional transport filter version.
    pub filter_version: Option<u16>,
}

/// Decoded `HIKOM:4` (Kommunikationszugang rückmelden).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hikom {
    /// Bankleitzahl (`KIK`).
    pub blz: Blz,
    /// Optional default language code.
    pub default_language: Option<u16>,
    /// Advertised communication parameter entries.
    pub comm_params: Vec<CommParam>,
}

/// Decoded `HIPINS:1` (PIN/TAN-spezifische Informationen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hipins {
    /// Minimum PIN length, if advertised.
    pub min_pin_len: Option<u32>,
    /// Maximum PIN length, if advertised.
    pub max_pin_len: Option<u32>,
    /// Maximum TAN length, if advertised.
    pub max_tan_len: Option<u32>,
    /// Map of FinTS order segment code (e.g., `"HKSAL"`) to `tan_required`.
    pub job_tan_required: HashMap<String, bool>,
}

/// Single two-step TAN method entry decoded from `HITANS:5`, `HITANS:6`, or `HITANS:7`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitansMethod {
    /// `HITANS` segment version this entry was decoded from (`5`, `6`, or `7`).
    pub hitans_version: u16,
    /// Two-step security function code (e.g., `"921"`).
    pub sec_func: SecurityFunction,
    /// TAN process variant (`"1"`, `"2"`, `"3"`, or `"4"`).
    pub tan_process: String,
    /// Technical identifier of the TAN procedure.
    pub tech_id: String,
    /// Optional ZKA TAN procedure identifier.
    pub zka_id: Option<String>,
    /// Optional ZKA TAN procedure version.
    pub zka_ver: Option<String>,
    /// Human-readable procedure name.
    pub name: String,
    /// Maximum TAN input length.
    pub max_tan_len: Option<u32>,
    /// Whether cancelling an active TAN order is permitted.
    pub cancel_allowed: bool,
    /// Structured challenge indicator (`HITANS:5`–`7`).
    pub challenge_structured: Option<bool>,
    /// `HITANS:6`/`7` `Response HHD_UC required` flag (`None` for v5).
    pub response_hhd_uc_required: Option<bool>,
    /// Initialization mode (`"00"`, `"01"`, `"02"`, etc.).
    pub init_mode: String,
    /// TAN medium requirement (`0` = not allowed, `1` = optional, `2` = required).
    pub tan_medium_req: u8,
    /// Maximum number of active TAN media supported.
    pub supported_media_num: Option<u32>,
    /// `HITANS:7` decoupled maximum number of status polls (`None` if omitted or v5/v6).
    pub max_polls: Option<u32>,
    /// `HITANS:7` decoupled wait seconds before the first status poll.
    pub wait_before_first_poll: Option<u32>,
    /// `HITANS:7` decoupled wait seconds between subsequent status polls.
    pub wait_before_next_poll: Option<u32>,
    /// `HITANS:7` decoupled manual confirmation allowed flag.
    pub manual_confirmation_allowed: Option<bool>,
    /// `HITANS:7` decoupled automatic polling allowed flag.
    pub auto_polling_allowed: Option<bool>,
}

/// Decoded `HITANS:5`, `HITANS:6`, or `HITANS:7` segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hitans {
    /// Segment version (`5`, `6`, or `7`).
    pub version: u16,
    /// Whether one-step PIN/TAN is permitted by the bank.
    pub one_step_allowed: bool,
    /// Whether multiple TANs per dialog are permitted.
    pub multi_tan_allowed: bool,
    /// Hash algorithm code advertised by the bank.
    pub hash_algo: Option<String>,
    /// Two-step TAN methods offered in this `HITANS` segment.
    pub methods: Vec<HitansMethod>,
}

/// Decoded `HIUPA:4` (Allgemeine Userparameterdaten).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hiupa {
    /// User identifier (`Benutzerkennung`).
    pub user_id: UserId,
    /// Current UPD version (`0` means valid for this dialog only — must not be cached).
    pub upd_version: u32,
    /// UPD usage indicator (`0` = exhaustive list, `1` = non-exhaustive).
    pub upd_usage: u16,
}

/// Allowed order entry inside `HIUPD:6`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedOrder {
    /// FinTS business segment code (e.g., `"HKSAL"`, `"HKCAZ"`, `"HKKAZ"`).
    pub code: String,
    /// Required signature count (`1` for standard PIN/TAN).
    pub needed_signatures: u16,
}

/// Decoded `HIUPD:6` (Kontoinformationen).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hiupd {
    /// National account number from `KTV`, if present.
    pub account_number: Option<String>,
    /// Subaccount discriminator (`Unterkontomerkmal`) from `KTV`, if present.
    pub subaccount: Option<String>,
    /// National Bankleitzahl from `KTV`, if present.
    pub blz: Option<Blz>,
    /// Account IBAN, if present.
    pub iban: Option<Iban>,
    /// Customer ID (`Kunden-ID`).
    pub customer_id: String,
    /// Optional FinTS account type code (`Kontoart`).
    pub account_type: Option<u16>,
    /// Optional account currency.
    pub currency: Option<Currency>,
    /// First account holder name line.
    pub owner_name_1: Option<String>,
    /// Second account holder name line.
    pub owner_name_2: Option<String>,
    /// Bank product name (e.g., `"Girokonto"`).
    pub product_name: Option<String>,
    /// Orders permitted for this account according to `HIUPD`.
    pub allowed_orders: Vec<AllowedOrder>,
}

/// Decoded `HISPAS:1–3` (SEPA-Kontoverbindung anfordern Parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hispas {
    /// Segment version (`1`, `2`, or `3`).
    pub version: u16,
    /// Whether single-account SEPA queries are permitted.
    pub single_account_query: bool,
    /// Whether national account details may be included inside `KTI` elements.
    pub national_account_allowed: bool,
    /// Whether structured purpose is allowed (`HISPAS` v2/v3).
    pub structured_purpose: Option<bool>,
    /// Supported SEPA pain/camt format descriptors.
    pub sepa_descriptors: Vec<String>,
}

/// Decoded `HISALS:5–7` (Saldenabfrage Parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hisals {
    /// Supported `HKSAL`/`HISAL` version (`5`, `6`, or `7`).
    pub version: u16,
    /// Maximum orders per message, if reported.
    pub max_orders: Option<u32>,
    /// Minimum signatures required, if reported.
    pub min_signatures: Option<u32>,
}

/// Decoded `HICAZS:1` (Kontoumsätze/Zeitraum camt Parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hicazs {
    /// Supported `HKCAZ`/`HICAZ` version (`1`).
    pub version: u16,
    /// Maximum number of days stored by the bank, if reported.
    pub days_stored: Option<u32>,
    /// Whether specifying maximum entries count is permitted.
    pub entries_count_allowed: Option<bool>,
    /// Whether querying all accounts at once is permitted.
    pub all_accounts_allowed: Option<bool>,
    /// Supported CAMT.052 format descriptors advertised by the bank.
    pub camt_descriptors: Vec<String>,
}

/// Decoded `HIKAZS:5–7` (Kontoumsätze/Zeitraum MT940 Parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hikazs {
    /// Supported `HKKAZ`/`HIKAZ` version (`5`, `6`, or `7`).
    pub version: u16,
    /// Maximum number of days stored by the bank, if reported.
    pub days_stored: Option<u32>,
    /// Whether specifying maximum entries count is permitted.
    pub entries_count_allowed: Option<bool>,
    /// Whether querying all accounts at once is permitted (`v6`/`v7`).
    pub all_accounts_allowed: Option<bool>,
}

/// Decoded `HITABS:4–5` (TAN-Generator/Liste anzeigen Bestand Parameter).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hitabs {
    /// Supported `HKTAB`/`HITAB` version (`4` or `5`).
    pub version: u16,
    /// Maximum orders per message, if reported.
    pub max_orders: Option<u32>,
    /// Minimum signatures required, if reported.
    pub min_signatures: Option<u32>,
}

/// Typed union of all recognized BPD/UPD parameter segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParamSegment {
    /// `HIBPA:3`
    Hibpa(Hibpa),
    /// `HIKOM:4`
    Hikom(Hikom),
    /// `HIPINS:1`
    Hipins(Hipins),
    /// `HITANS:5–7`
    Hitans(Hitans),
    /// `HIUPA:4`
    Hiupa(Hiupa),
    /// `HIUPD:6`
    Hiupd(Hiupd),
    /// `HISPAS:1–3`
    Hispas(Hispas),
    /// `HISALS:5–7`
    Hisals(Hisals),
    /// `HICAZS:1`
    Hicazs(Hicazs),
    /// `HIKAZS:5–7`
    Hikazs(Hikazs),
    /// `HITABS:4–5`
    Hitabs(Hitabs),
}

/// Decode a recognized BPD/UPD segment, preserving unknown or non-critical malformed
/// segments as [`ParsedSegment::Raw`].
#[must_use]
pub fn decode_param_segment(seg: &RawSegment) -> ParsedSegment<ParamSegment> {
    let decoded = match seg.code.as_str() {
        "HIBPA" => decode_hibpa(seg).map(ParamSegment::Hibpa),
        "HIKOM" => decode_hikom(seg).map(ParamSegment::Hikom),
        "HIPINS" => decode_hipins(seg).map(ParamSegment::Hipins),
        "HITANS" => decode_hitans(seg).map(ParamSegment::Hitans),
        "HIUPA" => decode_hiupa(seg).map(ParamSegment::Hiupa),
        "HIUPD" => decode_hiupd(seg).map(ParamSegment::Hiupd),
        "HISPAS" => decode_hispas(seg).map(ParamSegment::Hispas),
        "HISALS" => decode_hisals(seg).map(ParamSegment::Hisals),
        "HICAZS" => decode_hicazs(seg).map(ParamSegment::Hicazs),
        "HIKAZS" => decode_hikazs(seg).map(ParamSegment::Hikazs),
        "HITABS" => decode_hitabs(seg).map(ParamSegment::Hitabs),
        _ => {
            return ParsedSegment::Raw {
                segment: seg.clone(),
                error: None,
            };
        }
    };

    match decoded {
        Ok(typed) => ParsedSegment::Typed(typed),
        Err(err) => ParsedSegment::Raw {
            segment: seg.clone(),
            error: Some(err),
        },
    }
}

/// Decode `HIBPA:3`.
pub fn decode_hibpa(seg: &RawSegment) -> Result<Hibpa, CodecError> {
    check_code_and_version(seg, "HIBPA", &[3])?;

    let bpd_version = req_u32(&seg.elements, 0, "HIBPA", "bpd_version")?;
    let kik_elem = seg.element(1).ok_or_else(|| CodecError::MissingField {
        segment: "HIBPA".into(),
        field: "kik",
    })?;
    let kik = deg_components(kik_elem);
    let raw_blz = req_str(kik, 1, "HIBPA", "blz")?;
    let blz = Blz::new(raw_blz).map_err(|_| CodecError::InvalidField {
        segment: "HIBPA".into(),
        field: "blz",
        value: raw_blz.to_owned(),
    })?;

    let bank_name = decode_iso8859_1_as_bank_text(req_str(&seg.elements, 2, "HIBPA", "bank_name")?);
    let max_transactions = req_u32(&seg.elements, 3, "HIBPA", "max_transactions")?;

    let languages = parse_u16_list(seg.element(4), "HIBPA", "languages")?;
    let hbci_versions = parse_u16_list(seg.element(5), "HIBPA", "hbci_versions")?;

    let max_msg_size = opt_u32(&seg.elements, 6, "HIBPA", "max_msg_size")?;
    let min_timeout = opt_u32(&seg.elements, 7, "HIBPA", "min_timeout")?;
    let max_timeout = opt_u32(&seg.elements, 8, "HIBPA", "max_timeout")?;

    Ok(Hibpa {
        bpd_version,
        blz,
        bank_name,
        max_transactions,
        languages,
        hbci_versions,
        max_msg_size,
        min_timeout,
        max_timeout,
    })
}

/// Decode `HIKOM:4` (endpoint inspection only; never auto-followed).
pub fn decode_hikom(seg: &RawSegment) -> Result<Hikom, CodecError> {
    check_code_and_version(seg, "HIKOM", &[4])?;

    let kik_elem = seg.element(0).ok_or_else(|| CodecError::MissingField {
        segment: "HIKOM".into(),
        field: "kik",
    })?;
    let kik = deg_components(kik_elem);
    let raw_blz = req_str(kik, 1, "HIKOM", "blz")?;
    let blz = Blz::new(raw_blz).map_err(|_| CodecError::InvalidField {
        segment: "HIKOM".into(),
        field: "blz",
        value: raw_blz.to_owned(),
    })?;

    let default_language = opt_u16(&seg.elements, 1, "HIKOM", "default_language")?;
    let mut comm_params = Vec::new();
    for elem in seg.elements.iter().skip(2) {
        let comps = deg_components(elem);
        if comps.is_empty() {
            continue;
        }
        let service = req_u16(comps, 0, "HIKOM", "service")?;
        let address = req_str(comps, 1, "HIKOM", "address")?.to_owned();
        let address_suffix = opt_str(comps, 2).map(str::to_owned);
        let filter = opt_str(comps, 3).map(str::to_owned);
        let filter_version = opt_u16(comps, 4, "HIKOM", "filter_version")?;
        comm_params.push(CommParam {
            service,
            address,
            address_suffix,
            filter,
            filter_version,
        });
    }

    Ok(Hikom {
        blz,
        default_language,
        comm_params,
    })
}

/// Decode `HIPINS:1`.
pub fn decode_hipins(seg: &RawSegment) -> Result<Hipins, CodecError> {
    check_code_and_version(seg, "HIPINS", &[1])?;

    let param_elem = seg.element(3).ok_or_else(|| CodecError::MissingField {
        segment: "HIPINS".into(),
        field: "pin_tan_params",
    })?;
    let comps = deg_components(param_elem);

    let min_pin_len = opt_u32(comps, 0, "HIPINS", "min_pin_len")?;
    let max_pin_len = opt_u32(comps, 1, "HIPINS", "max_pin_len")?;
    let max_tan_len = opt_u32(comps, 2, "HIPINS", "max_tan_len")?;

    let mut job_tan_required = HashMap::new();
    let mut idx = 5;
    while idx + 1 < comps.len() {
        if let Some(order_code) = opt_str(comps, idx)
            && let Some(flag_str) = opt_str(comps, idx + 1)
        {
            let required = parse_jn(flag_str, "HIPINS", "tan_required")?;
            job_tan_required.insert(order_code.to_owned(), required);
        }
        idx += 2;
    }

    Ok(Hipins {
        min_pin_len,
        max_pin_len,
        max_tan_len,
        job_tan_required,
    })
}

/// Decode `HITANS:5`, `HITANS:6`, or `HITANS:7`.
///
/// Exact tuple strides per DK FinTS 3.0 PIN/TAN specification:
/// - `v5`: stride **22** (final tuple valid if length >= 21)
/// - `v6`: stride **21** (final tuple valid if length >= 20)
/// - `v7`: stride **26** (final tuple valid if length >= 20; trailing optional decoupled
///   fields 21..=25 default to `None` when omitted)
pub fn decode_hitans(seg: &RawSegment) -> Result<Hitans, CodecError> {
    check_code_and_version(seg, "HITANS", &[5, 6, 7])?;

    let param_elem = seg.element(3).ok_or_else(|| CodecError::MissingField {
        segment: "HITANS".into(),
        field: "tan_params",
    })?;
    let comps = deg_components(param_elem);

    let one_step_allowed = parse_jn(
        req_str(comps, 0, "HITANS", "one_step_allowed")?,
        "HITANS",
        "one_step_allowed",
    )?;
    let multi_tan_allowed = parse_jn(
        req_str(comps, 1, "HITANS", "multi_tan_allowed")?,
        "HITANS",
        "multi_tan_allowed",
    )?;
    let hash_algo = opt_str(comps, 2).map(str::to_owned);

    let (stride, min_last_len) = match seg.version {
        5 => (22usize, 21usize),
        6 => (21usize, 20usize),
        7 => (26usize, 20usize),
        v => {
            return Err(CodecError::UnsupportedVersion {
                segment: "HITANS".into(),
                version: v,
            });
        }
    };

    let tuple_area = if comps.len() > 3 { &comps[3..] } else { &[] };
    let mut methods = Vec::new();
    let mut offset = 0;

    while offset < tuple_area.len() {
        let remaining = tuple_area.len() - offset;
        let chunk_len = if remaining >= stride {
            stride
        } else if remaining >= min_last_len {
            remaining
        } else {
            return Err(CodecError::InvalidField {
                segment: "HITANS".into(),
                field: "method_tuple",
                value: format!(
                    "truncated HITANS:{} method tuple of length {remaining} (min {min_last_len}, stride {stride})",
                    seg.version
                ),
            });
        };

        let tuple = &tuple_area[offset..offset + chunk_len];
        methods.push(parse_hitans_method(seg.version, tuple)?);
        offset += chunk_len;
    }

    Ok(Hitans {
        version: seg.version,
        one_step_allowed,
        multi_tan_allowed,
        hash_algo,
        methods,
    })
}

fn parse_hitans_method(version: u16, tuple: &[Element]) -> Result<HitansMethod, CodecError> {
    let raw_sf = req_str(tuple, 0, "HITANS", "sec_func")?;
    let sec_func = SecurityFunction::new(raw_sf).map_err(|_| CodecError::InvalidField {
        segment: "HITANS".into(),
        field: "sec_func",
        value: raw_sf.to_owned(),
    })?;

    let tan_process = req_str(tuple, 1, "HITANS", "tan_process")?.to_owned();
    let tech_id = req_str(tuple, 2, "HITANS", "tech_id")?.to_owned();
    let zka_id = opt_str(tuple, 3).map(str::to_owned);
    let zka_ver = opt_str(tuple, 4).map(str::to_owned);
    let name = decode_iso8859_1_as_bank_text(req_str(tuple, 5, "HITANS", "name")?);
    let max_tan_len = opt_u32(tuple, 6, "HITANS", "max_tan_len")?;

    if version == 5 {
        let cancel_allowed = parse_jn(
            req_str(tuple, 14, "HITANS", "cancel_allowed")?,
            "HITANS",
            "cancel_allowed",
        )?;
        let challenge_structured = opt_jn(tuple, 18, "HITANS", "challenge_structured")?;
        let init_mode = req_str(tuple, 19, "HITANS", "init_mode")?.to_owned();
        let tan_medium_req = parse_tan_medium_req(req_str(tuple, 20, "HITANS", "tan_medium_req")?)?;
        let supported_media_num = opt_u32(tuple, 21, "HITANS", "supported_media_num")?;

        Ok(HitansMethod {
            hitans_version: 5,
            sec_func,
            tan_process,
            tech_id,
            zka_id,
            zka_ver,
            name,
            max_tan_len,
            cancel_allowed,
            challenge_structured,
            response_hhd_uc_required: None,
            init_mode,
            tan_medium_req,
            supported_media_num,
            max_polls: None,
            wait_before_first_poll: None,
            wait_before_next_poll: None,
            manual_confirmation_allowed: None,
            auto_polling_allowed: None,
        })
    } else {
        // v6 and v7 share exact field offsets 0..=20
        let cancel_allowed = parse_jn(
            req_str(tuple, 12, "HITANS", "cancel_allowed")?,
            "HITANS",
            "cancel_allowed",
        )?;
        let challenge_structured = opt_jn(tuple, 16, "HITANS", "challenge_structured")?;
        let init_mode = req_str(tuple, 17, "HITANS", "init_mode")?.to_owned();
        let tan_medium_req = parse_tan_medium_req(req_str(tuple, 18, "HITANS", "tan_medium_req")?)?;
        let response_hhd_uc_required = opt_jn(tuple, 19, "HITANS", "response_hhd_uc_required")?;
        let supported_media_num = opt_u32(tuple, 20, "HITANS", "supported_media_num")?;

        let (
            max_polls,
            wait_before_first_poll,
            wait_before_next_poll,
            manual_confirmation_allowed,
            auto_polling_allowed,
        ) = if version == 7 {
            (
                opt_u32(tuple, 21, "HITANS", "max_polls")?,
                opt_u32(tuple, 22, "HITANS", "wait_before_first_poll")?,
                opt_u32(tuple, 23, "HITANS", "wait_before_next_poll")?,
                opt_jn(tuple, 24, "HITANS", "manual_confirmation_allowed")?,
                opt_jn(tuple, 25, "HITANS", "auto_polling_allowed")?,
            )
        } else {
            (None, None, None, None, None)
        };

        Ok(HitansMethod {
            hitans_version: version,
            sec_func,
            tan_process,
            tech_id,
            zka_id,
            zka_ver,
            name,
            max_tan_len,
            cancel_allowed,
            challenge_structured,
            response_hhd_uc_required,
            init_mode,
            tan_medium_req,
            supported_media_num,
            max_polls,
            wait_before_first_poll,
            wait_before_next_poll,
            manual_confirmation_allowed,
            auto_polling_allowed,
        })
    }
}

fn parse_tan_medium_req(raw: &str) -> Result<u8, CodecError> {
    match raw {
        "0" => Ok(0),
        "1" => Ok(1),
        "2" => Ok(2),
        other => Err(CodecError::InvalidField {
            segment: "HITANS".into(),
            field: "tan_medium_req",
            value: other.to_owned(),
        }),
    }
}

/// Decode `HIUPA:4`.
pub fn decode_hiupa(seg: &RawSegment) -> Result<Hiupa, CodecError> {
    check_code_and_version(seg, "HIUPA", &[4])?;

    let raw_uid = req_str(&seg.elements, 0, "HIUPA", "user_id")?;
    let user_id = UserId::new(raw_uid).map_err(|_| CodecError::InvalidField {
        segment: "HIUPA".into(),
        field: "user_id",
        value: raw_uid.to_owned(),
    })?;
    let upd_version = req_u32(&seg.elements, 1, "HIUPA", "upd_version")?;
    let upd_usage = req_u16(&seg.elements, 2, "HIUPA", "upd_usage")?;

    Ok(Hiupa {
        user_id,
        upd_version,
        upd_usage,
    })
}

/// Decode `HIUPD:6`.
pub fn decode_hiupd(seg: &RawSegment) -> Result<Hiupd, CodecError> {
    check_code_and_version(seg, "HIUPD", &[6])?;

    let (account_number, subaccount, blz) = if let Some(ktv_elem) = seg.element(0) {
        let ktv = deg_components(ktv_elem);
        if ktv.is_empty() {
            (None, None, None)
        } else {
            let num = opt_str(ktv, 0).map(str::to_owned);
            let sub = opt_str(ktv, 1).map(str::to_owned);
            let blz = match opt_str(ktv, 3) {
                Some(raw) => Some(Blz::new(raw).map_err(|_| CodecError::InvalidField {
                    segment: "HIUPD".into(),
                    field: "blz",
                    value: raw.to_owned(),
                })?),
                None => None,
            };
            (num, sub, blz)
        }
    } else {
        (None, None, None)
    };

    let iban = match opt_str(&seg.elements, 1) {
        Some(raw) => Some(Iban::new(raw).map_err(|_| CodecError::InvalidField {
            segment: "HIUPD".into(),
            field: "iban",
            value: raw.to_owned(),
        })?),
        None => None,
    };

    let customer_id = req_str(&seg.elements, 2, "HIUPD", "customer_id")?.to_owned();
    let account_type = opt_u16(&seg.elements, 3, "HIUPD", "account_type")?;
    let currency = match opt_str(&seg.elements, 4) {
        Some(raw) => Some(Currency::new(raw).map_err(|_| CodecError::InvalidField {
            segment: "HIUPD".into(),
            field: "currency",
            value: raw.to_owned(),
        })?),
        None => None,
    };
    let owner_name_1 = opt_str(&seg.elements, 5).map(decode_iso8859_1_as_bank_text);
    let owner_name_2 = opt_str(&seg.elements, 6).map(decode_iso8859_1_as_bank_text);
    let product_name = opt_str(&seg.elements, 7).map(decode_iso8859_1_as_bank_text);

    // DE 9 (idx 8) is optional account limit; DE 10.. (idx 9..) are allowed orders
    // (plus an optional trailing non-DEG extension field on some banks).
    let mut allowed_orders = Vec::new();
    for elem in seg.elements.iter().skip(9) {
        let Some(comps) = elem.as_group() else {
            continue;
        };
        let Some(code) = opt_str(comps, 0) else {
            continue;
        };
        if !(2..=6).contains(&code.len())
            || !code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            continue;
        }
        let needed_signatures = opt_u16(comps, 1, "HIUPD", "needed_signatures")?.unwrap_or(1);
        allowed_orders.push(AllowedOrder {
            code: code.to_owned(),
            needed_signatures,
        });
    }

    Ok(Hiupd {
        account_number,
        subaccount,
        blz,
        iban,
        customer_id,
        account_type,
        currency,
        owner_name_1,
        owner_name_2,
        product_name,
        allowed_orders,
    })
}

/// Decode `HISPAS:1`, `HISPAS:2`, or `HISPAS:3`.
pub fn decode_hispas(seg: &RawSegment) -> Result<Hispas, CodecError> {
    check_code_and_version(seg, "HISPAS", &[1, 2, 3])?;

    let param_elem = seg.element(3).ok_or_else(|| CodecError::MissingField {
        segment: "HISPAS".into(),
        field: "sepa_params",
    })?;
    let comps = deg_components(param_elem);

    let single_account_query = parse_jn(
        req_str(comps, 0, "HISPAS", "single_account_query")?,
        "HISPAS",
        "single_account_query",
    )?;
    let national_account_allowed = parse_jn(
        req_str(comps, 1, "HISPAS", "national_account_allowed")?,
        "HISPAS",
        "national_account_allowed",
    )?;

    let (structured_purpose, desc_start) = if seg.version >= 2 {
        match opt_str(comps, 2) {
            Some("J") => (Some(true), 3),
            Some("N") => (Some(false), 3),
            _ => (None, 2),
        }
    } else {
        (None, 2)
    };

    let sepa_descriptors = comps
        .iter()
        .skip(desc_start)
        .filter_map(Element::as_text)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    Ok(Hispas {
        version: seg.version,
        single_account_query,
        national_account_allowed,
        structured_purpose,
        sepa_descriptors,
    })
}

/// Decode `HISALS:5`, `HISALS:6`, or `HISALS:7`.
pub fn decode_hisals(seg: &RawSegment) -> Result<Hisals, CodecError> {
    check_code_and_version(seg, "HISALS", &[5, 6, 7])?;

    Ok(Hisals {
        version: seg.version,
        max_orders: opt_u32(&seg.elements, 0, "HISALS", "max_orders")?,
        min_signatures: opt_u32(&seg.elements, 1, "HISALS", "min_signatures")?,
    })
}

/// Decode `HICAZS:1`.
pub fn decode_hicazs(seg: &RawSegment) -> Result<Hicazs, CodecError> {
    check_code_and_version(seg, "HICAZS", &[1])?;

    let param_elem = seg.element(3).ok_or_else(|| CodecError::MissingField {
        segment: "HICAZS".into(),
        field: "camt_params",
    })?;
    let comps = deg_components(param_elem);

    let days_stored = opt_u32(comps, 0, "HICAZS", "days_stored")?;
    let entries_count_allowed = opt_jn(comps, 1, "HICAZS", "entries_count_allowed")?;
    let all_accounts_allowed = opt_jn(comps, 2, "HICAZS", "all_accounts_allowed")?;

    let camt_descriptors = comps
        .iter()
        .skip(3)
        .filter_map(Element::as_text)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    Ok(Hicazs {
        version: seg.version,
        days_stored,
        entries_count_allowed,
        all_accounts_allowed,
        camt_descriptors,
    })
}

/// Decode `HIKAZS:5`, `HIKAZS:6`, or `HIKAZS:7`.
pub fn decode_hikazs(seg: &RawSegment) -> Result<Hikazs, CodecError> {
    check_code_and_version(seg, "HIKAZS", &[5, 6, 7])?;

    let (days_stored, entries_count_allowed, all_accounts_allowed) =
        if let Some(param_elem) = seg.element(3) {
            let comps = deg_components(param_elem);
            (
                opt_u32(comps, 0, "HIKAZS", "days_stored")?,
                opt_jn(comps, 1, "HIKAZS", "entries_count_allowed")?,
                opt_jn(comps, 2, "HIKAZS", "all_accounts_allowed")?,
            )
        } else {
            (None, None, None)
        };

    Ok(Hikazs {
        version: seg.version,
        days_stored,
        entries_count_allowed,
        all_accounts_allowed,
    })
}

/// Decode `HITABS:4` or `HITABS:5`.
pub fn decode_hitabs(seg: &RawSegment) -> Result<Hitabs, CodecError> {
    check_code_and_version(seg, "HITABS", &[4, 5])?;

    Ok(Hitabs {
        version: seg.version,
        max_orders: opt_u32(&seg.elements, 0, "HITABS", "max_orders")?,
        min_signatures: opt_u32(&seg.elements, 1, "HITABS", "min_signatures")?,
    })
}

fn check_code_and_version(
    seg: &RawSegment,
    expected: &'static str,
    versions: &[u16],
) -> Result<(), CodecError> {
    if seg.code != expected {
        return Err(CodecError::UnexpectedSegment {
            expected,
            found: seg.code.clone(),
        });
    }
    if !versions.contains(&seg.version) {
        return Err(CodecError::UnsupportedVersion {
            segment: seg.code.clone(),
            version: seg.version,
        });
    }
    Ok(())
}

fn parse_u16_list(
    elem: Option<&Element>,
    seg: &str,
    field: &'static str,
) -> Result<Vec<u16>, CodecError> {
    let Some(e) = elem else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for comp in deg_components(e) {
        if let Some(raw) = comp.as_text().filter(|s| !s.is_empty()) {
            let val = raw.parse::<u16>().map_err(|_| CodecError::InvalidField {
                segment: seg.to_owned(),
                field,
                value: raw.to_owned(),
            })?;
            out.push(val);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::tokenize;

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
        let v5_tuple_full =
            "910:2:chipTAN:HHD:1.4:chipTAN optisch:6:1:TAN:6:1:N:0:N:J:N:N:N:J:00:2:5";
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
}
