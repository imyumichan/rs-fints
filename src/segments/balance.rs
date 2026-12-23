//! FinTS 3.0 account balance segment codecs (`HKSAL:5–7` and `HISAL:5–7`).

use std::str::FromStr;

use jiff::civil::{Date, Time};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, Result};
use crate::segments::{CodecError, deg_components, format_kti, format_ktv, opt_str, req_str};
use crate::types::{Account, AccountKey, Blz, Currency, Iban, Money};
use crate::wire::encoding::decode_iso8859_1_as_bank_text;
use crate::wire::{Element, RawSegment};

/// Single timestamped balance entry (booked or pending) decoded from `HISAL`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BalanceEntry {
    /// Signed exact monetary amount paired with its ISO 4217 currency.
    pub money: Money,
    /// Valuation / balance date (`YYYYMMDD`).
    pub date: Date,
    /// Optional balance timestamp (`HHMMSS`), if provided by the bank.
    pub time: Option<Time>,
}

/// Decoded account balance returned by `HISAL:5`, `HISAL:6`, or `HISAL:7`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountBalance {
    /// Canonical account identity reported in `HISAL` DE 1.
    pub account_key: AccountKey,
    /// Bank product name (`Kontoproduktbezeichnung`, DE 2), if provided.
    pub product_name: Option<String>,
    /// Account currency (`Kontowährung`, DE 3).
    pub currency: Currency,
    /// Booked balance (`Gebuchter Saldo`, DE 4).
    pub booked: BalanceEntry,
    /// Pending / unbooked balance (`Vorgemerkter Saldo`, DE 5), if reported.
    pub pending: Option<BalanceEntry>,
    /// Granted credit line / overdraft (`Kreditlinie`, DE 6), if reported.
    pub credit_line: Option<Money>,
    /// Available amount (`Verfügbarer Betrag`, DE 7), if reported.
    pub available: Option<Money>,
}

/// Encode `HKSAL:5`, `HKSAL:6` (KTV), or `HKSAL:7` (KTI) for a single account (`DE 2 = "N"`).
///
/// For `v7`, national account details are included inside `KTI` if and only if
/// `include_national_in_kti` is `true` (as advertised by `HISPAS`).
pub fn encode_hksal(
    version: u16,
    account: &Account,
    include_national_in_kti: bool,
) -> Result<RawSegment> {
    let account_elem = match version {
        5 | 6 => {
            let blz = account.blz.as_ref().ok_or_else(|| {
                FinTSError::Addressing(format!("HKSAL:{version} requires national BLZ (KTV)"))
            })?;
            let number = account.account_number.as_deref().ok_or_else(|| {
                FinTSError::Addressing(format!(
                    "HKSAL:{version} requires national account_number (KTV)"
                ))
            })?;
            format_ktv(blz, number, account.subaccount.as_deref())
        }
        7 => {
            let iban = account.iban.as_ref().ok_or_else(|| {
                FinTSError::Addressing("HKSAL:7 requires an account IBAN (KTI)".into())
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
                segment: "HKSAL".into(),
                version: other,
            }
            .into());
        }
    };

    Ok(RawSegment::new(
        "HKSAL",
        0,
        version,
        vec![account_elem, Element::text("N")],
    ))
}

/// Decode `HISAL:5`, `HISAL:6`, or `HISAL:7` into [`AccountBalance`], failing closed on any
/// malformed required or present optional field.
pub fn decode_hisal(seg: &RawSegment) -> Result<AccountBalance> {
    if seg.code != "HISAL" {
        return Err(CodecError::UnexpectedSegment {
            expected: "HISAL",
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

    let acct_elem = seg.element(0).ok_or_else(|| CodecError::MissingField {
        segment: "HISAL".into(),
        field: "account",
    })?;
    let account_key = decode_account_key(seg.version, deg_components(acct_elem))?;

    let product_name = opt_str(&seg.elements, 1).map(decode_iso8859_1_as_bank_text);

    let raw_ccy = req_str(&seg.elements, 2, "HISAL", "currency")?;
    let currency = Currency::new(raw_ccy).map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field: "currency",
        value: raw_ccy.to_owned(),
    })?;

    let booked_elem = seg.element(3).ok_or_else(|| CodecError::MissingField {
        segment: "HISAL".into(),
        field: "booked_balance",
    })?;
    let booked = decode_balance_entry(deg_components(booked_elem), "booked_balance")?;

    let pending = match seg.element(4) {
        None | Some(Element::Empty) => None,
        Some(e) if e.is_empty() => None,
        Some(e) => Some(decode_balance_entry(deg_components(e), "pending_balance")?),
    };

    let credit_line = match seg.element(5) {
        None | Some(Element::Empty) => None,
        Some(e) if e.is_empty() => None,
        Some(e) => Some(decode_fints_money(deg_components(e), "credit_line")?),
    };

    let available = match seg.element(6) {
        None | Some(Element::Empty) => None,
        Some(e) if e.is_empty() => None,
        Some(e) => Some(decode_fints_money(deg_components(e), "available")?),
    };

    Ok(AccountBalance {
        account_key,
        product_name,
        currency,
        booked,
        pending,
        credit_line,
        available,
    })
}

fn decode_account_key(version: u16, comps: &[Element]) -> Result<AccountKey> {
    if version <= 6 {
        // KTV: number:subaccount:280:blz
        let number = req_str(comps, 0, "HISAL", "account_number")?;
        let subaccount = opt_str(comps, 1).map(str::to_owned);
        let raw_blz = req_str(comps, 3, "HISAL", "blz")?;
        let blz = Blz::new(raw_blz).map_err(|_| CodecError::InvalidField {
            segment: "HISAL".into(),
            field: "blz",
            value: raw_blz.to_owned(),
        })?;
        AccountKey::national(blz, number, subaccount).map_err(|_| {
            CodecError::InvalidField {
                segment: "HISAL".into(),
                field: "account_number",
                value: number.to_owned(),
            }
            .into()
        })
    } else {
        // KTI: iban:bic[:number:subaccount:280:blz]
        let iban = match opt_str(comps, 0) {
            None => None,
            Some(raw) => Some(Iban::new(raw).map_err(|_| CodecError::InvalidField {
                segment: "HISAL".into(),
                field: "iban",
                value: raw.to_owned(),
            })?),
        };
        let number = opt_str(comps, 2);
        let subaccount = opt_str(comps, 3).map(str::to_owned);
        let blz = match opt_str(comps, 5) {
            None => None,
            Some(raw) => Some(Blz::new(raw).map_err(|_| CodecError::InvalidField {
                segment: "HISAL".into(),
                field: "blz",
                value: raw.to_owned(),
            })?),
        };

        if let (Some(blz), Some(num)) = (blz, number) {
            AccountKey::national(blz, num, subaccount).map_err(|_| {
                CodecError::InvalidField {
                    segment: "HISAL".into(),
                    field: "account_number",
                    value: num.to_owned(),
                }
                .into()
            })
        } else if let Some(iban) = iban {
            Ok(AccountKey::iban(iban, subaccount))
        } else {
            Err(CodecError::MissingField {
                segment: "HISAL".into(),
                field: "account",
            }
            .into())
        }
    }
}

fn decode_balance_entry(comps: &[Element], field: &'static str) -> Result<BalanceEntry> {
    let mark = req_str(comps, 0, "HISAL", field)?;
    let is_debit = match mark {
        "C" => false,
        "D" => true,
        other => {
            return Err(CodecError::InvalidField {
                segment: "HISAL".into(),
                field,
                value: other.to_owned(),
            }
            .into());
        }
    };

    let raw_amt = req_str(comps, 1, "HISAL", field)?;
    let mut amount = parse_fints_decimal(raw_amt, field)?;
    if is_debit && !amount.is_zero() {
        amount = -amount;
    }

    let raw_ccy = req_str(comps, 2, "HISAL", field)?;
    let currency = Currency::new(raw_ccy).map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw_ccy.to_owned(),
    })?;

    let raw_date = req_str(comps, 3, "HISAL", field)?;
    let date = parse_yyyymmdd(raw_date, field)?;

    let time = match opt_str(comps, 4) {
        None => None,
        Some(raw_time) => Some(parse_hhmmss(raw_time, field)?),
    };

    Ok(BalanceEntry {
        money: Money::new(amount, currency),
        date,
        time,
    })
}

fn decode_fints_money(comps: &[Element], field: &'static str) -> Result<Money> {
    let raw_amt = req_str(comps, 0, "HISAL", field)?;
    let amount = parse_fints_decimal(raw_amt, field)?;
    let raw_ccy = req_str(comps, 1, "HISAL", field)?;
    let currency = Currency::new(raw_ccy).map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw_ccy.to_owned(),
    })?;
    Ok(Money::new(amount, currency))
}

fn parse_fints_decimal(raw: &str, field: &'static str) -> Result<Decimal> {
    let replaced = raw.trim().replace(',', ".");
    let cleaned = replaced.strip_suffix('.').unwrap_or(&replaced);
    if cleaned.is_empty() {
        return Err(CodecError::InvalidField {
            segment: "HISAL".into(),
            field,
            value: raw.to_owned(),
        }
        .into());
    }
    Decimal::from_str(cleaned).map_err(|_| {
        CodecError::InvalidField {
            segment: "HISAL".into(),
            field,
            value: raw.to_owned(),
        }
        .into()
    })
}

fn parse_yyyymmdd(raw: &str, field: &'static str) -> Result<Date> {
    if raw.len() != 8 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CodecError::InvalidField {
            segment: "HISAL".into(),
            field,
            value: raw.to_owned(),
        }
        .into());
    }
    let year: i16 = raw[0..4].parse().map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw.to_owned(),
    })?;
    let month: i8 = raw[4..6].parse().map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw.to_owned(),
    })?;
    let day: i8 = raw[6..8].parse().map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw.to_owned(),
    })?;
    Date::new(year, month, day).map_err(|_| {
        CodecError::InvalidField {
            segment: "HISAL".into(),
            field,
            value: raw.to_owned(),
        }
        .into()
    })
}

fn parse_hhmmss(raw: &str, field: &'static str) -> Result<Time> {
    if raw.len() != 6 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CodecError::InvalidField {
            segment: "HISAL".into(),
            field,
            value: raw.to_owned(),
        }
        .into());
    }
    let hour: i8 = raw[0..2].parse().map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw.to_owned(),
    })?;
    let min: i8 = raw[2..4].parse().map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw.to_owned(),
    })?;
    let sec: i8 = raw[4..6].parse().map_err(|_| CodecError::InvalidField {
        segment: "HISAL".into(),
        field,
        value: raw.to_owned(),
    })?;
    Time::new(hour, min, sec, 0).map_err(|_| {
        CodecError::InvalidField {
            segment: "HISAL".into(),
            field,
            value: raw.to_owned(),
        }
        .into()
    })
}

#[cfg(test)]
mod tests {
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
}
