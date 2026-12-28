//! Typed BPD/UPD models, version negotiation, CAMT descriptor selection, and account derivation.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::error::{FinTSError, OrderKind, Result};
use crate::segments::ParsedSegment;
use crate::segments::params::{
    Hicazs, Hikazs, Hikom, Hipins, Hisals, Hispas, Hitabs, HitansMethod, Hiupd, ParamSegment,
    decode_hibpa, decode_hiupa, decode_hiupd, decode_param_segment,
};
use crate::types::{Account, AccountCapabilities, AccountKey, Blz, SecurityFunction, UserId};
use crate::wire::RawSegment;

/// Two-step TAN method advertised in the bank's `HITANS` BPD segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TanMethod {
    /// Highest `HITANS` segment version providing this method (`5`, `6`, or `7`).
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
    /// `HITANS:6`/`7` `Response HHD_UC required` flag.
    pub response_hhd_uc_required: Option<bool>,
    /// Initialization mode (`"00"`, `"01"`, `"02"`, ...).
    pub init_mode: String,
    /// TAN medium requirement (`0` = not allowed, `1` = optional, `2` = required).
    pub tan_medium_req: u8,
    /// Maximum number of supported active TAN media.
    pub supported_media_num: Option<u32>,
    /// `HITANS:7` maximum decoupled status polls.
    pub max_polls: Option<u32>,
    /// `HITANS:7` wait seconds before the first decoupled status poll.
    pub wait_before_first_poll: Option<u32>,
    /// `HITANS:7` wait seconds between subsequent decoupled status polls.
    pub wait_before_next_poll: Option<u32>,
    /// `HITANS:7` whether manual confirmation is allowed.
    pub manual_confirmation_allowed: Option<bool>,
    /// `HITANS:7` whether automatic polling is allowed.
    pub auto_polling_allowed: Option<bool>,
}

impl TanMethod {
    /// Returns `true` when the bank requires a TAN medium name (`tan_medium_req == 2`).
    #[must_use]
    pub fn needs_tan_medium(&self) -> bool {
        self.tan_medium_req == 2
    }

    /// Returns `true` when the bank allows specifying a TAN medium name (`tan_medium_req >= 1`).
    #[must_use]
    pub fn allows_tan_medium(&self) -> bool {
        self.tan_medium_req >= 1
    }

    /// Returns `true` when `HITANS:7` decoupled polling parameters or ZKA decoupled marker exist.
    #[must_use]
    pub fn is_decoupled_capable(&self) -> bool {
        self.max_polls.is_some()
            || self.wait_before_first_poll.is_some()
            || self
                .zka_id
                .as_deref()
                .is_some_and(|z| z.eq_ignore_ascii_case("Decoupled"))
    }
}

impl From<HitansMethod> for TanMethod {
    fn from(m: HitansMethod) -> Self {
        Self {
            hitans_version: m.hitans_version,
            sec_func: m.sec_func,
            tan_process: m.tan_process,
            tech_id: m.tech_id,
            zka_id: m.zka_id,
            zka_ver: m.zka_ver,
            name: m.name,
            max_tan_len: m.max_tan_len,
            cancel_allowed: m.cancel_allowed,
            challenge_structured: m.challenge_structured,
            response_hhd_uc_required: m.response_hhd_uc_required,
            init_mode: m.init_mode,
            tan_medium_req: m.tan_medium_req,
            supported_media_num: m.supported_media_num,
            max_polls: m.max_polls,
            wait_before_first_poll: m.wait_before_first_poll,
            wait_before_next_poll: m.wait_before_next_poll,
            manual_confirmation_allowed: m.manual_confirmation_allowed,
            auto_polling_allowed: m.auto_polling_allowed,
        }
    }
}

pub use crate::segments::tan::TanMedium;

/// Parsed Bank Parameter Data (BPD) collected from a bank's dialog initialization response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bpd {
    /// BPD version advertised in `HIBPA:3`.
    pub version: u32,
    /// Bankleitzahl from `HIBPA:3`.
    pub blz: Blz,
    /// Bank display name from `HIBPA:3`.
    pub bank_name: String,
    /// Maximum transactions per message from `HIBPA:3`.
    pub max_transactions: u32,
    /// Maximum message size in KB, if reported.
    pub max_msg_size: Option<u32>,
    /// Minimum inactivity timeout in seconds, if reported.
    pub min_timeout: Option<u32>,
    /// Maximum inactivity timeout in seconds, if reported.
    pub max_timeout: Option<u32>,
    /// Decoded `HIPINS:1` job TAN requirements, if present.
    pub hipins: Option<Hipins>,
    /// Sorted list of all `HITANS` segment versions offered by the bank.
    pub hitans_versions: Vec<u16>,
    /// Per-security-function sorted list of `HITANS` versions advertising each method.
    hitans_versions_by_method: HashMap<SecurityFunction, Vec<u16>>,
    /// Two-step TAN methods offered by the bank (preferring highest `HITANS` version per code).
    pub tan_methods: Vec<TanMethod>,
    /// Decoded `HISPAS` segments.
    pub hispas: Vec<Hispas>,
    /// Decoded `HISALS` segments.
    pub hisals: Vec<Hisals>,
    /// Decoded `HICAZS` segments.
    pub hicazs: Vec<Hicazs>,
    /// Decoded `HIKAZS` segments.
    pub hikazs: Vec<Hikazs>,
    /// Decoded `HITABS` segments.
    pub hitabs: Vec<Hitabs>,
    /// Decoded `HIKOM` segments (for inspection only — never auto-followed).
    pub hikom: Vec<Hikom>,
    /// Unknown or non-critical BPD segments preserved verbatim.
    pub unparsed_segments: Vec<RawSegment>,
}

impl Bpd {
    /// Parse a [`Bpd`] from raw FinTS segments.
    ///
    /// Returns `Ok(None)` if no `HIBPA` segment is present. Fails explicitly if `HIBPA` is
    /// present but malformed.
    pub fn from_segments(segments: &[RawSegment]) -> Result<Option<Self>> {
        let Some(hibpa_seg) = segments.iter().find(|s| s.code == "HIBPA") else {
            return Ok(None);
        };
        let hibpa = decode_hibpa(hibpa_seg)?;

        let mut hipins = None;
        let mut hitans_versions = Vec::new();
        let mut hitans_versions_by_method: HashMap<SecurityFunction, Vec<u16>> = HashMap::new();
        let mut method_by_sf: HashMap<SecurityFunction, TanMethod> = HashMap::new();
        let mut method_order: Vec<SecurityFunction> = Vec::new();
        let mut hispas = Vec::new();
        let mut hisals = Vec::new();
        let mut hicazs = Vec::new();
        let mut hikazs = Vec::new();
        let mut hitabs = Vec::new();
        let mut hikom = Vec::new();
        let mut unparsed_segments = Vec::new();

        for seg in segments {
            if matches!(
                seg.code.as_str(),
                "HIBPA" | "HIUPA" | "HIUPD" | "HIRMG" | "HIRMS" | "HISYN" | "HNSHK" | "HNSHA"
            ) {
                continue;
            }

            if seg.code == "HITANS" && !hitans_versions.contains(&seg.version) {
                hitans_versions.push(seg.version);
            }

            match decode_param_segment(seg) {
                ParsedSegment::Typed(ParamSegment::Hikom(h)) => hikom.push(h),
                ParsedSegment::Typed(ParamSegment::Hipins(h)) => hipins = Some(h),
                ParsedSegment::Typed(ParamSegment::Hitans(h)) => {
                    for raw_method in h.methods {
                        let method = TanMethod::from(raw_method);
                        let sf = method.sec_func.clone();
                        let versions = hitans_versions_by_method.entry(sf.clone()).or_default();
                        if !versions.contains(&method.hitans_version) {
                            versions.push(method.hitans_version);
                        }
                        match method_by_sf.get(&sf) {
                            Some(existing) if existing.hitans_version >= method.hitans_version => {}
                            Some(_) => {
                                method_by_sf.insert(sf, method);
                            }
                            None => {
                                method_order.push(sf.clone());
                                method_by_sf.insert(sf, method);
                            }
                        }
                    }
                }
                ParsedSegment::Typed(ParamSegment::Hispas(h)) => hispas.push(h),
                ParsedSegment::Typed(ParamSegment::Hisals(h)) => hisals.push(h),
                ParsedSegment::Typed(ParamSegment::Hicazs(h)) => hicazs.push(h),
                ParsedSegment::Typed(ParamSegment::Hikazs(h)) => hikazs.push(h),
                ParsedSegment::Typed(ParamSegment::Hitabs(h)) => hitabs.push(h),
                ParsedSegment::Typed(_) => {}
                ParsedSegment::Raw { segment, error } => {
                    if let Some(err) = error {
                        tracing::debug!(
                            segment = %segment.code,
                            version = segment.version,
                            error = %err,
                            "preserving non-critical BPD segment as raw"
                        );
                    }
                    unparsed_segments.push(segment);
                }
            }
        }

        hitans_versions.sort_unstable();
        for versions in hitans_versions_by_method.values_mut() {
            versions.sort_unstable();
        }
        let tan_methods = method_order
            .into_iter()
            .filter_map(|sf| method_by_sf.remove(&sf))
            .collect();

        Ok(Some(Self {
            version: hibpa.bpd_version,
            blz: hibpa.blz,
            bank_name: hibpa.bank_name,
            max_transactions: hibpa.max_transactions,
            max_msg_size: hibpa.max_msg_size,
            min_timeout: hibpa.min_timeout,
            max_timeout: hibpa.max_timeout,
            hipins,
            hitans_versions,
            hitans_versions_by_method,
            tan_methods,
            hispas,
            hisals,
            hicazs,
            hikazs,
            hitabs,
            hikom,
            unparsed_segments,
        }))
    }

    /// Strictly negotiate the highest segment version supported by both the bank's BPD and `rs-fints`.
    ///
    /// Computes `max(offered ∩ implemented)` and returns [`FinTSError::VersionMismatch`] when
    /// the intersection is empty — never guesses or clamps.
    pub fn negotiate_version(&self, order: OrderKind) -> Result<u16> {
        let (mut offered, implemented): (Vec<u16>, Vec<u16>) = match order {
            OrderKind::Balance => (
                self.hisals.iter().map(|s| s.version).collect(),
                vec![5, 6, 7],
            ),
            OrderKind::CamtTransactions => {
                (self.hicazs.iter().map(|s| s.version).collect(), vec![1])
            }
            OrderKind::Mt940Transactions => (
                self.hikazs.iter().map(|s| s.version).collect(),
                vec![5, 6, 7],
            ),
            OrderKind::TanMedia => (self.hitabs.iter().map(|s| s.version).collect(), vec![4, 5]),
            OrderKind::SepaAccounts => (
                self.hispas.iter().map(|s| s.version).collect(),
                vec![1, 2, 3],
            ),
            OrderKind::Tan => (self.hitans_versions.clone(), vec![6, 7]),
        };

        offered.sort_unstable();
        offered.dedup();

        offered
            .iter()
            .copied()
            .filter(|v| implemented.contains(v))
            .max()
            .ok_or(FinTSError::VersionMismatch {
                order,
                offered,
                implemented,
            })
    }

    /// Negotiate the highest `HKTAN` segment version (`6` or `7`) supported by both `rs-fints`
    /// and the `HITANS` segments advertising `sec_func`.
    ///
    /// Returns [`FinTSError::VersionMismatch`] if `sec_func` exists only in `HITANS <= 5`.
    /// Falls back to [`Self::negotiate_version`] for [`OrderKind::Tan`] only when `sec_func`
    /// is absent from the bank's BPD.
    pub fn negotiate_hktan_version(&self, sec_func: &SecurityFunction) -> Result<u16> {
        let Some(offered) = self.hitans_versions_by_method.get(sec_func) else {
            return self.negotiate_version(OrderKind::Tan);
        };

        let implemented = vec![6, 7];
        offered
            .iter()
            .copied()
            .filter(|v| implemented.contains(v))
            .max()
            .ok_or_else(|| FinTSError::VersionMismatch {
                order: OrderKind::Tan,
                offered: offered.clone(),
                implemented,
            })
    }

    /// Select the highest-version `camt.052.001.<NN>` descriptor offered by `HICAZS`.
    ///
    /// Compares `<NN>` numerically (so `.10 > .9`), prefers descriptors without a `.xsd`
    /// suffix on a tie, and returns the bank's **exact** verbatim string for echoing in `HKCAZ`.
    #[must_use]
    pub fn select_camt_descriptor(&self) -> Option<&str> {
        self.select_camt_descriptor_in_range(0, u32::MAX)
    }

    /// Select the highest-version supported `camt.052.001.02`–`.08` descriptor offered by `HICAZS`.
    ///
    /// Prefers non-`.xsd` on version ties and returns the bank's **exact** verbatim URN.
    #[must_use]
    pub fn select_supported_camt052_descriptor(&self) -> Option<&str> {
        self.select_camt_descriptor_in_range(2, 8)
    }

    fn select_camt_descriptor_in_range(&self, min_ver: u32, max_ver: u32) -> Option<&str> {
        let mut best: Option<(u32, bool, &str)> = None;

        for hicazs in &self.hicazs {
            for desc in &hicazs.camt_descriptors {
                let Some((ver, has_xsd)) = parse_camt052_descriptor(desc) else {
                    continue;
                };
                if !(min_ver..=max_ver).contains(&ver) {
                    continue;
                }
                // Prefer higher version; on tie, prefer !has_xsd (true > false).
                let candidate = (ver, !has_xsd, desc.as_str());
                let replace = match best {
                    None => true,
                    Some((best_ver, best_no_xsd, _)) => {
                        (candidate.0, candidate.1) > (best_ver, best_no_xsd)
                    }
                };
                if replace {
                    best = Some(candidate);
                }
            }
        }

        best.map(|(_, _, s)| s)
    }

    /// Returns whether the highest-version `HISPAS` permits national account details in `KTI`.
    #[must_use]
    pub fn national_account_allowed(&self) -> bool {
        self.hispas
            .iter()
            .max_by_key(|h| h.version)
            .is_some_and(|h| h.national_account_allowed)
    }

    /// Look up whether `HIPINS` reports a TAN as required for `order_code`.
    #[must_use]
    pub fn tan_required_by_hipins(&self, order_code: &str) -> bool {
        self.hipins
            .as_ref()
            .and_then(|h| h.job_tan_required.get(order_code))
            .copied()
            .unwrap_or(false)
    }

    /// Look up a two-step [`TanMethod`] by [`SecurityFunction`].
    #[must_use]
    pub fn tan_method(&self, sf: &SecurityFunction) -> Option<&TanMethod> {
        self.tan_methods.iter().find(|m| &m.sec_func == sf)
    }

    /// Maximum CAMT history horizon in days advertised in `HICAZS`.
    #[must_use]
    pub fn days_stored_camt(&self) -> Option<u32> {
        self.hicazs.iter().filter_map(|h| h.days_stored).max()
    }

    /// Maximum MT940 history horizon in days advertised in `HIKAZS`.
    #[must_use]
    pub fn days_stored_mt940(&self) -> Option<u32> {
        self.hikazs.iter().filter_map(|h| h.days_stored).max()
    }
}

/// Extract numeric `(version, ends_with_xsd)` from a `camt.052.001.<NN>` descriptor.
fn parse_camt052_descriptor(descriptor: &str) -> Option<(u32, bool)> {
    const MARKER: &str = "camt.052.001.";
    let idx = descriptor.find(MARKER)?;
    let tail = &descriptor[idx + MARKER.len()..];
    let digits_len = tail.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    let version = tail[..digits_len].parse::<u32>().ok()?;
    let has_xsd = descriptor.ends_with(".xsd");
    Some((version, has_xsd))
}

/// Parsed User Parameter Data (UPD) from `HIUPA:4` and `HIUPD:6` segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upd {
    /// User ID reported in `HIUPA:4`.
    pub user_id: UserId,
    /// UPD version (`0` = valid for current dialog only, never cached).
    pub version: u32,
    /// UPD usage indicator (`0` = exhaustive, `1` = non-exhaustive).
    pub usage: u16,
    /// Decoded `HIUPD:6` account records.
    pub accounts: Vec<Hiupd>,
}

impl Upd {
    /// Parse a [`Upd`] from raw FinTS segments, returning `Ok(None)` if no `HIUPA` is present.
    pub fn from_segments(segments: &[RawSegment]) -> Result<Option<Self>> {
        let Some(hiupa_seg) = segments.iter().find(|s| s.code == "HIUPA") else {
            return Ok(None);
        };
        let hiupa = decode_hiupa(hiupa_seg)?;

        let mut accounts = Vec::new();
        for seg in segments.iter().filter(|s| s.code == "HIUPD") {
            match decode_hiupd(seg) {
                Ok(acct) => accounts.push(acct),
                Err(err) => {
                    tracing::warn!(error = %err, "skipping unreadable HIUPD segment");
                }
            }
        }

        Ok(Some(Self {
            user_id: hiupa.user_id,
            version: hiupa.upd_version,
            usage: hiupa.upd_usage,
            accounts,
        }))
    }
}

/// Derive high-level [`Account`] records with capabilities and history horizon from BPD + UPD.
#[must_use]
pub fn accounts_from_upd(bpd: &Bpd, upd: &Upd) -> Vec<Account> {
    let mut out = Vec::with_capacity(upd.accounts.len());

    for entry in &upd.accounts {
        let key = if let (Some(blz), Some(number)) = (&entry.blz, &entry.account_number) {
            match AccountKey::national(blz.clone(), number, entry.subaccount.clone()) {
                Ok(k) => k,
                Err(_) => match &entry.iban {
                    Some(iban) => AccountKey::iban(iban.clone(), entry.subaccount.clone()),
                    None => continue,
                },
            }
        } else if let Some(iban) = &entry.iban {
            AccountKey::iban(iban.clone(), entry.subaccount.clone())
        } else {
            continue;
        };

        let owner_name = match (&entry.owner_name_1, &entry.owner_name_2) {
            (Some(a), Some(b)) if !b.is_empty() => Some(format!("{a} {b}")),
            (Some(a), _) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };

        let order_allowed =
            |code: &str| upd.usage != 0 || entry.allowed_orders.iter().any(|o| o.code == code);

        let balance = !bpd.hisals.is_empty() && order_allowed("HKSAL");
        let camt = !bpd.hicazs.is_empty() && order_allowed("HKCAZ");
        let mt940 = !bpd.hikazs.is_empty() && order_allowed("HKKAZ");

        let days_stored = if camt {
            bpd.days_stored_camt().or_else(|| bpd.days_stored_mt940())
        } else if mt940 {
            bpd.days_stored_mt940().or_else(|| bpd.days_stored_camt())
        } else {
            bpd.days_stored_camt().or_else(|| bpd.days_stored_mt940())
        };

        out.push(Account {
            key,
            iban: entry.iban.clone(),
            bic: None,
            blz: entry.blz.clone(),
            account_number: entry.account_number.clone(),
            subaccount: entry.subaccount.clone(),
            currency: entry.currency.clone(),
            owner_name,
            product_name: entry.product_name.clone(),
            capabilities: AccountCapabilities {
                balance,
                camt,
                mt940,
                days_stored,
            },
        });
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Currency, Iban};
    use crate::wire::tokenize;

    #[test]
    fn negotiates_versions_strictly_and_selects_camt_descriptor_numerically() {
        let wire = concat!(
            "HIBPA:4:3+12+280:12030000+Test Bank+10+1+300'",
            "HISALS:5:5+1+1+0'",
            "HISALS:6:7+1+1+0'",
            "HICAZS:7:1+1+1+0+90:J:N:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.02:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.10.xsd:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.10:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.9'",
            "HITANS:8:5+1+1+0+N:N:0:910:2:chipTAN:HHD:1.4:chipTAN:6:1:TAN:6:1:N:0:N:J:N:N:N:J:00:2'",
            "HIUPA:9:4+alice+3+0'",
            "HIUPD:10:6+0012345:01:280:12030000+DE89370400440532013000+alice+1+EUR+Alice+Example+Girokonto++HKSAL:1+HKCAZ:1'"
        );
        let segs = tokenize(wire.as_bytes()).unwrap();
        let bpd = Bpd::from_segments(&segs).unwrap().unwrap();
        let upd = Upd::from_segments(&segs).unwrap().unwrap();

        assert_eq!(bpd.negotiate_version(OrderKind::Balance).unwrap(), 7);
        assert_eq!(
            bpd.negotiate_version(OrderKind::CamtTransactions).unwrap(),
            1
        );
        assert!(matches!(
            bpd.negotiate_version(OrderKind::Mt940Transactions),
            Err(FinTSError::VersionMismatch {
                order: OrderKind::Mt940Transactions,
                ..
            })
        ));
        // Only HITANS:5 offered, client implements HKTAN 6..=7 -> VersionMismatch
        assert!(matches!(
            bpd.negotiate_version(OrderKind::Tan),
            Err(FinTSError::VersionMismatch {
                order: OrderKind::Tan,
                ..
            })
        ));

        // .10 > .9 numerically, and non-.xsd beats .xsd on tie
        assert_eq!(
            bpd.select_camt_descriptor(),
            Some("urn:iso:std:iso:20022:tech:xsd:camt.052.001.10")
        );

        let accounts = accounts_from_upd(&bpd, &upd);
        assert_eq!(accounts.len(), 1);
        assert!(accounts[0].capabilities.balance);
        assert!(accounts[0].capabilities.camt);
        assert!(!accounts[0].capabilities.mt940);
        assert_eq!(accounts[0].capabilities.days_stored, Some(90));
        assert_eq!(accounts[0].owner_name.as_deref(), Some("Alice Example"));
    }

    #[test]
    fn bpd_upd_resilience_camt_selection_and_account_derivation_fallbacks() {
        // 1. Bpd::from_segments preserves malformed known param segment as raw without failing
        let segs = tokenize(
            concat!(
                "HIBPA:4:3+12+280:10000000+Test Bank+10+1+300'",
                "HISPAS:5:3+1+1+0+BAD_JN:N'",
                "HICAZS:6:1+1+1+0+90:J:N:urn?:iso?:std?:iso?:20022?:tech?:xsd?:pain.001.001.03:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.01:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.09:urn?:iso?:std?:iso?:20022?:tech?:xsd?:camt.052.001.bad'",
                "HIKAZS:7:7+1+1+0+180:J:N'",
                "HITANS:8:6+1+1+0+N:N:0:922:2:photoTAN:HHD:1.4:photoTAN:6:2:TAN:3:1:1:N:0:0:N:J:00:1:N:3'",
            )
            .as_bytes(),
        )
        .unwrap();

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
}
