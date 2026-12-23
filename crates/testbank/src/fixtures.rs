//! Synthetic BPD/UPD fixtures and configuration for [`crate::TestBank`].

use rs_fints::wire::{Element, RawSegment};

/// Configurable synthetic bank account emitted inside `HIUPD:6`.
#[derive(Debug, Clone)]
pub struct TestAccountFixture {
    /// National account number.
    pub account_number: String,
    /// Optional subaccount discriminator (`Unterkontomerkmal`).
    pub subaccount: Option<String>,
    /// 8-digit Bankleitzahl.
    pub blz: String,
    /// Account IBAN.
    pub iban: String,
    /// Account currency (e.g., `"EUR"`).
    pub currency: String,
    /// Account holder name.
    pub owner_name: String,
    /// Product name (e.g., `"Girokonto"`).
    pub product_name: String,
    /// Allowed FinTS order codes (e.g., `["HKSAL", "HKCAZ", "HKKAZ"]`).
    pub allowed_orders: Vec<String>,
}

/// Configuration driving [`crate::TestBank`] behavior and returned BPD/UPD/status fixtures.
#[derive(Debug, Clone)]
pub struct TestBankConfig {
    /// Bank's 8-digit BLZ.
    pub blz: String,
    /// Bank display name advertised in `HIBPA:3`.
    pub bank_name: String,
    /// Expected user PIN (`9942` returned on mismatch).
    pub expected_pin: String,
    /// System ID returned in `HISYN:4`.
    pub assigned_system_id: String,
    /// BPD version advertised in `HIBPA:3`.
    pub bpd_version: u32,
    /// UPD version advertised in `HIUPA:4` (set `0` to test UPD v0 exclusion).
    pub upd_version: u32,
    /// UPD usage indicator (`0` = exhaustive, `1` = non-exhaustive).
    pub upd_usage: u16,
    /// Security functions returned in `3920` (`HIRMS`).
    pub allowed_security_functions: Vec<String>,
    /// Optional changed user ID emitted via `3072` (`HIRMG`).
    pub changed_user_id: Option<String>,
    /// Optional extra `3xxx` warning notice `(code, text)` emitted in `HIRMG`.
    pub extra_notice: Option<(String, String)>,
    /// Accounts emitted as `HIUPD:6` segments.
    pub accounts: Vec<TestAccountFixture>,
    /// Whether `HISPAS:3` allows national account fields inside `KTI`.
    pub national_account_allowed: bool,
    /// CAMT.052 descriptors advertised in `HICAZS:1`.
    pub camt_descriptors: Vec<String>,
    /// Days stored advertised in `HICAZS:1` / `HIKAZS:7`.
    pub days_stored: u32,
}

impl Default for TestBankConfig {
    fn default() -> Self {
        Self {
            blz: "12030000".into(),
            bank_name: "Synthetic TestBank AG".into(),
            expected_pin: "12345".into(),
            assigned_system_id: "TESTBANK-SYS-0001".into(),
            bpd_version: 24,
            upd_version: 7,
            upd_usage: 0,
            allowed_security_functions: vec!["921".into(), "922".into()],
            changed_user_id: None,
            extra_notice: None,
            accounts: vec![TestAccountFixture {
                account_number: "0012345678".into(),
                subaccount: Some("00".into()),
                blz: "12030000".into(),
                iban: "DE89370400440532013000".into(),
                currency: "EUR".into(),
                owner_name: "Test Owner".into(),
                product_name: "Girokonto".into(),
                allowed_orders: vec!["HKSAL".into(), "HKCAZ".into(), "HKKAZ".into()],
            }],
            national_account_allowed: false,
            camt_descriptors: vec![
                "urn:iso:std:iso:20022:tech:xsd:camt.052.001.02".into(),
                "urn:iso:std:iso:20022:tech:xsd:camt.052.001.08".into(),
            ],
            days_stored: 90,
        }
    }
}

impl TestBankConfig {
    /// Override the UPD version (use `0` to verify UPD v0 non-persistence).
    #[must_use]
    pub fn with_upd_version(mut self, version: u32) -> Self {
        self.upd_version = version;
        self
    }

    /// Configure a `3072` user-ID change notice.
    #[must_use]
    pub fn with_changed_user_id(mut self, new_user_id: impl Into<String>) -> Self {
        self.changed_user_id = Some(new_user_id.into());
        self
    }

    /// Override the expected PIN.
    #[must_use]
    pub fn with_expected_pin(mut self, pin: impl Into<String>) -> Self {
        self.expected_pin = pin.into();
        self
    }

    /// Configure an extra `3xxx` notice in `HIRMG`.
    #[must_use]
    pub fn with_extra_notice(mut self, code: impl Into<String>, text: impl Into<String>) -> Self {
        self.extra_notice = Some((code.into(), text.into()));
        self
    }

    /// Build the BPD segments for this bank configuration starting at `next_seg_num`.
    pub fn build_bpd_segments(&self, next_seg_num: &mut u16) -> Vec<RawSegment> {
        let mut segs = Vec::new();
        let alloc = |n: &mut u16| {
            let cur = *n;
            *n += 1;
            cur
        };

        // HIBPA:3
        segs.push(RawSegment::new(
            "HIBPA",
            alloc(next_seg_num),
            3,
            vec![
                Element::text(self.bpd_version.to_string()),
                Element::group(vec![Element::text("280"), Element::text(self.blz.as_str())]),
                Element::text(self.bank_name.as_str()),
                Element::text("10"),
                Element::text("1"),
                Element::group(vec![Element::text("220"), Element::text("300")]),
                Element::text("2048"),
                Element::text("60"),
                Element::text("600"),
            ],
        ));

        // HIKOM:4
        segs.push(RawSegment::new(
            "HIKOM",
            alloc(next_seg_num),
            4,
            vec![
                Element::group(vec![Element::text("280"), Element::text(self.blz.as_str())]),
                Element::text("1"),
                Element::group(vec![
                    Element::text("3"),
                    Element::text("https://testbank.invalid/fints"),
                    Element::Empty,
                    Element::text("MIM"),
                    Element::text("1"),
                ]),
            ],
        ));

        // HIPINS:1
        segs.push(RawSegment::new(
            "HIPINS",
            alloc(next_seg_num),
            1,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![
                    Element::text("5"),
                    Element::text("20"),
                    Element::text("6"),
                    Element::text("Anmeldename"),
                    Element::text("Kunden-ID"),
                    Element::text("HKSAL"),
                    Element::text("N"),
                    Element::text("HKCAZ"),
                    Element::text("J"),
                    Element::text("HKKAZ"),
                    Element::text("N"),
                    Element::text("HKTAB"),
                    Element::text("N"),
                ]),
            ],
        ));

        // HITANS:6 (stride 20)
        segs.push(RawSegment::new(
            "HITANS",
            alloc(next_seg_num),
            6,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("0"),
                    // Method 922: photoTAN (20 fields)
                    Element::text("922"),
                    Element::text("2"),
                    Element::text("photoTAN"),
                    Element::text("HHD"),
                    Element::text("1.4"),
                    Element::text("photoTAN Verfahren"),
                    Element::text("6"),
                    Element::text("1"),
                    Element::text("TAN"),
                    Element::text("6"),
                    Element::text("N"),
                    Element::text("0"),
                    Element::text("J"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("J"),
                    Element::text("00"),
                    Element::text("0"),
                    Element::text("0"),
                ]),
            ],
        ));

        // HITANS:7 (stride 25, decoupled pushTAN 921 + photoTAN 922)
        segs.push(RawSegment::new(
            "HITANS",
            alloc(next_seg_num),
            7,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("0"),
                    // Method 921: decoupled pushTAN (25 fields)
                    Element::text("921"),
                    Element::text("2"),
                    Element::text("pushTAN"),
                    Element::text("Decoupled"),
                    Element::text("1.0"),
                    Element::text("App Freigabe"),
                    Element::text("6"),
                    Element::text("1"),
                    Element::text("TAN"),
                    Element::text("6"),
                    Element::text("N"),
                    Element::text("0"),
                    Element::text("J"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("00"),
                    Element::text("2"),
                    Element::text("5"),
                    Element::text("30"),
                    Element::text("5"),
                    Element::text("2"),
                    Element::text("J"),
                    Element::text("J"),
                    // Method 922: photoTAN (19 fields, trailing decoupled fields omitted)
                    Element::text("922"),
                    Element::text("2"),
                    Element::text("photoTAN"),
                    Element::text("HHD"),
                    Element::text("1.4"),
                    Element::text("photoTAN Verfahren"),
                    Element::text("6"),
                    Element::text("1"),
                    Element::text("TAN"),
                    Element::text("6"),
                    Element::text("N"),
                    Element::text("0"),
                    Element::text("J"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("J"),
                    Element::text("00"),
                    Element::text("0"),
                ]),
            ],
        ));

        // HISPAS:3
        let nat_flag = if self.national_account_allowed {
            "J"
        } else {
            "N"
        };
        segs.push(RawSegment::new(
            "HISPAS",
            alloc(next_seg_num),
            3,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![
                    Element::text("J"),
                    Element::text(nat_flag),
                    Element::text("J"),
                    Element::text("urn:iso:std:iso:20022:tech:xsd:pain.001.001.03"),
                ]),
            ],
        ));

        // HISALS:5 and HISALS:7
        segs.push(RawSegment::new(
            "HISALS",
            alloc(next_seg_num),
            5,
            vec![Element::text("1"), Element::text("1"), Element::text("0")],
        ));
        segs.push(RawSegment::new(
            "HISALS",
            alloc(next_seg_num),
            7,
            vec![Element::text("1"), Element::text("1"), Element::text("0")],
        ));

        // HICAZS:1
        let mut camt_params = vec![
            Element::text(self.days_stored.to_string()),
            Element::text("J"),
            Element::text("N"),
        ];
        for desc in &self.camt_descriptors {
            camt_params.push(Element::text(desc.as_str()));
        }
        segs.push(RawSegment::new(
            "HICAZS",
            alloc(next_seg_num),
            1,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(camt_params),
            ],
        ));

        // HIKAZS:7
        segs.push(RawSegment::new(
            "HIKAZS",
            alloc(next_seg_num),
            7,
            vec![
                Element::text("1"),
                Element::text("1"),
                Element::text("0"),
                Element::group(vec![
                    Element::text(self.days_stored.to_string()),
                    Element::text("J"),
                    Element::text("N"),
                ]),
            ],
        ));

        // HITABS:5
        segs.push(RawSegment::new(
            "HITABS",
            alloc(next_seg_num),
            5,
            vec![Element::text("1"), Element::text("1"), Element::text("0")],
        ));

        segs
    }

    /// Build `HIUPA:4` and `HIUPD:6` segments for `user_id` starting at `next_seg_num`.
    pub fn build_upd_segments(&self, user_id: &str, next_seg_num: &mut u16) -> Vec<RawSegment> {
        let mut segs = Vec::new();
        let alloc = |n: &mut u16| {
            let cur = *n;
            *n += 1;
            cur
        };

        segs.push(RawSegment::new(
            "HIUPA",
            alloc(next_seg_num),
            4,
            vec![
                Element::text(user_id),
                Element::text(self.upd_version.to_string()),
                Element::text(self.upd_usage.to_string()),
            ],
        ));

        for acct in &self.accounts {
            let mut elems = vec![
                Element::group(vec![
                    Element::text(acct.account_number.as_str()),
                    acct.subaccount
                        .as_deref()
                        .map_or(Element::Empty, Element::text),
                    Element::text("280"),
                    Element::text(acct.blz.as_str()),
                ]),
                Element::text(acct.iban.as_str()),
                Element::text(user_id),
                Element::text("1"),
                Element::text(acct.currency.as_str()),
                Element::text(acct.owner_name.as_str()),
                Element::Empty,
                Element::text(acct.product_name.as_str()),
                Element::Empty,
            ];
            for order in &acct.allowed_orders {
                elems.push(Element::group(vec![
                    Element::text(order.as_str()),
                    Element::text("1"),
                ]));
            }
            segs.push(RawSegment::new("HIUPD", alloc(next_seg_num), 6, elems));
        }

        segs
    }
}
