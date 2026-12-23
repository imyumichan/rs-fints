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

/// Configurable synthetic TAN medium returned inside `HITAB:4/5`.
#[derive(Debug, Clone)]
pub struct TestTanMediumFixture {
    /// TAN medium class (`"M"` mobile, `"G"` generator, `"A"` all).
    pub class: String,
    /// Status code (`1` = active, `2` = available, `0` = used).
    pub status: u8,
    /// Optional security function code (e.g., `"921"`).
    pub security_function: Option<String>,
    /// Medium designation (`Bezeichnung des TAN-Mediums`).
    pub name: String,
    /// Optional masked mobile number.
    pub mobile_masked: Option<String>,
}

/// Synthetic SCA challenge behavior used by [`crate::TestBank`] on normal dialog `open()`.
#[derive(Debug, Clone)]
pub enum LoginScaMode {
    /// Bank grants immediate `3076` SCA exemption.
    Exempt,
    /// Bank issues a `0030` manual TAN challenge with optional `HHD_UC` bytes and retryable `9941`.
    ManualTan {
        /// Expected TAN string to accept.
        expected_tan: String,
        /// Challenge text emitted in `HITAN` DE 4.
        challenge_text: String,
        /// Optional raw `HHD_UC` binary payload emitted in `HITAN` DE 5.
        hhduc: Option<Vec<u8>>,
        /// Number of wrong TAN attempts before locking with `9931` + `9800`.
        max_wrong_attempts: u32,
    },
    /// Bank issues a `3955` decoupled pushTAN challenge that stays `3956` for `pending_polls`
    /// status polls before succeeding with `0020`.
    DecoupledPushTan {
        /// Number of `HKTAN` status polls returning `3956` before approval (`0020`).
        pending_polls: u32,
        /// Challenge text emitted in `HITAN` DE 4.
        challenge_text: String,
    },
}

/// Build a binary `HHD_UC` matrix-code payload (`[mime_len][mime][data_len][image]`).
#[must_use]
pub fn build_matrix_hhduc(mime_type: &str, image_bytes: &[u8]) -> Vec<u8> {
    let mime_bytes = mime_type.as_bytes();
    let mut out = Vec::with_capacity(4 + mime_bytes.len() + image_bytes.len());
    out.extend_from_slice(&(mime_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(mime_bytes);
    out.extend_from_slice(&(image_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(image_bytes);
    out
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
    /// SCA challenge mode applied during normal dialog `open()`.
    pub login_sca: LoginScaMode,
    /// Registered TAN media returned in `HITAB:4/5`.
    pub tan_media: Vec<TestTanMediumFixture>,
    /// `HITANS:7` `max_polls` advertised for decoupled pushTAN (`921`).
    pub decoupled_max_polls: u32,
    /// Whether `HITANS` advertises `cancel_allowed = true` (`"J"`).
    pub cancel_allowed: bool,
    /// Whether BPD includes `HITABS:5` (set `false` to test `VersionMismatch` on `HKTAB`).
    pub advertise_hitabs: bool,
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
            login_sca: LoginScaMode::Exempt,
            tan_media: vec![
                TestTanMediumFixture {
                    class: "M".into(),
                    status: 1,
                    security_function: Some("921".into()),
                    name: "iPhone-Push".into(),
                    mobile_masked: Some("+49****890".into()),
                },
                TestTanMediumFixture {
                    class: "G".into(),
                    status: 1,
                    security_function: Some("922".into()),
                    name: "photoTAN-Reader".into(),
                    mobile_masked: None,
                },
            ],
            decoupled_max_polls: 30,
            cancel_allowed: true,
            advertise_hitabs: true,
        }
    }
}

impl TestBankConfig {
    /// Override the bank's 8-digit BLZ (also updates default account BLZ).
    #[must_use]
    pub fn with_blz(mut self, blz: impl Into<String>) -> Self {
        let blz = blz.into();
        for acct in &mut self.accounts {
            acct.blz = blz.clone();
        }
        self.blz = blz;
        self
    }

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

    /// Configure the SCA challenge behavior on dialog `open()`.
    #[must_use]
    pub fn with_login_sca(mut self, mode: LoginScaMode) -> Self {
        self.login_sca = mode;
        self
    }

    /// Override `HITANS:7` `max_polls` advertised for decoupled pushTAN (`921`).
    #[must_use]
    pub fn with_decoupled_max_polls(mut self, max_polls: u32) -> Self {
        self.decoupled_max_polls = max_polls;
        self
    }

    /// Configure whether `HITANS` advertises `cancel_allowed = true`.
    #[must_use]
    pub fn with_cancel_allowed(mut self, allowed: bool) -> Self {
        self.cancel_allowed = allowed;
        self
    }

    /// Configure whether BPD advertises `HITABS:5`.
    #[must_use]
    pub fn with_advertise_hitabs(mut self, advertise: bool) -> Self {
        self.advertise_hitabs = advertise;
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

        let cancel_flag = if self.cancel_allowed { "J" } else { "N" };
        let max_polls_str = self.decoupled_max_polls.to_string();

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
                    Element::text(cancel_flag),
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
                    Element::text(cancel_flag),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("N"),
                    Element::text("00"),
                    Element::text("2"),
                    Element::text("5"),
                    Element::text(max_polls_str.as_str()),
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
                    Element::text(cancel_flag),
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
        if self.advertise_hitabs {
            segs.push(RawSegment::new(
                "HITABS",
                alloc(next_seg_num),
                5,
                vec![Element::text("1"), Element::text("1"), Element::text("0")],
            ));
        }

        segs
    }

    /// Build a `HITAB:4/5` segment listing all configured [`TestTanMediumFixture`] entries.
    #[must_use]
    pub fn build_hitab_segment(&self, seg_num: u16, version: u16, ref_num: u16) -> RawSegment {
        let mut elems = vec![Element::text("0")];
        for m in &self.tan_media {
            elems.push(Element::group(vec![
                Element::text(m.class.as_str()),
                Element::text(m.status.to_string()),
                m.security_function
                    .as_deref()
                    .map_or(Element::Empty, Element::text),
                Element::Empty,
                Element::Empty,
                Element::Empty,
                Element::text("20240101"),
                Element::text("20281231"),
                Element::Empty,
                Element::text(m.name.as_str()),
                m.mobile_masked
                    .as_deref()
                    .map_or(Element::Empty, Element::text),
            ]));
        }
        RawSegment::new("HITAB", seg_num, version, elems).with_reference(ref_num)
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
