//! Public error formatting, validated domain types, bank directory CSV loading,
//! and quirk pipeline integration tests.

use std::io;
use std::sync::Arc;

use jiff::civil::Date;
use rs_fints::{
    AccountKey, BankConfig, BankDirectory, BankError, Bic, Blz, Credentials, CsvBankDirectory,
    Currency, DateRange, ErrorCategory, FinTSError, Iban, OrderKind, Pin, ProductId,
    ProductVersion, Quirk, QuirkPipeline, ReturnCode, ReturnCodeScope, SecurityFunction, SystemId,
    TransportError, TransportErrorKind, UserId,
};

#[test]
fn order_kind_and_transport_error_kind_display_cover_all_variants() {
    let order_cases = [
        (OrderKind::Balance, "HKSAL (Balance)"),
        (OrderKind::CamtTransactions, "HKCAZ (CAMT Transactions)"),
        (OrderKind::Mt940Transactions, "HKKAZ (MT940 Transactions)"),
        (OrderKind::TanMedia, "HKTAB (TAN Media)"),
        (OrderKind::SepaAccounts, "HKSPA (SEPA Accounts)"),
        (OrderKind::Tan, "HKTAN (TAN)"),
    ];
    for (kind, expected) in order_cases {
        assert_eq!(format!("{kind}"), expected);
    }

    let transport_cases = [
        (TransportErrorKind::Dns, "DNS resolution error"),
        (TransportErrorKind::Connect, "connection error"),
        (TransportErrorKind::Tls, "TLS error"),
        (TransportErrorKind::Timeout, "request timed out"),
        (TransportErrorKind::HttpStatus(502), "HTTP status 502"),
        (
            TransportErrorKind::RedirectBlocked(302),
            "HTTP redirect 302 blocked",
        ),
        (
            TransportErrorKind::InsecureUrl,
            "insecure non-HTTPS URL rejected",
        ),
        (
            TransportErrorKind::Base64Decode,
            "response Base64 decode failed",
        ),
        (TransportErrorKind::Other, "transport error"),
    ];
    for (kind, expected) in transport_cases {
        assert_eq!(format!("{kind}"), expected);
        let err = TransportError::new(kind, "detail");
        assert_eq!(format!("{err}"), format!("{expected}: detail"));
    }
}

#[test]
fn bank_error_all_codes_accessor_returns_all_reported_codes() {
    let primary = ReturnCode {
        code: "9942".into(),
        text: "PIN ungültig".into(),
        scope: ReturnCodeScope::Message,
        reference_element: None,
        parameters: vec![],
    };
    let secondary = ReturnCode {
        code: "9800".into(),
        text: "Dialog abgebrochen".into(),
        scope: ReturnCodeScope::Message,
        reference_element: None,
        parameters: vec![],
    };
    let bank_err = BankError {
        primary: primary.clone(),
        category: ErrorCategory::WrongPin,
        all_codes: vec![primary.clone(), secondary.clone()],
    };

    assert_eq!(bank_err.all_codes(), &[primary, secondary]);
    assert!(format!("{bank_err}").contains("9942"));
}

#[test]
fn domain_types_display_debug_conversions_and_validation_errors() {
    // Display for Blz, Bic, Iban, ProductId, ProductVersion, SecurityFunction, Currency
    let blz = Blz::new("12030000").unwrap();
    assert_eq!(format!("{blz}"), "12030000");

    let bic = Bic::new("byladem1001").unwrap();
    assert_eq!(format!("{bic}"), "BYLADEM1001");

    let iban = Iban::new("de89 3704 0044 0532 0130 00").unwrap();
    assert_eq!(format!("{iban}"), "DE89370400440532013000");

    let sf = SecurityFunction::new("921").unwrap();
    assert_eq!(format!("{sf}"), "921");

    let ccy = Currency::new("eur").unwrap();
    assert_eq!(format!("{ccy}"), "EUR");

    // ProductId and ProductVersion Display, TryFrom<String>, and From<T> for String
    let pid = ProductId::try_from("MYAPP0001".to_owned()).unwrap();
    assert_eq!(format!("{pid}"), "MYAPP0001");
    assert_eq!(String::from(pid), "MYAPP0001");

    let pver = ProductVersion::try_from("1.2.3".to_owned()).unwrap();
    assert_eq!(format!("{pver}"), "1.2.3");
    assert_eq!(String::from(pver), "1.2.3");

    // SystemId Debug distinguishes unassigned sentinel vs redacted assigned ID
    let unassigned = SystemId::unassigned();
    assert!(unassigned.is_unassigned());
    assert_eq!(format!("{unassigned:?}"), "SystemId(0)");

    let assigned = SystemId::new("SECRET-SYS-ID").unwrap();
    assert!(!assigned.is_unassigned());
    assert_eq!(format!("{assigned:?}"), "SystemId(****)");

    // Validation errors
    for bad_uid in ["", "   "] {
        assert!(matches!(
            UserId::new(bad_uid),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    for bad_sys in ["", "  \t "] {
        assert!(matches!(
            SystemId::new(bad_sys),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    let oversized_pid = "A".repeat(ProductId::MAX_LEN + 1);
    for bad_pid in ["", "   ", oversized_pid.as_str()] {
        assert!(matches!(
            ProductId::new(bad_pid),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    let oversized_pver = "1".repeat(ProductVersion::MAX_LEN + 1);
    for bad_pver in ["", "   ", oversized_pver.as_str()] {
        assert!(matches!(
            ProductVersion::new(bad_pver),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    for bad_ccy in ["", "EU", "EURO", "EU1", "123", "E$R"] {
        assert!(matches!(
            Currency::new(bad_ccy),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    for bad_bic in ["BYLA-100", "BYLADEM100!"] {
        assert!(matches!(
            Bic::new(bad_bic),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    for bad_sf in ["", "9999", "abc"] {
        assert!(matches!(
            SecurityFunction::new(bad_sf),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    for empty_acct in ["", "   "] {
        assert!(matches!(
            AccountKey::national(blz.clone(), empty_acct, None),
            Err(FinTSError::InvalidConfig(_))
        ));
    }

    assert!(matches!(
        DateRange::new(
            Some(Date::constant(2026, 5, 10)),
            Some(Date::constant(2026, 5, 1)),
        ),
        Err(FinTSError::InvalidConfig(_))
    ));

    assert!(matches!(
        BankConfig::new(blz, "   "),
        Err(FinTSError::InvalidConfig(_))
    ));

    // Credentials::with_customer_id and effective_customer_id
    let uid = UserId::new("login-user").unwrap();
    let cid = UserId::new("customer-99").unwrap();
    let pin = Pin::new("12345").unwrap();

    let creds_default = Credentials::new(uid.clone(), pin.clone());
    assert_eq!(creds_default.effective_customer_id(), &uid);

    let creds_with_cid = Credentials::new(uid, pin).with_customer_id(cid.clone());
    assert_eq!(creds_with_cid.effective_customer_id(), &cid);
    let creds_dbg = format!("{creds_with_cid:?}");
    assert!(!creds_dbg.contains("login-user"));
    assert!(!creds_dbg.contains("customer-99"));
    assert!(!creds_dbg.contains("12345"));
}

struct FailingReader;

impl io::Read for FailingReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::other("simulated disk read error"))
    }
}

#[test]
fn csv_bank_directory_handles_io_errors_short_rows_empty_state_and_column_fallbacks() {
    // 1. Reader returning Err maps to FinTSError::Parse
    let err = CsvBankDirectory::from_reader(FailingReader).unwrap_err();
    assert!(matches!(err, FinTSError::Parse(ref m) if m.contains("simulated disk read error")));

    // 2. Empty / comment-only / short-row CSV produces is_empty() == true
    let empty_csv = concat!(
        "\n",
        "# comment line\n",
        "only;two\n",
        "three;cols;here\n",
        "notablz;col1;col2;https://ignored.example/fints\n",
        "12030000;BYLADEM1001;NoHttps;http://insecure.example/fints\n",
    );
    let empty_dir = CsvBankDirectory::from_reader(empty_csv.as_bytes()).unwrap();
    assert!(empty_dir.is_empty());
    assert_eq!(empty_dir.len(), 0);

    // 3. Multi-column row with BLZ in col 0 falls back to cols[1] for name and scans cols[1..] for BIC
    let fallback_csv = concat!(
        "# header\n",
        "short;row\n",
        "10010010;Postbank Berlin;Berlin;not-a-bic;PBNKDEFFXXX;https://hbci.postbank.example/fints\n",
        "12030000;BYLADEM1001;DKB;https://fints.dkb.example/fints\n",
    );
    let dir = CsvBankDirectory::from_reader(fallback_csv.as_bytes()).unwrap();
    assert!(!dir.is_empty());
    assert_eq!(dir.len(), 2);

    let postbank = dir.lookup(&Blz::new("10010010").unwrap()).unwrap();
    assert_eq!(postbank.name, "Postbank Berlin");
    assert_eq!(postbank.bic.as_ref().map(Bic::as_str), Some("PBNKDEFFXXX"));
    assert_eq!(postbank.fints_url, "https://hbci.postbank.example/fints");

    let dkb = dir.lookup(&Blz::new("12030000").unwrap()).unwrap();
    assert_eq!(dkb.name, "DKB");
    assert_eq!(dkb.bic.as_ref().map(Bic::as_str), Some("BYLADEM1001"));
    assert_eq!(dir.lookup(&Blz::new("99999999").unwrap()), None);
}

struct NoopTestQuirk;

impl Quirk for NoopTestQuirk {
    fn name(&self) -> &'static str {
        "noop-test-quirk"
    }
}

#[test]
fn quirk_pipeline_debug_default_passthrough_and_tolerant_framing_edge_cases() {
    // 1. Default Quirk trait methods pass raw, unwrapped, and outgoing bytes through unchanged
    let noop_pipeline = QuirkPipeline::empty().with_quirk(Arc::new(NoopTestQuirk));
    assert_eq!(
        noop_pipeline.apply_raw_response(b"raw-bytes".to_vec()),
        b"raw-bytes"
    );
    assert_eq!(
        noop_pipeline.apply_unwrapped_response(b"inner-bytes".to_vec()),
        b"inner-bytes"
    );
    assert_eq!(
        noop_pipeline.apply_outgoing_request(b"out-bytes".to_vec()),
        b"out-bytes"
    );

    // 2. QuirkPipeline Debug formats both TolerantFramingQuirk and custom quirk names
    let combined = QuirkPipeline::default_tolerant().with_quirk(Arc::new(NoopTestQuirk));
    let dbg = format!("{combined:?}");
    assert!(dbg.contains("QuirkPipeline"));
    assert!(dbg.contains("tolerant-framing"));
    assert!(dbg.contains("noop-test-quirk"));

    // 3. TolerantFramingQuirk normalizes both Stage 1 (raw) and Stage 2 (unwrapped) and handles empty input
    assert_eq!(
        combined.apply_unwrapped_response(b"\t\nHIRMG:2:2+0010::OK\0 ".to_vec()),
        b"HIRMG:2:2+0010::OK'"
    );
    assert_eq!(combined.apply_raw_response(b" \r\n\0 ".to_vec()), b"");
    assert_eq!(
        combined.apply_outgoing_request(b"HNHBK:1:3'".to_vec()),
        b"HNHBK:1:3'"
    );
}
