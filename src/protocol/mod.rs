//! Sans-I/O FinTS 3.0 protocol core, [`BankClient`], and [`DialogCore`].

pub mod params;
pub mod session;
pub mod tan;

use std::collections::HashMap;
use std::sync::Arc;

use zeroize::Zeroizing;

use crate::banks::quirks::QuirkPipeline;
use crate::banks::{BankConfig, BankProfile};
use crate::error::{FinTSError, Result};
use crate::return_code::ResponseCodes;
use crate::secret::Tan;
use crate::segments::dialog::encode_hkend;
use crate::transport::Transport;
use crate::types::{
    Blz, Clock, Credentials, ProductId, ProductVersion, SecurityFunction, SystemClock, SystemId,
};
use crate::wire::envelope::{
    EnvelopeConfig, generate_control_ref, unwrap_pin_tan_with_inner_transform, wrap_pin_tan,
};
use crate::wire::{Element, RawSegment};

/// Outgoing FinTS business segment codes permitted on read-only dialogs.
///
/// Any outgoing segment outside this allowlist (for example SEPA transfer orders such as
/// `HKCCS`, `HKIPZ`, `HKCCM`, or `HKCSE`) is rejected by [`DialogCore::exchange_with_quirks`]
/// with [`FinTSError::ReadOnlyViolation`] before envelope wrapping or transport I/O.
pub const READ_ONLY_ALLOWED_SEGMENTS: &[&str] = &[
    "HKIDN", // Identification
    "HKVVB", // Processing preparation
    "HKSYN", // Synchronisation
    "HKEND", // Dialog end
    "HKTAN", // Two-step TAN control
    "HKTAB", // TAN media discovery
    "HKSPA", // SEPA account discovery
    "HKSAL", // Account balance query
    "HKCAZ", // CAMT.052 statement query
    "HKKAZ", // MT940/MT942 statement query
];

/// Returns `true` if `code` is permitted as an outgoing business segment on a read-only dialog.
#[must_use]
pub fn is_read_only_segment(code: &str) -> bool {
    READ_ONLY_ALLOWED_SEGMENTS.contains(&code)
}

fn validate_read_only_segments(business_segments: &[RawSegment]) -> Result<()> {
    for seg in business_segments {
        if !is_read_only_segment(&seg.code) {
            return Err(FinTSError::ReadOnlyViolation {
                segment: seg.code.clone(),
            });
        }
        if seg.code == "HKTAN"
            && let Some(order_code) = seg
                .element(1)
                .and_then(Element::as_text)
                .filter(|s| !s.is_empty())
            && !is_read_only_segment(order_code)
        {
            return Err(FinTSError::ReadOnlyViolation {
                segment: order_code.to_owned(),
            });
        }
    }
    Ok(())
}

/// Configured FinTS 3.0 client bound to a registered product, bank endpoint, profile, and transport.
#[derive(Clone)]
pub struct BankClient {
    product_id: ProductId,
    product_version: ProductVersion,
    bank: BankConfig,
    profile: BankProfile,
    quirks: QuirkPipeline,
    transport: Arc<dyn Transport>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for BankClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BankClient")
            .field("product_id", &self.product_id)
            .field("product_version", &self.product_version)
            .field("bank", &self.bank)
            .field("profile", &self.profile)
            .field("quirks", &self.quirks)
            .finish_non_exhaustive()
    }
}

impl BankClient {
    /// Start building a [`BankClient`] with validated product metadata and bank configuration.
    ///
    /// The builder uses [`BankConfig::effective_profile`] (the generic
    /// [`crate::banks::default_profile`] unless a profile is set), installs
    /// [`QuirkPipeline::default_tolerant`], and uses [`SystemClock`]. With the default `http`
    /// feature enabled, calling [`BankClientBuilder::build`] without
    /// [`BankClientBuilder::with_transport`] automatically constructs a hardened `HttpTransport`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use rs_fints::{
    ///     BankClient, BankConfig, Blz, BoxFuture, ProductId, ProductVersion, Transport,
    ///     TransportError, TransportErrorKind,
    /// };
    ///
    /// struct StubTransport;
    /// impl Transport for StubTransport {
    ///     fn exchange<'a>(
    ///         &'a self,
    ///         _url: &'a str,
    ///         _msg: &'a [u8],
    ///     ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
    ///         Box::pin(async { Err(TransportError::new(TransportErrorKind::Other, "stub")) })
    ///     }
    /// }
    ///
    /// let bank = BankConfig::new(Blz::new("12030000")?, "https://fints.example/fints")?;
    /// let client = BankClient::builder(
    ///     ProductId::new("MYAPP0001")?,
    ///     ProductVersion::new("1.0")?,
    ///     bank,
    /// )
    /// .with_transport(Arc::new(StubTransport))
    /// .build()?;
    ///
    /// assert_eq!(client.profile().id, "default");
    /// # Ok::<(), rs_fints::FinTSError>(())
    /// ```
    #[must_use]
    pub fn builder(
        product_id: ProductId,
        product_version: ProductVersion,
        bank: BankConfig,
    ) -> BankClientBuilder {
        BankClientBuilder {
            product_id,
            product_version,
            profile: bank.effective_profile(),
            bank,
            quirks: QuirkPipeline::default_tolerant(),
            transport: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// Configured FinTS Product ID.
    #[must_use]
    pub fn product_id(&self) -> &ProductId {
        &self.product_id
    }

    /// Configured application product version.
    #[must_use]
    pub fn product_version(&self) -> &ProductVersion {
        &self.product_version
    }

    /// Bank endpoint configuration.
    #[must_use]
    pub fn bank(&self) -> &BankConfig {
        &self.bank
    }

    /// Target bank's 8-digit Bankleitzahl.
    #[must_use]
    pub fn blz(&self) -> &Blz {
        &self.bank.blz
    }

    /// Target bank's FinTS endpoint URL.
    #[must_use]
    pub fn url(&self) -> &str {
        &self.bank.url
    }

    /// Effective declarative [`BankProfile`].
    #[must_use]
    pub fn profile(&self) -> &BankProfile {
        &self.profile
    }

    /// Configured 3-stage [`QuirkPipeline`].
    #[must_use]
    pub fn quirks(&self) -> &QuirkPipeline {
        &self.quirks
    }

    /// Configured async [`Transport`].
    #[must_use]
    pub fn transport(&self) -> &dyn Transport {
        self.transport.as_ref()
    }

    /// Configured wall-clock source.
    #[must_use]
    pub fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }
}

/// Builder for [`BankClient`].
pub struct BankClientBuilder {
    product_id: ProductId,
    product_version: ProductVersion,
    bank: BankConfig,
    profile: BankProfile,
    quirks: QuirkPipeline,
    transport: Option<Arc<dyn Transport>>,
    clock: Arc<dyn Clock>,
}

impl BankClientBuilder {
    /// Supply the async [`Transport`] implementation used for FinTS message exchanges.
    #[must_use]
    pub fn with_transport(mut self, transport: Arc<dyn Transport>) -> Self {
        self.transport = Some(transport);
        self
    }

    /// Set the [`BankProfile`] for this client, replacing the `BankConfig` profile.
    #[must_use]
    pub fn with_profile(mut self, profile: BankProfile) -> Self {
        self.profile = profile;
        self
    }

    /// Override the default tolerant [`QuirkPipeline`].
    #[must_use]
    pub fn with_quirks(mut self, quirks: QuirkPipeline) -> Self {
        self.quirks = quirks;
        self
    }

    /// Supply a deterministic [`Clock`] implementation (useful for tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Build the [`BankClient`].
    ///
    /// When the `http` feature is enabled and no custom transport was configured via
    /// [`Self::with_transport`], defaults to a fresh `HttpTransport`. When `http` is
    /// disabled and no transport was supplied, returns [`FinTSError::InvalidConfig`].
    pub fn build(self) -> Result<BankClient> {
        let transport: Arc<dyn Transport> = match self.transport {
            Some(t) => t,
            None => {
                #[cfg(feature = "http")]
                {
                    Arc::new(crate::transport::HttpTransport::new()?)
                }
                #[cfg(not(feature = "http"))]
                {
                    return Err(FinTSError::InvalidConfig("no transport configured".into()));
                }
            }
        };

        Ok(BankClient {
            product_id: self.product_id,
            product_version: self.product_version,
            bank: self.bank,
            profile: self.profile,
            quirks: self.quirks,
            transport,
            clock: self.clock,
        })
    }
}

/// Decoded FinTS response produced by [`DialogCore::exchange_with_quirks`].
#[derive(Debug, Clone)]
pub struct ExchangeResponse {
    /// Dialog ID echoed or assigned by the bank.
    pub dialog_id: String,
    /// Message sequence number echoed by the bank.
    pub message_number: u32,
    /// Unwrapped inner segments from `HNVSD`.
    pub segments: Vec<RawSegment>,
    /// Parsed `HIRMG`/`HIRMS` return codes.
    pub codes: ResponseCodes,
}

/// Low-level FinTS dialog wire state shared across sync and normal dialogs.
#[derive(Debug, Clone)]
pub struct DialogCore {
    dialog_id: String,
    next_message_number: u32,
    security_function: SecurityFunction,
    system_id: SystemId,
    ended: bool,
}

impl DialogCore {
    /// Initialize a fresh [`DialogCore`] (`dialog_id = "0"`, `next_message_number = 1`).
    #[must_use]
    pub fn new(system_id: SystemId, security_function: SecurityFunction) -> Self {
        Self {
            dialog_id: "0".to_owned(),
            next_message_number: 1,
            security_function,
            system_id,
            ended: false,
        }
    }

    /// Reconstruct an active [`DialogCore`] from a thawed [`crate::PausedDialog`].
    #[must_use]
    pub fn from_paused(
        dialog_id: String,
        next_message_number: u32,
        security_function: SecurityFunction,
        system_id: SystemId,
    ) -> Self {
        Self {
            dialog_id,
            next_message_number,
            security_function,
            system_id,
            ended: false,
        }
    }

    /// Active FinTS dialog ID (`"0"` before bank assignment).
    #[must_use]
    pub fn dialog_id(&self) -> &str {
        &self.dialog_id
    }

    /// Next 1-based message sequence number that will be sent.
    #[must_use]
    pub fn next_message_number(&self) -> u32 {
        self.next_message_number
    }

    /// Security function configured for this dialog (`"999"` or two-step `"9xx"`).
    #[must_use]
    pub fn security_function(&self) -> &SecurityFunction {
        &self.security_function
    }

    /// System ID used in this dialog's `HNSHK`/`HNVSK` headers.
    #[must_use]
    pub fn system_id(&self) -> &SystemId {
        &self.system_id
    }

    /// Returns `true` if the dialog has already ended or been aborted by the bank (`9800`).
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// Mark this dialog as ended without transmitting `HKEND`.
    pub fn mark_ended(&mut self) {
        self.ended = true;
    }

    /// Execute one FinTS request/response round-trip through the 3-stage quirk pipeline:
    /// Stage 3 (outgoing) -> [`Transport::exchange`] -> Stage 1 (raw) -> `unwrap_pin_tan`
    /// -> Stage 2 (unwrapped `HNVSD`) -> `ResponseCodes::parse`.
    ///
    /// Enforces [`READ_ONLY_ALLOWED_SEGMENTS`] before envelope wrapping or transport I/O,
    /// returning [`FinTSError::ReadOnlyViolation`] if any disallowed segment is supplied.
    pub async fn exchange_with_quirks(
        &mut self,
        client: &BankClient,
        creds: &Credentials,
        business_segments: &[RawSegment],
        tan: Option<&Tan>,
    ) -> Result<ExchangeResponse> {
        if self.ended {
            return Err(FinTSError::InvalidState(
                "cannot exchange messages on an ended FinTS dialog".into(),
            ));
        }
        validate_read_only_segments(business_segments)?;

        let wire_user_id = client.profile().user_id_rule.apply(&creds.user_id);
        let msg_num = self.next_message_number;
        self.next_message_number = self
            .next_message_number
            .checked_add(1)
            .ok_or_else(|| FinTSError::InvalidState("message number overflow".into()))?;

        let mut request_orders = HashMap::with_capacity(business_segments.len());
        for (idx, seg) in business_segments.iter().enumerate() {
            if let Ok(seg_num) = u16::try_from(idx + 3) {
                request_orders.insert(seg_num, seg.code.clone());
            }
        }

        let envelope_cfg = EnvelopeConfig {
            blz: client.blz().clone(),
            user_id: wire_user_id,
            system_id: self.system_id.clone(),
            dialog_id: self.dialog_id.clone(),
            message_number: msg_num,
            security_function: self.security_function.clone(),
            control_ref: generate_control_ref(),
            timestamp: client.clock().now(),
        };

        let wrapped = wrap_pin_tan(&envelope_cfg, business_segments, &creds.pin, tan)?;
        let outgoing = Zeroizing::new(client.quirks().apply_outgoing_request(wrapped.to_vec()));

        let outgoing_codes: Vec<&str> = business_segments.iter().map(|s| s.code.as_str()).collect();
        tracing::debug!(
            msg_num,
            outgoing_bytes = outgoing.len(),
            segments = ?outgoing_codes,
            "sending FinTS message"
        );

        let raw_response = client.transport().exchange(client.url(), &outgoing).await?;
        let repaired_raw = client.quirks().apply_raw_response(raw_response);
        let unwrapped = unwrap_pin_tan_with_inner_transform(&repaired_raw, |inner| {
            client.quirks().apply_unwrapped_response(inner.to_vec())
        })?;

        if unwrapped.message_number != msg_num {
            tracing::warn!(
                expected = msg_num,
                received = unwrapped.message_number,
                "bank response message_number differed from request"
            );
        }

        if !unwrapped.dialog_id.is_empty() && unwrapped.dialog_id != "0" {
            self.dialog_id = unwrapped.dialog_id.clone();
        }

        let codes = ResponseCodes::parse_with_request_orders(&unwrapped.segments, &request_orders)?;

        let resp_codes: Vec<&str> = codes.codes.iter().map(|c| c.code.as_str()).collect();
        tracing::debug!(
            msg_num,
            incoming_bytes = unwrapped.actual_length,
            return_codes = ?resp_codes,
            "received FinTS response"
        );

        if codes.has_code("9800") {
            self.ended = true;
        }

        Ok(ExchangeResponse {
            dialog_id: unwrapped.dialog_id,
            message_number: unwrapped.message_number,
            segments: unwrapped.segments,
            codes,
        })
    }

    /// Cleanly terminate an open dialog with `HKEND:1` if the bank assigned a dialog ID.
    pub async fn send_hkend(&mut self, client: &BankClient, creds: &Credentials) -> Result<()> {
        if self.ended || self.dialog_id == "0" {
            self.ended = true;
            return Ok(());
        }
        let hkend = encode_hkend(&self.dialog_id);
        let res = self
            .exchange_with_quirks(client, creds, &[hkend], None)
            .await;
        self.ended = true;
        res.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::error::{TransportError, TransportErrorKind};
    use crate::secret::Pin;
    use crate::transport::BoxFuture;
    use crate::types::UserId;

    struct CountingTransport {
        calls: Arc<AtomicUsize>,
    }

    impl Transport for CountingTransport {
        fn exchange<'a>(
            &'a self,
            _url: &'a str,
            _msg: &'a [u8],
        ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {
                Err(TransportError::new(
                    TransportErrorKind::Other,
                    "transport should not be called",
                ))
            })
        }
    }

    fn sample_builder() -> BankClientBuilder {
        let bank =
            BankConfig::new(Blz::new("12030000").unwrap(), "https://bank.example/fints").unwrap();
        BankClient::builder(
            ProductId::new("TESTPROD1").unwrap(),
            ProductVersion::new("0.1").unwrap(),
            bank,
        )
    }

    #[cfg(feature = "http")]
    #[test]
    fn builder_defaults_to_http_transport_when_feature_enabled() {
        let client = sample_builder().build().unwrap();
        assert_eq!(client.url(), "https://bank.example/fints");
    }

    #[cfg(not(feature = "http"))]
    #[test]
    fn builder_returns_invalid_config_without_transport_when_http_disabled() {
        let err = sample_builder().build().unwrap_err();
        assert!(matches!(err, FinTSError::InvalidConfig(_)));
    }

    #[test]
    fn read_only_allowlist_permits_read_segments_and_blocks_write_segments() {
        for allowed in READ_ONLY_ALLOWED_SEGMENTS {
            assert!(is_read_only_segment(allowed), "{allowed} should be allowed");
        }
        for disallowed in [
            "HKCCS", "HKIPZ", "HKCCM", "HKCSE", "HKCDE", "HKVPP", "HKVPA",
        ] {
            assert!(
                !is_read_only_segment(disallowed),
                "{disallowed} should be blocked"
            );
        }
    }

    #[tokio::test]
    async fn exchange_rejects_disallowed_segments_before_transport_or_seq_increment() {
        let calls = Arc::new(AtomicUsize::new(0));
        let client = sample_builder()
            .with_transport(Arc::new(CountingTransport {
                calls: Arc::clone(&calls),
            }))
            .build()
            .unwrap();
        let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
        let mut core = DialogCore::new(SystemId::unassigned(), SecurityFunction::pin_only());

        let payment_seg = RawSegment::new("HKCCS", 0, 1, vec![Element::text("dummy")]);
        let err = core
            .exchange_with_quirks(&client, &creds, &[payment_seg], None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            FinTSError::ReadOnlyViolation { ref segment } if segment == "HKCCS"
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(core.next_message_number(), 1);

        let hktan_for_payment = RawSegment::new(
            "HKTAN",
            0,
            7,
            vec![Element::text("4"), Element::text("HKIPZ")],
        );
        let err = core
            .exchange_with_quirks(&client, &creds, &[hktan_for_payment], None)
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            FinTSError::ReadOnlyViolation { ref segment } if segment == "HKIPZ"
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(core.next_message_number(), 1);
    }

    struct FixedResponseTransport(Vec<u8>);

    impl Transport for FixedResponseTransport {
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
    async fn client_debug_bank_getter_and_dialog_core_state_edge_cases() {
        let inner = b"HIRMG:2:2+0010::OK'";
        let mismatched_msg_num_resp = format!(
            "HNHBK:1:3+000000000000+300+DLG-MISMATCH+99'HNVSD:999:1+@{}@{}'HNHBS:3:1+99'",
            inner.len(),
            std::str::from_utf8(inner).unwrap()
        )
        .into_bytes();

        let bank_cfg = BankConfig::new(
            Blz::new("10000000").unwrap(),
            "https://fints.example.invalid/fints",
        )
        .unwrap();
        let client = BankClient::builder(
            ProductId::new("TESTPROD1").unwrap(),
            ProductVersion::new("1.0").unwrap(),
            bank_cfg.clone(),
        )
        .with_quirks(QuirkPipeline::empty())
        .with_transport(Arc::new(FixedResponseTransport(mismatched_msg_num_resp)))
        .build()
        .unwrap();

        assert_eq!(client.bank(), &bank_cfg);
        let debug_str = format!("{client:?}");
        assert!(debug_str.contains("BankClient"));
        assert!(debug_str.contains("TESTPROD1"));
        assert!(debug_str.contains("fints.example.invalid"));

        let sys_id = SystemId::new("SYS-42").unwrap();
        let mut core = DialogCore::new(sys_id.clone(), SecurityFunction::pin_only());
        assert_eq!(core.system_id(), &sys_id);
        assert!(!core.is_ended());

        let creds = Credentials::new(UserId::new("alice").unwrap(), Pin::new("12345").unwrap());
        let hksyn = RawSegment::new("HKSYN", 0, 3, vec![Element::text("0")]);
        let resp = core
            .exchange_with_quirks(&client, &creds, std::slice::from_ref(&hksyn), None)
            .await
            .unwrap();
        assert_eq!(resp.dialog_id, "DLG-MISMATCH");
        assert_eq!(resp.message_number, 99);
        assert_eq!(core.dialog_id(), "DLG-MISMATCH");

        core.mark_ended();
        assert!(core.is_ended());
        let ended_err = core
            .exchange_with_quirks(&client, &creds, &[hksyn], None)
            .await
            .unwrap_err();
        assert!(matches!(ended_err, FinTSError::InvalidState(_)));
    }
}
