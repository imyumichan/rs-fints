//! Pluggable async FinTS transport abstraction and optional built-in `HttpTransport`.
//!
//! Because `rs-fints` has a sans-I/O protocol core, all network I/O flows through the
//! object-safe [`Transport`] trait:
//! - With the default `http` Cargo feature enabled, `HttpTransport` provides a hardened
//!   `reqwest` + `rustls` HTTPS client with Base64 framing and redirect blocking.
//! - With `default-features = false`, callers can supply any custom runtime or proxy
//!   transport (mobile native HTTP stacks, WASM fetch bridges, or in-memory test doubles).
//!
//! # Implementing a Custom `Transport`
//!
//! ```
//! use rs_fints::{BoxFuture, Transport, TransportError, TransportErrorKind};
//!
//! struct FailingTransport;
//!
//! impl Transport for FailingTransport {
//!     fn exchange<'a>(
//!         &'a self,
//!         _url: &'a str,
//!         _fints_message: &'a [u8],
//!     ) -> BoxFuture<'a, Result<Vec<u8>, TransportError>> {
//!         Box::pin(async {
//!             Err(TransportError::new(
//!                 TransportErrorKind::Connect,
//!                 "offline stub",
//!             ))
//!         })
//!     }
//! }
//! ```

use std::future::Future;
use std::pin::Pin;

use crate::error::TransportError;

/// Boxed `Send` future returned by [`Transport::exchange`], keeping the trait object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe asynchronous FinTS 3.0 message transport.
///
/// Implementations accept raw outgoing FinTS wire bytes (`fints_message`) and return
/// raw incoming FinTS wire bytes. HTTP transports perform Base64 encoding/decoding
/// internally; in-process mock transports (such as `dummybank`) exchange raw bytes directly.
pub trait Transport: Send + Sync {
    /// Send a single FinTS 3.0 message to `url` and return the bank's raw wire response.
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>>;
}

#[cfg(feature = "http")]
mod http_impl {
    use std::error::Error as StdError;
    use std::time::Duration;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use reqwest::header::CONTENT_TYPE;
    use reqwest::{Client, Url, redirect};
    use zeroize::Zeroizing;

    use super::{BoxFuture, Transport};
    use crate::error::{TransportError, TransportErrorKind};

    /// Default HTTP request timeout applied by [`HttpTransport::new`] (60 seconds).
    const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

    /// Built-in FinTS 3.0 HTTPS transport backed by `reqwest` and `rustls`.
    ///
    /// Security invariants:
    /// - Unconditionally uses `rustls` TLS exclusively (never OpenSSL).
    /// - Unconditionally disables HTTP redirects (`redirect::Policy::none()`) so `3xx` responses
    ///   return [`TransportErrorKind::RedirectBlocked`] without re-transmitting PIN-bearing payloads.
    /// - Unconditionally rejects non-HTTP(S) schemes and non-loopback `http://` URLs with
    ///   [`TransportErrorKind::InsecureUrl`] before sending any bytes. By default all non-`https://`
    ///   URLs are rejected; plaintext `http://` to loopback hosts (`127.0.0.1`, `[::1]`, or
    ///   `localhost`) is permitted only when explicitly opted in via
    ///   [`Self::allow_insecure_loopback_for_tests`].
    /// - Standard Base64-encodes outgoing messages with `Content-Type: text/plain` (wiping the
    ///   temporary encoded string via `Zeroizing`) and Base64-decodes incoming responses after
    ///   stripping ASCII whitespace.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use rs_fints::HttpTransport;
    ///
    /// let _default = HttpTransport::new()?;
    /// let _custom = HttpTransport::with_timeout(Duration::from_secs(30))?;
    /// # Ok::<(), rs_fints::TransportError>(())
    /// ```
    #[derive(Debug, Clone)]
    pub struct HttpTransport {
        client: Client,
        allow_insecure_loopback: bool,
    }

    impl HttpTransport {
        /// Create an [`HttpTransport`] with the default 60-second timeout.
        pub fn new() -> std::result::Result<Self, TransportError> {
            Self::with_timeout(DEFAULT_TIMEOUT)
        }

        /// Create an [`HttpTransport`] with a custom per-request `timeout`.
        pub fn with_timeout(timeout: Duration) -> std::result::Result<Self, TransportError> {
            let client = Client::builder()
                .use_rustls_tls()
                .redirect(redirect::Policy::none())
                .timeout(timeout)
                .build()
                .map_err(|err| {
                    TransportError::new(
                        TransportErrorKind::Other,
                        format!(
                            "failed to initialize rustls HTTP client: {}",
                            err.without_url()
                        ),
                    )
                })?;

            Ok(Self {
                client,
                allow_insecure_loopback: false,
            })
        }

        /// Explicitly permit plaintext `http://` URLs targeting loopback hosts
        /// (`127.0.0.1`, `[::1]`, or `localhost`) for local integration tests.
        ///
        /// Non-loopback `http://` URLs and all non-HTTP(S) schemes remain unconditionally
        /// rejected with [`TransportErrorKind::InsecureUrl`].
        #[must_use]
        pub fn allow_insecure_loopback_for_tests(mut self, allow: bool) -> Self {
            self.allow_insecure_loopback = allow;
            self
        }

        fn validate_url(&self, raw_url: &str) -> std::result::Result<Url, TransportError> {
            let parsed = Url::parse(raw_url).map_err(|_| {
                TransportError::new(
                    TransportErrorKind::InsecureUrl,
                    "invalid FinTS endpoint URL",
                )
            })?;

            match parsed.scheme() {
                "https" if parsed.host_str().is_some() => Ok(parsed),
                "http" if self.allow_insecure_loopback && is_loopback_host(parsed.host_str()) => {
                    Ok(parsed)
                }
                _ => Err(TransportError::new(
                    TransportErrorKind::InsecureUrl,
                    "FinTS endpoint URL must use https://",
                )),
            }
        }
    }

    impl Transport for HttpTransport {
        fn exchange<'a>(
            &'a self,
            url: &'a str,
            fints_message: &'a [u8],
        ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>> {
            Box::pin(async move {
                let parsed_url = self.validate_url(url)?;

                let encoded = Zeroizing::new(STANDARD.encode(fints_message));
                let request = self
                    .client
                    .post(parsed_url)
                    .header(CONTENT_TYPE, "text/plain")
                    .body(encoded.as_bytes().to_vec());
                drop(encoded);

                let response = request.send().await.map_err(classify_reqwest_error)?;
                let status = response.status();

                if status.is_redirection() {
                    return Err(TransportError::new(
                        TransportErrorKind::RedirectBlocked(status.as_u16()),
                        format!(
                            "HTTP {} redirect blocked to protect credentials",
                            status.as_u16()
                        ),
                    ));
                }

                if !status.is_success() {
                    return Err(TransportError::new(
                        TransportErrorKind::HttpStatus(status.as_u16()),
                        format!("bank endpoint returned HTTP {}", status.as_u16()),
                    ));
                }

                let body_bytes = response.bytes().await.map_err(classify_reqwest_error)?;
                let cleaned: Vec<u8> = body_bytes
                    .iter()
                    .copied()
                    .filter(|b| !b.is_ascii_whitespace())
                    .collect();

                STANDARD.decode(&cleaned).map_err(|err| {
                    TransportError::new(
                        TransportErrorKind::Base64Decode,
                        format!("failed to Base64-decode bank response: {err}"),
                    )
                })
            })
        }
    }

    fn is_loopback_host(host: Option<&str>) -> bool {
        match host {
            Some("127.0.0.1" | "[::1]") => true,
            Some(h) if h.eq_ignore_ascii_case("localhost") => true,
            _ => false,
        }
    }

    fn classify_reqwest_error(err: reqwest::Error) -> TransportError {
        let kind = if err.is_timeout() {
            TransportErrorKind::Timeout
        } else if source_chain_contains(
            &err,
            &[
                "tls",
                "rustls",
                "certificate",
                "handshake",
                "webpki",
                "ssl",
                "unknown issuer",
                "invalid peer",
            ],
        ) {
            TransportErrorKind::Tls
        } else if source_chain_contains(
            &err,
            &[
                "dns",
                "failed to lookup address",
                "nodename nor servname",
                "name or service not known",
                "no such host",
                "temporary failure in name resolution",
            ],
        ) {
            TransportErrorKind::Dns
        } else if err.is_connect() {
            TransportErrorKind::Connect
        } else {
            TransportErrorKind::Other
        };

        let sanitized = err.without_url().to_string();
        TransportError::new(kind, sanitized)
    }

    fn source_chain_contains(err: &dyn StdError, needles: &[&str]) -> bool {
        let mut current: Option<&dyn StdError> = Some(err);
        while let Some(e) = current {
            let lower = e.to_string().to_ascii_lowercase();
            if needles.iter().any(|needle| lower.contains(needle)) {
                return true;
            }
            current = e.source();
        }
        false
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use super::*;

        async fn spawn_http_stub(
            response_bytes: Vec<u8>,
        ) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<String>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_clone = Arc::clone(&hits);

            let handle = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                hits_clone.fetch_add(1, Ordering::SeqCst);

                let mut buf = vec![0u8; 4096];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();

                stream.write_all(&response_bytes).await.unwrap();
                stream.shutdown().await.unwrap();
                req
            });

            (format!("http://{addr}/fints"), hits, handle)
        }

        #[tokio::test]
        async fn rejects_insecure_urls_before_sending() {
            let strict = HttpTransport::new().unwrap();
            for url in [
                "http://bank.example/fints",
                "http://127.0.0.1:8080/fints",
                "http://localhost:8080/fints",
                "http://[::1]:8080/fints",
                "ftp://bank.example/fints",
                "not a url",
            ] {
                let err = strict.exchange(url, b"HNHBK:1:3'").await.unwrap_err();
                assert_eq!(err.kind, TransportErrorKind::InsecureUrl, "url={url}");
            }

            let loopback = HttpTransport::new()
                .unwrap()
                .allow_insecure_loopback_for_tests(true);
            for url in [
                "http://bank.example/fints",
                "http://127.0.0.1.evil.example/fints",
                "http://127.0.0.1@evil.example/fints",
                "ftp://127.0.0.1/fints",
            ] {
                let err = loopback.exchange(url, b"HNHBK:1:3'").await.unwrap_err();
                assert_eq!(err.kind, TransportErrorKind::InsecureUrl, "url={url}");
            }
        }

        #[tokio::test]
        async fn base64_frames_request_and_strips_response_whitespace() {
            let response_wire = b"HNHBK:1:3+000000000038+300+DLG1+1'HNHBS:2:1+1'";
            let b64_resp = STANDARD.encode(response_wire);
            let chunked_resp = format!("{}\r\n{}\n", &b64_resp[..16], &b64_resp[16..]);
            let raw_http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                chunked_resp.len(),
                chunked_resp
            );

            let (url, hits, req_handle) = spawn_http_stub(raw_http.into_bytes()).await;
            let transport = HttpTransport::new()
                .unwrap()
                .allow_insecure_loopback_for_tests(true);

            let request_wire = b"HNHBK:1:3+000000000035+300+0+1'HNHBS:2:1+1'";
            let decoded = transport.exchange(&url, request_wire).await.unwrap();
            assert_eq!(decoded, response_wire);
            assert_eq!(hits.load(Ordering::SeqCst), 1);

            let raw_req = req_handle.await.unwrap();
            assert!(raw_req.starts_with("POST /fints HTTP/1.1\r\n"));
            assert!(
                raw_req
                    .to_ascii_lowercase()
                    .contains("content-type: text/plain\r\n")
            );
            assert!(raw_req.ends_with(&STANDARD.encode(request_wire)));
        }

        #[tokio::test]
        async fn blocks_3xx_redirects_without_following() {
            let raw_http = b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
            let (url, hits, _req_handle) = spawn_http_stub(raw_http).await;

            let transport = HttpTransport::new()
                .unwrap()
                .allow_insecure_loopback_for_tests(true);
            let err = transport
                .exchange(&url, b"HNHBK:1:3+SECRET'")
                .await
                .unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::RedirectBlocked(302));
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            assert!(!err.message.contains("SECRET"));
        }

        #[tokio::test]
        async fn classifies_http_status_and_base64_decode_errors() {
            let raw_500 = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy".to_vec();
            let (url, _, _) = spawn_http_stub(raw_500).await;
            let transport = HttpTransport::new()
                .unwrap()
                .allow_insecure_loopback_for_tests(true);
            let err = transport.exchange(&url, b"test").await.unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::HttpStatus(503));

            let raw_bad_b64 =
                b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\n***nope***"
                    .to_vec();
            let (url2, _, _) = spawn_http_stub(raw_bad_b64).await;
            let err2 = transport.exchange(&url2, b"test").await.unwrap_err();
            assert_eq!(err2.kind, TransportErrorKind::Base64Decode);
            assert!(!err2.message.contains("***nope***"));
        }

        #[tokio::test]
        async fn classifies_request_timeout() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let _stall = tokio::spawn(async move {
                let (_stream, _) = listener.accept().await.unwrap();
                std::future::pending::<()>().await;
            });

            let transport = HttpTransport::with_timeout(Duration::from_millis(80))
                .unwrap()
                .allow_insecure_loopback_for_tests(true);
            let err = transport
                .exchange(&format!("http://{addr}/fints"), b"test")
                .await
                .unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::Timeout);
        }
    }
}

#[cfg(feature = "http")]
pub use http_impl::HttpTransport;
