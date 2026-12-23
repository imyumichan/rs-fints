//! Pluggable async FinTS transport abstraction.

use std::future::Future;
use std::pin::Pin;

use crate::error::TransportError;

/// Boxed `Send` future returned by [`Transport::exchange`], keeping the trait object-safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Object-safe asynchronous FinTS 3.0 message transport.
///
/// Implementations accept raw outgoing FinTS wire bytes (`fints_message`) and return
/// raw incoming FinTS wire bytes. HTTP transports perform Base64 encoding/decoding
/// internally; in-process mock transports (such as `testbank`) exchange raw bytes directly.
pub trait Transport: Send + Sync {
    /// Send a single FinTS 3.0 message to `url` and return the bank's raw wire response.
    fn exchange<'a>(
        &'a self,
        url: &'a str,
        fints_message: &'a [u8],
    ) -> BoxFuture<'a, std::result::Result<Vec<u8>, TransportError>>;
}
