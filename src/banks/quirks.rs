//! Staged bank quirk repair pipeline executed at the transport boundary.
//!
//! Real-world FinTS 3.0 servers occasionally emit non-conformant framing (such as stray
//! leading/trailing whitespace, NUL padding, or missing final `'` terminators). Rather
//! than polluting the strict wire tokenizer, [`QuirkPipeline`] lets callers compose
//! focused [`Quirk`] repairs around every transport exchange.
//!
//! # Examples
//!
//! ```
//! use std::sync::Arc;
//! use rs_fints::{Quirk, QuirkPipeline};
//!
//! struct StripBomQuirk;
//!
//! impl Quirk for StripBomQuirk {
//!     fn name(&self) -> &'static str {
//!         "strip-utf8-bom"
//!     }
//!
//!     fn fix_raw_response(&self, raw: Vec<u8>) -> Vec<u8> {
//!         raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw).to_vec()
//!     }
//! }
//!
//! let pipeline = QuirkPipeline::default_tolerant().with_quirk(Arc::new(StripBomQuirk));
//! let repaired = pipeline.apply_raw_response(b"\xEF\xBB\xBFHNHBK:1:3+000000000010+300+0+1".to_vec());
//! assert_eq!(repaired, b"HNHBK:1:3+000000000010+300+0+1'");
//! ```

use std::sync::Arc;

/// Three-stage FinTS wire transformation hook for handling bank-specific deviations.
///
/// Stages execute in order around every transport round-trip:
/// - **Stage 3 (`fix_outgoing_request`):** adjusts outgoing wire bytes before transport.
/// - **Stage 1 (`fix_raw_response`):** repairs malformed outer response bytes before tokenization.
/// - **Stage 2 (`fix_unwrapped_response`):** repairs inner `HNVSD` payload bytes before tokenization.
pub trait Quirk: Send + Sync {
    /// Short diagnostic identifier for this quirk.
    fn name(&self) -> &'static str;

    /// Stage 1: repair raw outer response bytes before outer tokenization.
    fn fix_raw_response(&self, raw: Vec<u8>) -> Vec<u8> {
        raw
    }

    /// Stage 2: repair unwrapped `HNVSD` inner payload bytes before inner tokenization.
    fn fix_unwrapped_response(&self, inner: Vec<u8>) -> Vec<u8> {
        inner
    }

    /// Stage 3: adjust outgoing request bytes before handing them to [`crate::transport::Transport`].
    fn fix_outgoing_request(&self, outgoing: Vec<u8>) -> Vec<u8> {
        outgoing
    }
}

/// Ordered pipeline of [`Quirk`] implementations applied around transport exchanges.
#[derive(Clone, Default)]
pub struct QuirkPipeline {
    quirks: Vec<Arc<dyn Quirk>>,
}

impl std::fmt::Debug for QuirkPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.quirks.iter().map(|q| q.name()).collect();
        f.debug_struct("QuirkPipeline")
            .field("quirks", &names)
            .finish()
    }
}

impl QuirkPipeline {
    /// Create an empty pipeline performing no transformations.
    #[must_use]
    pub fn empty() -> Self {
        Self { quirks: Vec::new() }
    }

    /// Create the default tolerant pipeline for German FinTS servers.
    ///
    /// Includes leading/trailing control-whitespace stripping and trailing segment
    /// delimiter normalization.
    #[must_use]
    pub fn default_tolerant() -> Self {
        Self::empty().with_quirk(Arc::new(TolerantFramingQuirk))
    }

    /// Append a [`Quirk`] to the pipeline.
    #[must_use]
    pub fn with_quirk(mut self, quirk: Arc<dyn Quirk>) -> Self {
        self.quirks.push(quirk);
        self
    }

    /// Apply Stage 1 repairs to raw incoming response bytes.
    #[must_use]
    pub fn apply_raw_response(&self, raw: Vec<u8>) -> Vec<u8> {
        self.quirks
            .iter()
            .fold(raw, |acc, q| q.fix_raw_response(acc))
    }

    /// Apply Stage 2 repairs to unwrapped `HNVSD` inner payload bytes.
    #[must_use]
    pub fn apply_unwrapped_response(&self, inner: Vec<u8>) -> Vec<u8> {
        self.quirks
            .iter()
            .fold(inner, |acc, q| q.fix_unwrapped_response(acc))
    }

    /// Apply Stage 3 adjustments to outgoing request bytes.
    #[must_use]
    pub fn apply_outgoing_request(&self, outgoing: Vec<u8>) -> Vec<u8> {
        self.quirks
            .iter()
            .fold(outgoing, |acc, q| q.fix_outgoing_request(acc))
    }
}

/// Default tolerant response-framing repair quirk.
///
/// Strips stray leading/trailing ASCII control bytes (`\r`, `\n`, `\t`, `' '`, `\0`)
/// and ensures a non-empty wire payload ends with a `'` segment delimiter when truncated
/// only by the final terminator.
struct TolerantFramingQuirk;

impl Quirk for TolerantFramingQuirk {
    fn name(&self) -> &'static str {
        "tolerant-framing"
    }

    fn fix_raw_response(&self, raw: Vec<u8>) -> Vec<u8> {
        normalize_framing(raw)
    }

    fn fix_unwrapped_response(&self, inner: Vec<u8>) -> Vec<u8> {
        normalize_framing(inner)
    }
}

fn is_control_padding(b: u8) -> bool {
    matches!(b, b'\r' | b'\n' | b'\t' | b' ' | 0x00)
}

fn normalize_framing(mut bytes: Vec<u8>) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|&b| !is_control_padding(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !is_control_padding(b))
        .map_or(start, |idx| idx + 1);

    if start > 0 || end < bytes.len() {
        bytes = bytes[start..end].to_vec();
    }

    if !bytes.is_empty() && bytes.last() != Some(&b'\'') {
        bytes.push(b'\'');
    }

    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerant_pipeline_trims_control_whitespace_and_restores_trailing_delimiter() {
        let pipeline = QuirkPipeline::default_tolerant();
        let raw = b"\r\n HNHBK:1:3+000000000010+300+0+1\r\n\0".to_vec();
        let fixed = pipeline.apply_raw_response(raw);
        assert_eq!(fixed, b"HNHBK:1:3+000000000010+300+0+1'");
    }
}
