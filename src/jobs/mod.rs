//! High-level caller-facing FinTS banking operations.

pub mod open;

use crate::return_code::Notice;

/// Successful result of a FinTS operation paired with any unconsumed bank `3xxx` notices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed<T> {
    /// Operation output value.
    pub value: T,
    /// Non-fatal `3xxx` bank notices not consumed internally by the protocol layer.
    pub notices: Vec<Notice>,
}
