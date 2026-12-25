//! Unpublished in-process synthetic FinTS 3.0 dummybank server for `rs-fints`.
//!
//! [`DummyBank`] implements [`rs_fints::Transport`] in memory, validating outer and
//! inner FinTS 3.0 framing, dialog lifecycle, and PIN/TAN rules while serving
//! configurable BPD/UPD, SCA, balance, and paginated statement fixtures from
//! [`DummyBankConfig`].
//!
//! Inspect captured traffic with [`DummyBank::recorded_requests`] (returning
//! [`RecordedRequest`] summaries) and verify clean dialog teardown with
//! [`DummyBank::all_dialogs_ended`]. See `crates/dummybank/README.md` for a
//! walkthrough and defaults table.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![warn(missing_docs)]

pub mod fixtures;
pub mod server;

pub use fixtures::{
    DummyBankConfig, LoginScaMode, TestAccountFixture, TestBalanceFixture, TestCamtPage,
    TestMt940Page, TestSepaAccountFixture, TestTanMediumFixture, build_matrix_hhduc,
};
pub use server::{DummyBank, RecordedRequest};

// Compile-check Rust examples in `crates/dummybank/README.md` during `cargo test --doc`.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
