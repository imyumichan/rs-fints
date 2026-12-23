//! Unpublished in-process synthetic FinTS 3.0 dummybank server for `rs-fints`.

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
