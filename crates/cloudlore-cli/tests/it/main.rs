//! Tests that run the real `cloudlore` binary.

// Clippy's test exception does not cover helper functions in integration tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::format_collect,
    reason = "a test may stop, and starts programs and servers"
)]

mod ask;
mod chains;
mod changes;
mod common;
mod emulator;
mod gaps;
mod login;
mod missing;
mod regions;
mod services;
mod strict;
mod sync;
