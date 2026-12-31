//! The tests of `tests/channel_net.rs` (two real nodes), run again on sealed channels
//! ([`q21_core::seal`]): whatever a classic channel does, a sealed one does.
//! What only one of the two kinds does is said in that file where it differs,
//! and in `tests/sealed_channels.rs`.

#![cfg(feature = "mldsa")]

#[path = "channel_net.rs"]
mod again;
