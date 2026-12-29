#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/native_handoff.rs"]
mod native_handoff;
#[path = "integration/principals.rs"]
mod principals;
#[path = "integration/protocol.rs"]
mod protocol;
#[path = "integration/read_replay.rs"]
mod read_replay;
#[path = "integration/support/mod.rs"]
mod support;
