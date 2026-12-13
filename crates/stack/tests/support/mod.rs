//! Test-only doubles for `stack::engine`: fake drivers and in-memory [`stack::engine::StackStatePort`].

use memory_state::InMemoryStackState as TestAuthority;
pub mod fake;
pub mod memory_state;
pub mod property;
