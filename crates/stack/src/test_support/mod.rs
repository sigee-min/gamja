//! Test-only doubles for `crate::engine`: fake drivers and in-memory [`crate::engine::StackStatePort`].

use crate::engine::{Lease, StackStatePort, StackTarget, StateError};
pub trait TestAuthority: StackStatePort + Clone + 'static {
    fn with_lease<T>(
        &self,
        target: &StackTarget,
        lease: &Lease,
        effect: impl FnOnce() -> T,
    ) -> Result<T, StateError>;
}
pub mod fake;
pub mod memory_state;
pub mod property;
