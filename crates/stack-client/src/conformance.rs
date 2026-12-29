//! Shared test fixtures for stack transports.
use super::*;
pub use stack::test_support::property;

impl stack::test_support::TestAuthority for StackRegistryClient {
    fn with_lease<T>(&self, t: &StackTarget, l: &Lease, effect: impl FnOnce() -> T) -> Result<T> {
        tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(self.check_lease(t, l))
        })?;
        Ok(effect())
    }
}
