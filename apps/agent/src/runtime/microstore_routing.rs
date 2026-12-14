//! `:7000` multi-disk request routing across healthy [`pool::MicroStoreShard`] instances.
#![forbid(unsafe_code)]

mod block;
mod object;
mod platform_ids;
mod platform_ownership;
mod platform_tx;
pub(crate) use platform_tx::PlatformTx;
mod table;
mod table_batch;
mod table_data_ports;
mod table_ops;
mod table_publication;
mod table_split;

#[cfg(test)]
mod pinning_tests;
#[cfg(test)]
mod platform_adoption_tests;
#[cfg(test)]
mod platform_id_tests;
#[cfg(test)]
mod tests;

pub use block::{MicroStoreBlockRouter, MicroStoreBlockRouterConfig, MicroStoreBlockStripeAdmin};
pub use object::{MicroStoreObjectRouter, MicroStoreObjectScope};
#[cfg(test)]
pub(crate) use pinning_tests::{CatalogAuthority, TestFixture};
pub use platform_ids::table_id_conflicts_total;
pub use table::MicroStoreTableRouter;
pub(crate) use table::PlatformDiscovery;
pub(crate) use table_batch::MicroStoreTx2pcResolver;
