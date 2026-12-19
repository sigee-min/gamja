#![allow(clippy::unwrap_used, clippy::expect_used)]

pub mod oidc;
pub use oidc::{
    MockOidcIdp, MockOidcIdpBuilder, OidcSigningKey, ec_keypair, ed25519_keypair, sign_ec,
    sign_eddsa, sign_rs256,
};

#[cfg(test)]
pub(crate) use internal::{loopback_cfg, mem_tables};

#[cfg(test)]
mod internal {
    use crate::Config;
    use contracts::table::PlatformTableClient;
    use contracts_test_support::MemTable;
    use std::sync::Arc;

    pub(crate) fn mem_tables() -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::new(MemTable::new()))
    }

    pub(crate) fn loopback_cfg() -> Config {
        let mut cfg = Config::new("http://127.0.0.1:39001").unwrap();
        cfg.network.allow_insecure_loopback = true;
        cfg
    }
}
