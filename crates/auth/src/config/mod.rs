//! Top-level authority [`Config`] composition and validation.

mod domains;

pub(crate) use domains::secure_url;
pub use domains::{
    AuthBackendPorts, AuthIdentityProviders, AuthNetworkConfig, AuthSessionLimits, MemoryReserve,
};

use crate::authz::AuthzConfig;
use model::Result;

pub struct Config {
    pub network: AuthNetworkConfig,
    pub limits: AuthSessionLimits,
    pub providers: AuthIdentityProviders,
    pub ports: AuthBackendPorts,
    pub authz: AuthzConfig,
}

impl Config {
    pub fn new(public_origin: &str) -> Result<Self> {
        Ok(Self::from_network(AuthNetworkConfig::new(public_origin)?))
    }

    /// Construct a [`Config`] from an already-parsed [`AuthNetworkConfig`].
    pub fn from_network(network: AuthNetworkConfig) -> Self {
        Self {
            network,
            limits: AuthSessionLimits::default(),
            providers: AuthIdentityProviders::default(),
            ports: AuthBackendPorts::default(),
            authz: AuthzConfig::default(),
        }
    }

    /// Apply a cohesive [`AuthSessionLimits`] block to this authority configuration.
    pub const fn with_limits(mut self, limits: AuthSessionLimits) -> Self {
        self.limits = limits;
        self
    }

    pub fn validate(&self) -> Result<()> {
        self.network.validate()?;
        self.limits.validate()?;
        self.authz.validate()?;
        self.providers
            .validate(self.network.allow_insecure_loopback)
    }
}

