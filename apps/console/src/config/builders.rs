//! Downstream `auth::Config` and `transport::BootstrapConfig` builders for [`ConsoleConfig`].

use super::ConsoleConfig;
use gateway_kit::BaseSpec;
use model::Result;
use transport::BootstrapConfig;

impl ConsoleConfig {
    pub fn build_auth_config(&self) -> Result<auth::Config> {
        let network = auth::AuthNetworkConfig::from_parts(
            &self.public_origin,
            self.allow_insecure_loopback,
            self.s3_endpoint.as_deref(),
        )?;
        self.auth.to_auth_config(network)
    }

    pub fn build_bootstrap_config(&self) -> Result<BootstrapConfig> {
        self.base
            .build_bootstrap_config(BaseSpec::CONSOLE.service_name)
    }
}
