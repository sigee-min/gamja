//! Execution-role STS sessions minted and revoked by id-vault (`gamja-id`) over the internal
//! cluster-mTLS peer RPC. `gw-function` has no local mint or revoke path: without a configured
//! id-vault endpoint every cache miss fails with a retriable error.

use async_trait::async_trait;
use auth::sts::assume::AssumedRoleCredentials;
use function::{
    FunctionResult,
    runtime::{EXECUTION_SESSION_SECONDS, RoleAssumer},
};
use gateway_kit::http::{ClusterTlsSlot, IdVaultStsClient};
use model::{Error, Result};
use transport::id_vault_rpc::AssumeRoleAsServiceRequest;

pub struct IdVaultRoleAssumer {
    client: Option<IdVaultStsClient>,
}

impl IdVaultRoleAssumer {
    /// `endpoint_url` is the id-vault `https://host:port` origin; `None` leaves execution roles
    /// unavailable rather than falling back to a local mint.
    pub fn new(endpoint_url: Option<&str>, tls: Option<ClusterTlsSlot>) -> Result<Self> {
        let client = endpoint_url
            .map(|url| IdVaultStsClient::new(url, tls))
            .transpose()?;
        Ok(Self { client })
    }

    fn client(&self) -> Result<&IdVaultStsClient> {
        self.client.as_ref().ok_or_else(|| {
            Error::ResourceExhausted("id-vault STS endpoint is not configured".into())
        })
    }
}

#[async_trait]
impl RoleAssumer for IdVaultRoleAssumer {
    async fn assume_execution_role(
        &self,
        role_arn: &str,
        session_name: &str,
    ) -> FunctionResult<AssumedRoleCredentials> {
        let request = AssumeRoleAsServiceRequest {
            role_arn: role_arn.to_owned(),
            role_session_name: session_name.to_owned(),
            duration_seconds: EXECUTION_SESSION_SECONDS,
            policy: None,
            tags: Vec::new(),
        };
        let minted = self.client()?.assume_role_as_service(&request).await?;
        Ok(minted.into())
    }

    async fn revoke_credentials(&self, access_key_id: &str) {
        let result = match self.client() {
            Ok(client) => client.revoke_sts_credential(access_key_id).await,
            Err(error) => Err(error),
        };
        if let Err(error) = result {
            model::log::warn(
                "gamja-gw-function",
                "could not revoke execution credential through id-vault",
                &[model::log::Field::display("error", &error)],
            );
        }
    }
}
