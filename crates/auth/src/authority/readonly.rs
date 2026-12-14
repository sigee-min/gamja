//! Read-only startup for the stateless credential verifier.

use super::Authority;
use crate::{
    Config, records,
    table_store::{AuthTable, AuthTableKind},
};
use contracts::table::PlatformTableClient;
use model::{Error, Result};
use std::sync::Arc;

/// Outcome of opening an authority without initializing credential state.
pub enum ReadonlyAuthorityOpen {
    Ready(Arc<Authority>),
    /// The master record is absent. Return the config so startup can retry the same open.
    NotInitialized(Box<Config>),
}

impl Authority {
    /// Stateless-gateway verifier boot: never writes `_gamja.auth.sessions` (no master/counter
    /// creation, no bootstrap admin or workload-issuer seeding) and fails closed until the
    /// credential authority has initialized the auth state.
    pub async fn open_readonly(tables: PlatformTableClient, config: Config) -> Result<Arc<Self>> {
        match Self::open_readonly_classified(
            tables,
            Box::new(config),
            Arc::new(model::time::SystemClock),
        )
        .await?
        {
            ReadonlyAuthorityOpen::Ready(authority) => Ok(authority),
            ReadonlyAuthorityOpen::NotInitialized(_) => Err(Error::ResourceExhausted(
                "auth state not initialized yet; waiting for the credential authority".into(),
            )),
        }
    }

    /// Open a stateless verifier and distinguish an absent master record from other failures.
    pub async fn open_readonly_classified(
        tables: PlatformTableClient,
        mut config: Box<Config>,
        clock: Arc<dyn model::time::Clock>,
    ) -> Result<ReadonlyAuthorityOpen> {
        config.validate()?;
        if config.providers.bootstrap_admin_password.is_some()
            || !config.providers.seed_workload_oidc_issuers.is_empty()
        {
            return Err(Error::InvalidArgument(
                "read-only gateway authority cannot seed auth state".into(),
            ));
        }
        let records = AuthTable::new(tables.clone(), AuthTableKind::Sessions);
        let (master, policy_gen, effective_limits) =
            match records::load_readonly(records.clone(), config.limits).await {
                Ok(loaded) => loaded,
                Err(records::LoadReadonlyError::NotInitialized) => {
                    return Ok(ReadonlyAuthorityOpen::NotInitialized(config));
                }
                Err(records::LoadReadonlyError::Other(error)) => return Err(error),
            };
        config.limits = effective_limits;
        Self::assemble(tables, *config, records, master, policy_gen, clock)
            .await
            .map(ReadonlyAuthorityOpen::Ready)
    }
}
