//! Platform-table `TableId` catalog RPCs on `gamja-controller:7443` (#889).
//!
//! The controller catalog is the single `TableId` authority: `ensure_platform_table` binds a
//! `_gamja.<service>.<table>` name to a catalog-allocated id (idempotent by name), and
//! `adopt_platform_tables` records platform tables that already exist on disk at their current
//! ids, failing closed with `TableIdConflict` instead of renumbering.

use crate::control::ControllerClient;
use contracts::table::{
    EnsurePlatformTableSpec, EnsuredPlatformTable, LocalTableIds, MAX_ENSURE_PLATFORM_TABLES,
    TableId, TableIdAuthorityPort, TableSchema,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Controller route binding one platform-table name to a catalog-allocated `TableId`.
pub const ENSURE_PLATFORM_TABLE_PATH: &str = "/v1/ctrl/tables/platform/ensure";
/// Controller route adopting existing on-disk platform tables at their current ids.
pub const ADOPT_PLATFORM_TABLES_PATH: &str = "/v1/ctrl/tables/platform/adopt";

/// Request for [`ControllerClient::ensure_platform_table`]. Carries no id: the catalog assigns it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnsurePlatformTableRequest {
    pub spec: EnsurePlatformTableSpec,
}

impl EnsurePlatformTableRequest {
    pub fn validate(&self) -> Result<()> {
        self.spec.validate()
    }
}

/// Agent provisioning requests a committed initial range as well as an identity.
/// No group, partition, replica, or locality hint is accepted.
#[derive(Serialize)]
struct CreatePlatformTableRequest<'a> {
    create: &'a EnsurePlatformTableSpec,
}

/// Request for [`ControllerClient::adopt_platform_tables`]: platform tables already present on
/// disk, reported with the ids they hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdoptPlatformTablesRequest {
    pub tables: Vec<TableSchema>,
}

impl AdoptPlatformTablesRequest {
    pub fn validate(&self) -> Result<()> {
        if self.tables.is_empty() || self.tables.len() > MAX_ENSURE_PLATFORM_TABLES {
            return Err(Error::InvalidArgument(
                format!("adopt-platform-tables batch must contain 1..={MAX_ENSURE_PLATFORM_TABLES} entries")
                    .into(),
            ));
        }
        let mut names = HashSet::with_capacity(self.tables.len());
        let mut ids = HashSet::with_capacity(self.tables.len());
        for schema in &self.tables {
            schema.validate()?;
            if schema.platform_service().is_none() {
                return Err(Error::InvalidArgument(
                    format!("table '{}' is not platform-managed", schema.name).into(),
                ));
            }
            if !names.insert(schema.name.as_str()) || !ids.insert(schema.id) {
                return Err(Error::InvalidArgument(
                    format!("duplicate platform table '{}' in adopt batch", schema.name).into(),
                ));
            }
        }
        Ok(())
    }
}

/// Reply for [`ControllerClient::adopt_platform_tables`]; `created` marks newly recorded bindings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdoptPlatformTablesReply {
    pub tables: Vec<EnsuredPlatformTable>,
}

impl ControllerClient {
    /// Bind `request.spec.name` to its catalog `TableId`, allocating one on first use.
    pub fn ensure_platform_table(
        &self,
        request: &EnsurePlatformTableRequest,
    ) -> Result<EnsuredPlatformTable> {
        request.validate()?;
        self.query_json(ENSURE_PLATFORM_TABLE_PATH, request, None)
    }

    /// Record existing on-disk platform tables at their current ids (idempotent).
    pub fn adopt_platform_tables(
        &self,
        request: &AdoptPlatformTablesRequest,
    ) -> Result<AdoptPlatformTablesReply> {
        request.validate()?;
        self.query_json(ADOPT_PLATFORM_TABLES_PATH, request, None)
    }
}

fn checked_id(spec: &EnsurePlatformTableSpec, reply: EnsuredPlatformTable) -> Result<TableId> {
    reply.table_id.validate()?;
    if reply.name != spec.name || reply.service != spec.service {
        return Err(Error::Corruption(
            format!(
                "controller bound '{}' for ensure of '{}'",
                reply.name, spec.name
            )
            .into(),
        ));
    }
    Ok(reply.table_id)
}

/// Cluster mode: the controller catalog is the agent's only `TableId` authority. The local catalog
/// view is ignored, and user tables are created through `/v1/ctrl/tables/create`, never minted
/// by an agent.
impl TableIdAuthorityPort for ControllerClient {
    fn platform_table_id(
        &self,
        spec: &EnsurePlatformTableSpec,
        _local: &dyn LocalTableIds,
    ) -> Result<TableId> {
        let reply =
            self.ensure_platform_table(&EnsurePlatformTableRequest { spec: spec.clone() })?;
        checked_id(spec, reply)
    }

    fn provision_platform_table(
        &self,
        spec: &EnsurePlatformTableSpec,
        _local: &dyn LocalTableIds,
    ) -> Result<TableId> {
        spec.validate()?;
        let reply: EnsuredPlatformTable = self.query_json(
            ENSURE_PLATFORM_TABLE_PATH,
            &CreatePlatformTableRequest { create: spec },
            None,
        )?;
        checked_id(spec, reply)
    }

    fn adopt_platform_tables(&self, tables: &[TableSchema]) -> Result<()> {
        for chunk in tables.chunks(MAX_ENSURE_PLATFORM_TABLES) {
            ControllerClient::adopt_platform_tables(
                self,
                &AdoptPlatformTablesRequest {
                    tables: chunk.to_vec(),
                },
            )?;
        }
        Ok(())
    }

    fn user_table_id(&self, _local: &dyn LocalTableIds) -> Result<TableId> {
        Err(Error::InvalidArgument(
            "enrolled agents create user tables through the controller catalog".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::table::{AttributeType, KeyAttribute, KeySchema, PlatformService, TableId};

    fn spec(name: &str) -> EnsurePlatformTableSpec {
        EnsurePlatformTableSpec {
            name: name.into(),
            service: PlatformService::Sqs,
            key_schema: KeySchema {
                partition_key: KeyAttribute {
                    name: "pk".into(),
                    kind: AttributeType::String,
                },
                sort_key: None,
            },
            lsis: Vec::new(),
            gsis: Vec::new(),
            ttl: None,
        }
    }

    #[test]
    fn ensure_request_is_closed_and_carries_no_id() {
        let req = EnsurePlatformTableRequest {
            spec: spec("_gamja.sqs.queues"),
        };
        req.validate().unwrap();
        let mut raw = serde_json::to_value(&req).unwrap();
        raw["table_id"] = 7.into();
        assert!(serde_json::from_value::<EnsurePlatformTableRequest>(raw).is_err());
        for field in ["id", "table_id"] {
            let mut raw = serde_json::to_value(&req).unwrap();
            raw["spec"][field] = 7.into();
            assert!(
                serde_json::from_value::<EnsurePlatformTableRequest>(raw).is_err(),
                "spec.{field} must be rejected"
            );
        }
    }

    #[test]
    fn adopt_request_rejects_empty_duplicate_and_user_tables() {
        let a = spec("_gamja.sqs.queues")
            .to_table_schema(TableId(3), 1)
            .unwrap();
        let b = spec("_gamja.sqs.messages")
            .to_table_schema(TableId(4), 1)
            .unwrap();
        AdoptPlatformTablesRequest {
            tables: vec![a.clone(), b.clone()],
        }
        .validate()
        .unwrap();
        for tables in [
            Vec::new(),
            vec![a.clone(), a.clone()],
            vec![
                a.clone(),
                TableSchema {
                    id: TableId(3),
                    ..b
                },
            ],
        ] {
            assert!(AdoptPlatformTablesRequest { tables }.validate().is_err());
        }
        let mut user = a;
        user.name = "orders".into();
        user.ownership = contracts::table::TableOwnership::User;
        assert!(
            AdoptPlatformTablesRequest { tables: vec![user] }
                .validate()
                .is_err()
        );
    }
}
