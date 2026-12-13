//! The `TableId` authority port an agent-side table catalog asks for ids (#889).
//!
//! Every topology obtains ids from [`TableIdCatalog`]:
//! - cluster mode: the controller's Raft-replicated catalog, reached through the
//!   `/v1/ctrl/tables/platform/{ensure,adopt}` routes (`transport::ControllerClient`);
//! - direct (controller-less) mode: [`EmbeddedTableIdCatalog`], the same allocation rule over the
//!   local table catalog, whose durable watermark is advanced atomically with every table create.
//!
//! No other component mints a [`TableId`]; the architecture guard `table_id_guards.rs` fails on
//! any new allocation path.

use super::{
    EnsurePlatformTableSpec, PlatformTableIdRecord, TableId, TableIdCatalog, TableName,
    TableSchema, TableSchemaAuthority,
};
use model::{Error, Result};

/// Read-only view of the ids a local table catalog already holds.
pub trait LocalTableIds {
    /// `(durable id watermark, max assigned id)` over every local table. Implementations fail
    /// closed (never under-report) when part of the catalog is unreadable.
    fn table_id_floor(&self) -> Result<(u64, u64)>;
}

/// Source of every [`TableId`] a local table catalog installs.
///
/// The id returned by [`Self::platform_table_id`] is durably bound before it is returned (cluster:
/// committed Raft record; embedded: the create transaction that installs it advances the durable
/// watermark), so a restart between allocation and table creation neither reuses nor orphans it.
pub trait TableIdAuthorityPort: Send + Sync {
    /// Id bound to platform table `spec.name`, allocating on first use; idempotent per name.
    fn platform_table_id(
        &self,
        spec: &EnsurePlatformTableSpec,
        local: &dyn LocalTableIds,
    ) -> Result<TableId>;

    /// Provision a new table. Cluster authorities must commit its initial placement
    /// atomically with allocation. The caller separately verifies serving authority.
    fn provision_platform_table(
        &self,
        spec: &EnsurePlatformTableSpec,
        local: &dyn LocalTableIds,
    ) -> Result<TableId> {
        self.platform_table_id(spec, local)
    }

    /// Records platform tables already present on disk at their current ids. Fails closed with
    /// `TableIdConflict` when an id or name is owned by someone else; never renumbers.
    fn adopt_platform_tables(&self, tables: &[TableSchema]) -> Result<()>;

    /// Id for a new user table created through the local DDL port.
    fn user_table_id(&self, local: &dyn LocalTableIds) -> Result<TableId>;

    /// Only the embedded authority may mutate local user table descriptors directly.
    fn owns_local_ddl(&self) -> bool {
        false
    }
}

/// [`TableIdCatalog`] embedded in a controller-less agent (Helm `connection.mode=direct`).
///
/// It holds no state of its own: the local table catalog is the durable binding store (a
/// platform table's persisted schema is its name -> id binding) and its watermark, advanced in the
/// same transaction that creates a table, keeps dropped ids from being minted again.
#[derive(Clone, Copy, Debug, Default)]
pub struct EmbeddedTableIdCatalog;

impl TableIdAuthorityPort for EmbeddedTableIdCatalog {
    fn owns_local_ddl(&self) -> bool {
        true
    }

    fn platform_table_id(
        &self,
        spec: &EnsurePlatformTableSpec,
        local: &dyn LocalTableIds,
    ) -> Result<TableId> {
        spec.validate()?;
        let (watermark, max_assigned) = local.table_id_floor()?;
        TableIdCatalog::next_id(watermark, max_assigned)
    }

    fn adopt_platform_tables(&self, tables: &[TableSchema]) -> Result<()> {
        // Local tables are already bound by their persisted schema; only validate the shape.
        for schema in tables {
            PlatformTableIdRecord::from_schema(schema)?;
        }
        Ok(())
    }

    fn user_table_id(&self, local: &dyn LocalTableIds) -> Result<TableId> {
        let (watermark, max_assigned) = local.table_id_floor()?;
        TableIdCatalog::next_user_id(watermark, max_assigned)
    }
}

impl TableSchemaAuthority for EmbeddedTableIdCatalog {
    fn resolve_user_schema_by_name(&self, _: &TableName) -> Result<TableSchema> {
        // Direct-mode names resolve in the local catalog.
        Err(Error::NotFound)
    }

    fn authorize_schema_install(&self, target: &TableSchema) -> Result<()> {
        // Controller-less agents have no remote lifecycle to recover. A positive
        // revision can only update an existing locally installed descriptor.
        if target.schema_version == 0 {
            Ok(())
        } else {
            Err(Error::NotFound)
        }
    }
}

const UNREACHABLE: &str = "controller table id catalog unreachable";

/// Authority for a node that must reach a controller but has none configured: fails closed.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnreachableTableIdAuthority;

impl TableIdAuthorityPort for UnreachableTableIdAuthority {
    fn platform_table_id(
        &self,
        _: &EnsurePlatformTableSpec,
        _: &dyn LocalTableIds,
    ) -> Result<TableId> {
        Err(Error::backend_message(UNREACHABLE))
    }

    fn adopt_platform_tables(&self, _: &[TableSchema]) -> Result<()> {
        Err(Error::backend_message(UNREACHABLE))
    }

    fn user_table_id(&self, _: &dyn LocalTableIds) -> Result<TableId> {
        Err(Error::backend_message(UNREACHABLE))
    }
}

impl TableSchemaAuthority for UnreachableTableIdAuthority {
    fn resolve_user_schema_by_name(&self, _: &TableName) -> Result<TableSchema> {
        Err(Error::backend_message(UNREACHABLE))
    }

    fn authorize_schema_install(&self, _: &TableSchema) -> Result<()> {
        Err(Error::backend_message(UNREACHABLE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::table::{
        AttributeType, KeyAttribute, KeySchema, PlatformService, USER_TABLE_ID_BASE,
    };
    use std::cell::RefCell;

    /// In-memory local catalog: every install advances the watermark, like the table engine.
    #[derive(Default)]
    struct Local {
        held: RefCell<Vec<TableId>>,
        watermark: RefCell<u64>,
    }

    impl Local {
        fn install(&self, id: TableId) {
            assert!(!self.held.borrow().contains(&id), "duplicate id {id}");
            self.held.borrow_mut().push(id);
            let wm = *self.watermark.borrow();
            *self.watermark.borrow_mut() = TableIdCatalog::advance_watermark(wm, id);
        }

        fn drop_table(&self, id: TableId) {
            self.held.borrow_mut().retain(|held| *held != id);
        }
    }

    impl LocalTableIds for Local {
        fn table_id_floor(&self) -> Result<(u64, u64)> {
            let max = self
                .held
                .borrow()
                .iter()
                .map(|id| id.get())
                .max()
                .unwrap_or(0);
            Ok((*self.watermark.borrow(), max))
        }
    }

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

    /// After the cut-over (#889 part 3) user and platform ids come from one catalog: interleaved
    /// allocations are pairwise distinct, user ids stay in the user range, and a dropped id is
    /// never minted again because the watermark outlives the table.
    #[test]
    fn embedded_user_and_platform_ids_are_disjoint_and_never_reused() {
        let local = Local::default();
        let cat = EmbeddedTableIdCatalog;
        let mut minted = Vec::new();
        for round in 0..6 {
            let p = cat
                .platform_table_id(&spec(&format!("_gamja.sqs.t{round}")), &local)
                .unwrap();
            local.install(p);
            let u = cat.user_table_id(&local).unwrap();
            assert!(u.get() >= USER_TABLE_ID_BASE);
            local.install(u);
            minted.extend([p, u]);
        }
        let mut dedup = minted.clone();
        dedup.sort_unstable();
        dedup.dedup();
        assert_eq!(dedup.len(), minted.len(), "{minted:?}");

        let top = *minted.iter().max().unwrap();
        local.drop_table(top);
        let next = cat
            .platform_table_id(&spec("_gamja.sqs.after"), &local)
            .unwrap();
        assert!(next > top, "dropped id {top} reused as {next}");
        assert!(cat.user_table_id(&local).unwrap() > top);
    }

    #[test]
    fn embedded_adoption_validates_and_unreachable_fails_closed() {
        let local = Local::default();
        let schema = spec("_gamja.sqs.queues")
            .to_table_schema(TableId(7), 1)
            .unwrap();
        EmbeddedTableIdCatalog
            .adopt_platform_tables(std::slice::from_ref(&schema))
            .unwrap();
        let mut user = schema.clone();
        user.name = "orders".into();
        user.ownership = crate::table::TableOwnership::User;
        assert!(
            EmbeddedTableIdCatalog
                .adopt_platform_tables(&[user])
                .is_err()
        );

        let down = UnreachableTableIdAuthority;
        assert!(matches!(
            down.platform_table_id(&spec("_gamja.sqs.queues"), &local),
            Err(Error::Backend(_))
        ));
        assert!(matches!(
            down.adopt_platform_tables(&[schema]),
            Err(Error::Backend(_))
        ));
        assert!(matches!(down.user_table_id(&local), Err(Error::Backend(_))));
    }
}
