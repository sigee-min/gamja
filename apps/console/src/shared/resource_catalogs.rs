#![forbid(unsafe_code)]
//! Branch / projection / Auto-RAG catalogs plus the canonical owner-persistence port, shared by
//! the User Portal (`UserOpsService` ACL checks) and the Admin Console (unscoped admin CRUD).
//!
//! Owned create/delete live here once so both binaries register and release ownership with the
//! same semantics: a failed owner write after an upstream create fails closed with
//! `OutcomeUnknown`; a failed owner release after an upstream delete is logged and tolerated
//! because the resource is already gone.

use crate::{
    autorag_ops::AutoRagCatalogService,
    branch_ops::BranchCatalogService,
    projection_ops::ProjectionCatalogService,
    shared::owner_state::{OwnerStateBackend, TableOwnerStateBackend},
};
use contracts::auto_rag::{AutoRagStatusReply, CreateAutoRagPolicyReq};
use model::{Error, Result};
use std::sync::Arc;
use transport::AgentPool;

pub struct ResourceCatalogs {
    pub(crate) branches: BranchCatalogService,
    pub(crate) projections: ProjectionCatalogService,
    pub(crate) autorag: AutoRagCatalogService,
    pub(crate) owners: Arc<dyn OwnerStateBackend>,
}

impl ResourceCatalogs {
    pub(crate) fn new(pool: &AgentPool) -> Self {
        Self {
            branches: BranchCatalogService::new(pool.branch_client().ok()),
            projections: ProjectionCatalogService::new(pool.projection_client().ok()),
            autorag: AutoRagCatalogService::new(pool.autorag_client().ok()),
            owners: Arc::new(TableOwnerStateBackend::new(pool.platform_tables())),
        }
    }

    /// Upsert `req` upstream and, when `owner` is set, register it; owner persistence failure
    /// is `OutcomeUnknown`.
    pub(crate) fn upsert_owned_autorag(
        &self,
        req: &CreateAutoRagPolicyReq,
        owner: Option<&str>,
    ) -> Result<AutoRagStatusReply> {
        let status = self.autorag.upsert_policy(req)?;
        if let Some(owner) = owner {
            self.owners
                .save_autorag_owner(&req.policy_id, owner)
                .map_err(|err| {
                    owner_registration_failed("Auto-RAG policy", &req.policy_id, owner, err)
                })?;
        }
        Ok(status)
    }

    /// Delete `policy_id` upstream, then release its owner record (tolerating release failure).
    pub(crate) fn delete_owned_autorag(&self, policy_id: &str) -> Result<()> {
        self.autorag.delete_policy(policy_id)?;
        release_owner(
            "Auto-RAG policy",
            policy_id,
            self.owners.remove_autorag_owner(policy_id),
        );
        Ok(())
    }
}

fn owner_registration_failed(kind: &str, id: &str, owner: &str, err: Error) -> Error {
    model::log::error(
        "gamja-console",
        "resource created upstream but failed to persist owner",
        &[
            model::log::Field::str("kind", kind),
            model::log::Field::str("resource_id", id),
            model::log::Field::str("principal", owner),
            model::log::Field::display("error", &err),
        ],
    );
    Error::OutcomeUnknown(
        format!("{kind} '{id}' created but ownership registration failed: {err}").into(),
    )
}

fn release_owner(kind: &str, id: &str, result: Result<()>) {
    if let Err(err) = result {
        model::log::warn(
            "gamja-console",
            "resource deleted upstream but failed to remove owner record",
            &[
                model::log::Field::str("kind", kind),
                model::log::Field::str("resource_id", id),
                model::log::Field::display("error", &err),
            ],
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        autorag_ops::InMemoryAutoRagBackend,
        branch_ops::InMemoryBranchBackend,
        projection_ops::InMemoryProjectionBackend,
        shared::{
            owner_state::TableOwnerStateBackend,
            tests::{test_failing_write_tables, test_tables},
        },
    };
    use contracts::table::PlatformTableClient;

    pub(crate) fn in_memory_catalogs(tables: PlatformTableClient) -> ResourceCatalogs {
        ResourceCatalogs {
            branches: BranchCatalogService::with_backend(
                Arc::new(InMemoryBranchBackend::default()),
            ),
            projections: ProjectionCatalogService::with_backend(Arc::new(
                InMemoryProjectionBackend::default(),
            )),
            autorag: AutoRagCatalogService::with_backend(Arc::new(
                InMemoryAutoRagBackend::default(),
            )),
            owners: Arc::new(TableOwnerStateBackend::new(tables)),
        }
    }

    fn autorag_req() -> CreateAutoRagPolicyReq {
        serde_json::from_slice(
            br#"{"policy_id":"rag-owner-test","source_bucket":"bucket-a","target_table":"docs_tbl"}"#,
        )
        .unwrap()
    }

    #[test]
    fn owned_autorag_upsert_fails_closed_and_delete_tolerates_owner_release_error() {
        let failing = in_memory_catalogs(test_failing_write_tables());
        let err = failing
            .upsert_owned_autorag(&autorag_req(), Some("admin"))
            .unwrap_err();
        assert!(
            matches!(err, Error::OutcomeUnknown(ref msg) if msg.contains("rag-owner-test")),
            "owner persistence failure must be OutcomeUnknown, got {err:?}"
        );
        assert!(failing.autorag.get_status("rag-owner-test").is_ok());
        failing.delete_owned_autorag("rag-owner-test").unwrap();
        assert!(matches!(
            failing.autorag.get_status("rag-owner-test"),
            Err(Error::NotFound)
        ));

        let ok = in_memory_catalogs(test_tables());
        ok.upsert_owned_autorag(&autorag_req(), Some("admin"))
            .unwrap();
        ok.upsert_owned_autorag(&autorag_req(), None).unwrap();
        assert_eq!(
            ok.owners
                .load_autorag_owners()
                .unwrap()
                .get("rag-owner-test")
                .map(String::as_str),
            Some("admin")
        );
        ok.delete_owned_autorag("rag-owner-test").unwrap();
        assert!(ok.owners.load_autorag_owners().unwrap().is_empty());
    }
}
