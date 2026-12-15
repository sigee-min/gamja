#![forbid(unsafe_code)]
//! Branch / projection / Auto-RAG catalogs plus the canonical owner-persistence port, shared by
//! the User Portal (`UserOpsService` ACL checks) and the Admin Console (unscoped admin CRUD).

use crate::shared::owner_state::{OwnerStateBackend, TableOwnerStateBackend};
use crate::{
    autorag_ops::AutoRagCatalogService, branch_ops::BranchCatalogService,
    projection_ops::ProjectionCatalogService,
};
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
}
