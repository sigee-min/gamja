//! Term-checked controller callbacks on the partition maintenance channel.
use super::{MicroStoreTableRouter, MicroStoreTx2pcResolver};
use contracts::table::{
    ddl_publication::{Change, DirectDdlStore},
    decision::Outcome,
};
use model::{Error, Result};
use stack::publication::table::{
    CatalogReply, CatalogRequest, ClusterImage, PartitionReply, PartitionRequest, encode_cluster,
};
use transport::ControllerClient;

impl MicroStoreTableRouter {
    pub(crate) fn attach_publication_client(&self, client: ControllerClient) -> Result<()> {
        self.publication_client
            .set(client)
            .map_err(|_| Error::conflict("duplicate publication client"))
    }
    pub(crate) fn publication_client(&self) -> Result<&ControllerClient> {
        self.publication_client
            .get()
            .ok_or_else(|| Error::outcome_unknown("controller unavailable"))
    }

    pub(super) fn recover_partition(&self, raw: &[u8]) -> Result<usize> {
        let image: ClusterImage = serde_json::from_slice(raw).map_err(Error::backend)?;
        if encode_cluster(&image)? != raw {
            return Err(Error::corruption("partition preparation changed"));
        }
        let req = CatalogRequest::Closed(Box::new(image.reference.clone()));
        match self.publication_client()?.table_publication(&req)? {
            CatalogReply::Closed(Some(winner)) => {
                self.apply_partition_request(PartitionRequest::Release(Box::new(image), winner))?;
                Ok(1)
            }
            CatalogReply::Closed(None) => Ok(0),
            _ => Err(Error::outcome_unknown("unresolved partition")),
        }
    }

    pub(super) fn apply_partition_request(&self, req: PartitionRequest) -> Result<PartitionReply> {
        if self.owns_local_ddl() {
            return Err(Error::Unauthorized);
        }
        let image = match &req {
            PartitionRequest::Verify(p) => {
                return p
                    .projection_evidence(&MicroStoreTx2pcResolver(self))
                    .map(|record| PartitionReply::Evidence(record.decision));
            }
            PartitionRequest::Stage(i)
            | PartitionRequest::Install(i)
            | PartitionRequest::Release(i, _) => i,
        };
        let bytes = encode_cluster(image)?;
        let plan = &image.plan;
        let id = plan.schema.id;
        let key = id.get().to_be_bytes();
        let decision = image.reference.decision;
        let _ddl = self.ddl_lock.lock();
        let runtime = self.engine_for_table(id)?;
        let engine = runtime.engine();
        match req {
            PartitionRequest::Stage(_) => {
                engine.stage_partition_ddl(plan, decision, &bytes)?;
            }
            PartitionRequest::Install(_) => {
                if plan.change.creates() && !engine.released_ddl(decision)? {
                    let shard = self.router.pin_key_healthy(&key)?;
                    if !Arc::ptr_eq(&runtime, &self.resolve_shard_engine(&shard)?) {
                        return Err(Error::conflict("partition placement changed"));
                    }
                }
                engine.install_partition_ddl(plan, decision, &bytes)?;
                if plan.change == Change::Delete {
                    self.router.unpin_key(&key)?;
                }
            }
            PartitionRequest::Release(_, outcome) => {
                engine.release_partition_ddl(plan, decision, &bytes, outcome)?;
                if plan.change == Change::Delete && outcome == Outcome::Commit {
                    self.router.unpin_key(&key)?;
                }
            }
            PartitionRequest::Verify(_) => return Err(Error::Unauthorized),
        }
        Ok(PartitionReply::Ack)
    }
}

use contracts::table::{
    TableId,
    ddl_publication::{ImagePage, Plan},
    decision::DecisionId,
};
use std::sync::Arc;

/// Bind the embedded participant to the router's global DDL lock and durable
/// routing pins. A per-shard catalog cannot prove cross-shard name uniqueness.
pub(crate) struct EmbeddedPublication<'a> {
    router: &'a MicroStoreTableRouter,
    runtime: Arc<crate::table_runtime::TableRuntime>,
}

impl MicroStoreTableRouter {
    pub(crate) fn next_index_table_id(&self) -> Result<TableId> {
        if !self.owns_local_ddl() {
            return Err(Error::Unauthorized);
        }
        self.table_ids.user_table_id(self)
    }

    pub(crate) fn embedded_publication(&self, id: TableId) -> Result<EmbeddedPublication<'_>> {
        if !self.owns_local_ddl() {
            return Err(Error::Unauthorized);
        }
        Ok(EmbeddedPublication {
            router: self,
            runtime: self.engine_for_table(id)?,
        })
    }
}

impl DirectDdlStore for EmbeddedPublication<'_> {
    fn stage_ddl(&self, plan: &Plan, id: DecisionId, image: &[u8]) -> Result<()> {
        let router = self.router;
        let _guard = router.ddl_lock.lock();
        let engine = self.runtime.engine();
        if plan.change.creates() && engine.ddl_image(id)?.is_none() {
            if router.table_ids.user_table_id(router)? != plan.schema.id {
                return Err(Error::conflict("embedded allocation changed"));
            }
            match router.lookup_local_schema_by_name(&plan.schema.table_name()?) {
                Ok(_) => return Err(Error::conflict("name already reserved")),
                Err(Error::NotFound) => (),
                Err(e) => return Err(e),
            }
        }
        engine.stage_ddl(plan, id, image)
    }
    fn settle_ddl(
        &self,
        plan: &Plan,
        id: DecisionId,
        image: &[u8],
        outcome: Outcome,
    ) -> Result<()> {
        self.project(plan, id, image, outcome, false)
    }
    fn pending_ddl(&self, after: Option<&[u8]>, limit: usize) -> Result<ImagePage> {
        self.runtime.engine().pending_ddl(after, limit)
    }
    fn ddl_image(&self, id: DecisionId) -> Result<Option<Vec<u8>>> {
        self.runtime.engine().ddl_image(id)
    }
    fn released_ddl(&self, id: DecisionId) -> Result<bool> {
        self.runtime.engine().released_ddl(id)
    }
}

impl EmbeddedPublication<'_> {
    pub(crate) fn install_index(&self, plan: &Plan, id: DecisionId, image: &[u8]) -> Result<()> {
        self.project(plan, id, image, Outcome::Commit, true)
    }
    pub(crate) fn release_index(&self, plan: &Plan, id: DecisionId, image: &[u8]) -> Result<()> {
        let _guard = self.router.ddl_lock.lock();
        self.runtime
            .engine()
            .release_partition_ddl(plan, id, image, Outcome::Commit)
    }
    fn project(
        &self,
        plan: &Plan,
        id: DecisionId,
        image: &[u8],
        outcome: Outcome,
        retain: bool,
    ) -> Result<()> {
        let router = self.router;
        let _guard = router.ddl_lock.lock();
        let engine = self.runtime.engine();
        let key = plan.schema.id.get().to_be_bytes();
        if outcome == Outcome::Commit && plan.change.creates() && engine.ddl_image(id)?.is_some() {
            let shard = router.router.pin_key_healthy(&key)?;
            if !Arc::ptr_eq(&self.runtime, &router.resolve_shard_engine(&shard)?) {
                return Err(Error::conflict("embedded table placement changed"));
            }
        }
        if retain {
            return engine.install_partition_ddl(plan, id, image);
        }
        engine.settle_ddl(plan, id, image, outcome)?;
        if outcome == Outcome::Commit && plan.change == Change::Delete {
            router.router.unpin_key(&key)?;
            router.name_index.remove(&plan.schema.name);
        }
        Ok(())
    }
}
