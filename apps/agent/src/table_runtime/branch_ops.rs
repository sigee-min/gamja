//! Agent `TableRuntime` branch catalog (`BranchStore`) and typed diff row decoder.

use super::TableRuntime;
use crate::runtime::microstore_routing::MicroStoreTableRouter;
use contracts::branch::TableMergePort;
use model::Result;
use pool::branch::{
    BranchStore, DecodedTableRow, MergeApplierRegistry, TableBranchDecoder, TableMergeApplier,
};
use std::sync::Arc;
use table::engine::TableEngine;

pub(crate) enum BranchRows {
    Direct(Arc<TableEngine>),
    Routed(Arc<MicroStoreTableRouter>),
}

impl TableBranchDecoder for BranchRows {
    fn row_prefix(&self, snap: &volume::Snapshot, name: &str) -> Result<Vec<u8>> {
        table::engine::branch::branch_row_prefix(snap, name)
    }

    fn decode_row(
        &self,
        snap: &volume::Snapshot,
        raw_key: &[u8],
        raw_value: Option<&[u8]>,
    ) -> Result<Option<DecodedTableRow>> {
        let Some((id, key)) = table::keys::parse_row_key(raw_key)? else {
            return Ok(None);
        };
        let runtime;
        let engine = match self {
            Self::Direct(engine) => engine.as_ref(),
            Self::Routed(router) => {
                runtime = router.engine_for_table(id)?;
                runtime.engine()
            }
        };
        engine.decode_branch_row(snap, id, key, raw_value).map(Some)
    }
}

impl TableRuntime {
    /// Returns [`BranchStore`] wired to the agent's Tier 1 `pool::approval::Runtime` and the
    /// table engine's typed diff decoder and write-path [`TableMergeApplier`].
    pub fn branch_store(&self) -> BranchStore {
        let engine = Arc::new(self.engine.clone());
        let table_port: Arc<dyn TableMergePort> = Arc::clone(&engine) as Arc<dyn TableMergePort>;
        let decoder: Arc<dyn TableBranchDecoder> = Arc::new(BranchRows::Direct(engine));
        let registry = Arc::new(
            MergeApplierRegistry::new()
                .with_applier(Arc::new(TableMergeApplier::new(table_port)))
                .with_table_decoder(decoder),
        );
        BranchStore::with_runtime(Arc::clone(&self.store), Arc::clone(&self.runtime))
            .with_merge_registry(registry)
    }
}
