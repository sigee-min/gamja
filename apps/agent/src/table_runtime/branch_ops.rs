//! Agent `TableRuntime` branch catalog (`BranchStore`) and branch query/mutation methods.

use super::TableRuntime;
use contracts::{
    branch::{
        BranchId, BranchRef, BranchScope, BranchSelector, CreateBranchReq, DeleteBranchReq,
        DiffBranchReq, DiffPage, MergeBranchReq, MergeReport, TableMergePort,
    },
    table::{
        DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp,
        MultiVectorQueryReq, MultiVectorQueryResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        ScanReq, ScanResp, TableBranchContext, UpdateItemReq, UpdateItemResp, VectorQueryReq,
        VectorQueryResp,
    },
};
use model::Result;
use pool::branch::{
    BranchStore, DecodedTableRow, MergeApplierRegistry, TableBranchDecoder, TableMergeApplier,
};
use std::sync::Arc;
use table::engine::{TableEngine, branch::DecodedBranchRow};

struct EngineTableBranchDecoder(Arc<TableEngine>);

impl TableBranchDecoder for EngineTableBranchDecoder {
    fn row_prefix(&self, snap: &volume::Snapshot, name: &str) -> Result<Vec<u8>> {
        table::engine::branch::branch_row_prefix(snap, name)
    }

    fn decode_row(
        &self,
        snap: &volume::Snapshot,
        raw_key: &[u8],
        raw_value: Option<&[u8]>,
    ) -> Result<Option<DecodedTableRow>> {
        let Some(decoded) = self.0.decode_branch_row(snap, raw_key, raw_value)? else {
            return Ok(None);
        };
        Ok(Some(DecodedTableRow {
            table_id: decoded.table_id,
            table_name: decoded.table_name,
            key: decoded.key,
            pk: decoded.pk,
            item: decoded.item,
        }))
    }
}

impl TableRuntime {
    /// Decode a raw table overlay `(key, value)` pair into its typed table name, primary key, and
    /// full item map (`None` for derived `/lsi/` index entries).
    pub fn decode_branch_row(
        &self,
        snap: &volume::Snapshot,
        raw_key: &[u8],
        raw_value: Option<&[u8]>,
    ) -> Result<Option<DecodedBranchRow>> {
        self.engine.decode_branch_row(snap, raw_key, raw_value)
    }

    /// Returns [`BranchStore`] wired to the agent's Tier 1 `pool::approval::Runtime` and the
    /// table engine's typed diff decoder and write-path [`TableMergeApplier`].
    pub fn branch_store(&self) -> BranchStore {
        let engine = Arc::new(self.engine.clone());
        let table_port: Arc<dyn TableMergePort> = Arc::clone(&engine) as Arc<dyn TableMergePort>;
        let decoder: Arc<dyn TableBranchDecoder> = Arc::new(EngineTableBranchDecoder(engine));
        let registry = Arc::new(
            MergeApplierRegistry::new()
                .with_applier(Arc::new(TableMergeApplier::new(table_port)))
                .with_table_decoder(decoder),
        );
        BranchStore::with_runtime(
            Arc::clone(&self.store),
            Arc::clone(&self.runtime),
            self.branch_frame_format.clone(),
        )
        .with_merge_registry(registry)
    }

    pub fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        self.branch_store().create_branch(req)
    }

    pub fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef> {
        self.branch_store().get_branch(branch_id)
    }

    pub fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        self.branch_store().list_branches(scope)
    }

    pub fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        self.branch_store().diff_branches(req)
    }

    pub fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        self.branch_store().merge_branch(req)
    }

    pub fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        self.branch_store().delete_branch(req)
    }

    pub fn record_branch_timestamp(&self, ts_ms: u64) -> Result<u64> {
        self.engine.record_branch_timestamp(ts_ms)
    }

    pub fn put_item_branch(
        &self,
        req: &PutItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<PutItemResp> {
        self.timed_write(|| self.engine.put_item_branch(req, ctx))
    }

    pub fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<GetItemResp> {
        self.timed_read(|| self.engine.get_item_branch(req, ctx))
    }

    pub fn update_item_branch(
        &self,
        req: &UpdateItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<UpdateItemResp> {
        self.timed_write(|| self.engine.update_item_branch(req, ctx))
    }

    pub fn delete_item_branch(
        &self,
        req: &DeleteItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<DeleteItemResp> {
        self.timed_write(|| self.engine.delete_item_branch(req, ctx))
    }

    pub fn branch_gsi_owner(
        &self,
        req: &contracts::table::BranchGsiRequest,
    ) -> Result<contracts::table::BranchGsiReply> {
        self.timed_read(|| self.engine.branch_gsi_owner(req))
    }

    pub fn query_branch(
        &self,
        req: &QueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<QueryResp> {
        self.timed_read(|| self.engine.query_branch(req, ctx))
    }

    pub fn scan_branch(&self, req: &ScanReq, ctx: Option<&TableBranchContext>) -> Result<ScanResp> {
        self.timed_read(|| self.engine.scan_branch(req, ctx))
    }

    pub fn vector_query_branch(
        &self,
        req: &VectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<VectorQueryResp> {
        self.engine.vector_query_branch(req, ctx)
    }

    pub fn vector_query_selector(
        &self,
        req: &VectorQueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<VectorQueryResp> {
        self.engine.vector_query_selector(req, selector)
    }

    pub fn hybrid_query_branch(
        &self,
        req: &HybridQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<HybridQueryResp> {
        self.engine.hybrid_query_branch(req, ctx)
    }

    pub fn multi_vector_query_branch(
        &self,
        req: &MultiVectorQueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<MultiVectorQueryResp> {
        self.engine.multi_vector_query_branch(req, ctx)
    }
}
