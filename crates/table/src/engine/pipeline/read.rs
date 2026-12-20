//! Point, branch, and settled table reads separated from the mutation pipeline.

use super::encode_row_key;
use crate::{
    engine::{
        TableEngine,
        branch_view::{ReadView, non_main_selector},
        codec::{PreparedTxRecord, decode_row_from_snapshot_with_limit, row_is_expired, tx_cdc},
        projection::{enforce_split_range_snapshot, validate_key_against_schema},
    },
    expr::CompiledProjection,
};
use contracts::{
    branch::BranchSelector,
    slab::SlabPort,
    table::{GetItemReq, GetItemResp, Item, TableBranchContext, TableConflict, TableSchema},
};
use model::{Error, Result};
use volume::Snapshot;

fn decode_live_row(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    raw: &[u8],
    proj: Option<&CompiledProjection>,
    max_item_bytes: usize,
) -> Result<Item> {
    let doc = decode_row_from_snapshot_with_limit(snap, slab, raw, max_item_bytes)?;
    Ok(match proj {
        Some(p) => p.apply_owned(doc),
        None => doc,
    })
}

pub(in crate::engine) fn decode_and_project_row(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    raw: &[u8],
    proj: Option<&CompiledProjection>,
    max_item_bytes: usize,
) -> Result<Option<Item>> {
    if row_is_expired(raw) {
        return Ok(None);
    }
    decode_live_row(snap, slab, raw, proj, max_item_bytes).map(Some)
}

impl TableEngine {
    pub(crate) fn prepare_get_item(
        &self,
        req: &GetItemReq,
    ) -> Result<(Snapshot, TableSchema, Option<CompiledProjection>)> {
        req.validate()?;
        if req.consistent_read {
            let pk_ord = req.key.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        // A consistency barrier can admit a same-ID replacement. Pin the schema
        // and the row to the same post-barrier generation.
        let snap = self.store.snapshot()?;
        let schema = self.point_read_schema(&snap, req.table_id)?;
        validate_key_against_schema(&req.key, &schema.key_schema)?;
        let proj = req
            .projection_expr
            .as_deref()
            .map(|p| CompiledProjection::compile(p, &req.expr_attr_names))
            .transpose()?;
        Ok((snap, schema, proj))
    }

    pub(crate) fn get_item_impl(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.read_point(req, false, None)
    }

    pub fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<GetItemResp> {
        self.read_point(req, false, non_main_selector(ctx).as_ref())
    }

    /// Owner-only point read for resources participating in guarded publication.
    /// Checking the lock on another snapshot could report false absence after
    /// the decision but before delivery, including on a promoted replica.
    pub fn get_settled_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        if !req.consistent_read {
            return Err(Error::invalid_input(
                "consistent_read",
                "required for settled reads",
            ));
        }
        self.read_point(req, true, None)
    }

    fn read_point(
        &self,
        req: &GetItemReq,
        settled: bool,
        selector: Option<&BranchSelector>,
    ) -> Result<GetItemResp> {
        let (snap, schema, proj) = self.prepare_get_item(req)?;
        if selector.is_some() {
            schema.require_branchable()?;
        }
        let settled_row_key = if settled {
            let row = encode_row_key(req.table_id, &req.key)?;
            let lock = PreparedTxRecord::global_lock_key(&row)?;
            if snap.get_with(&lock, tx_cdc::RowLock::decode)?.is_some() {
                return Err(TableConflict::ItemLocked.into());
            }
            Some(row)
        } else {
            None
        };
        self.with_table_io_class(&schema, || {
            let view = ReadView::open(&snap, selector)?;
            enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
            let r_key = match settled_row_key {
                Some(k) => k,
                None => encode_row_key(req.table_id, &req.key)?,
            };
            let item = view.with_live_row(&snap, &r_key, |raw| {
                decode_live_row(
                    &snap,
                    self.slab_port().as_ref(),
                    raw,
                    proj.as_ref(),
                    schema.max_item_bytes(),
                )
            })?;
            self.record_read(req.table_id);
            Ok(GetItemResp { item })
        })
    }
}
