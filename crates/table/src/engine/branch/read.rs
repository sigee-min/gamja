//! Branch-isolated `TableEngine` read operations (`GetItem`, `Query`, `Scan`).

use crate::{
    engine::{
        TableEngine,
        branch_view::{TableBranchViewExt, is_main_latest_context, selector_from_context},
        codec::{decode_lsi_value, parse_pk_ord_from_row_key, row_is_expired},
        projection::{enforce_split_range_snapshot, project_gsi_item, resolve_lsi_value},
        scanner::{
            PageCollector, PreparedQuery, ResolvedIndex, gsi_query_start_after, gsi_sk_bounds,
            lsi_query_start_after, lsi_sk_bounds, pk_segment, primary_query_start_after,
            primary_sk_bounds,
        },
    },
    keys,
};
use branch::{View, is_main_latest_selector};
use contracts::{
    branch::BranchSelector,
    table::{
        GetItemReq, GetItemResp, GlobalSecondaryIndex, LocalSecondaryIndex, QueryReq, QueryResp,
        ScanReq, ScanResp, TableBranchContext, TableKey,
    },
};
use model::{Error, Result};

impl TableEngine {
    pub fn get_item_branch(
        &self,
        req: &GetItemReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<GetItemResp> {
        if is_main_latest_context(ctx) {
            return self.get_item_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.get_item_selector(req, Some(&sel))
    }

    pub fn get_item_selector(
        &self,
        req: &GetItemReq,
        selector: Option<&BranchSelector>,
    ) -> Result<GetItemResp> {
        if is_main_latest_selector(selector) {
            return self.get_item_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let (snap, _schema, proj) = self.prepare_get_item(req)?;
        let view = View::open(&snap, sel)?;
        enforce_split_range_snapshot(&snap, req.table_id, &req.key.pk)?;
        let r_key = keys::row_key(req.table_id, &req.key)?;
        let item = match view.get_key(&snap, &r_key)? {
            Some(raw) if !row_is_expired(&raw) => {
                let doc = view.decode_row(&snap, self.slab_port().as_ref(), &raw)?;
                match &proj {
                    Some(p) => Some(p.apply(&doc)?),
                    None => Some(doc),
                }
            }
            _ => None,
        };
        self.record_read(req.table_id);
        Ok(GetItemResp { item })
    }

    pub fn query_branch(
        &self,
        req: &QueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<QueryResp> {
        if is_main_latest_context(ctx) {
            return self.query_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.query_selector(req, Some(&sel))
    }

    pub fn query_selector(
        &self,
        req: &QueryReq,
        selector: Option<&BranchSelector>,
    ) -> Result<QueryResp> {
        if is_main_latest_selector(selector) {
            return self.query_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let prepared = self.prepare_query(req)?;

        let snap = self.store.snapshot()?;
        self.validate_plan(&snap, &prepared.schema)?;
        let view = View::open(&snap, sel)?;
        let mut page =
            PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());
        let ctx = BranchQueryCtx {
            snap: &snap,
            slab: self.slab_port().as_ref(),
            view: &view,
            req,
            prepared: &prepared,
        };

        match prepared.index() {
            ResolvedIndex::Primary => scan_branch_primary(&ctx, &mut page)?,
            ResolvedIndex::Lsi(lsi) => scan_branch_lsi(&ctx, lsi, &mut page)?,
            ResolvedIndex::Gsi(gsi) => scan_branch_gsi(&ctx, gsi, &mut page)?,
        }
        self.record_read(req.table_id);
        Ok(page.into_query_resp())
    }

    pub fn scan_branch(&self, req: &ScanReq, ctx: Option<&TableBranchContext>) -> Result<ScanResp> {
        if is_main_latest_context(ctx) {
            return self.scan_impl(req);
        }
        let sel = ctx.map(selector_from_context).unwrap_or_default();
        self.scan_selector(req, Some(&sel))
    }

    pub fn scan_selector(
        &self,
        req: &ScanReq,
        selector: Option<&BranchSelector>,
    ) -> Result<ScanResp> {
        if is_main_latest_selector(selector) {
            return self.scan_impl(req);
        }
        let sel = selector.ok_or(Error::InvalidArgument("missing selector".into()))?;
        let prepared = self.prepare_scan(req)?;

        let snap = self.store.snapshot()?;
        self.validate_plan(&snap, &prepared.schema)?;
        let view = View::open(&snap, sel)?;
        let row_pfx = keys::row_prefix(req.table_id)?;
        let row_end = keys::prefix_end(&row_pfx);
        let mut page =
            PageCollector::new(req.limit, prepared.filter.as_ref(), prepared.proj.as_ref());

        view.scan_merged_range(
            &snap,
            &row_pfx,
            row_end.as_deref(),
            prepared.start_after.as_deref(),
            true,
            |k, v| {
                if row_is_expired(v) {
                    return Ok(true);
                }
                if req.total_segments > 1 {
                    let pk_ord = parse_pk_ord_from_row_key(req.table_id, k)?;
                    if pk_segment(pk_ord, req.total_segments) != req.segment {
                        return Ok(true);
                    }
                }
                let key = keys::decode_row_key(req.table_id, k)?;
                let item = view.decode_row(&snap, self.slab_port().as_ref(), v)?;
                page.accept(key, item)?;
                Ok(!page.is_full())
            },
        )?;

        self.record_read(req.table_id);
        Ok(page.into_scan_resp())
    }
}

struct BranchQueryCtx<'a> {
    snap: &'a volume::Snapshot,
    slab: &'a dyn contracts::slab::SlabPort,
    view: &'a View,
    req: &'a QueryReq,
    prepared: &'a PreparedQuery<'a>,
}

fn scan_branch_primary(ctx: &BranchQueryCtx<'_>, page: &mut PageCollector<'_>) -> Result<()> {
    enforce_split_range_snapshot(ctx.snap, ctx.req.table_id, &ctx.prepared.parsed.pk)?;
    let prefix = keys::row_pk_prefix(ctx.req.table_id, &ctx.prepared.parsed.pk)?;
    let (range_start, range_end) = primary_sk_bounds(&prefix, ctx.prepared.parsed.sk.as_ref())?;
    let start_after = primary_query_start_after(
        ctx.req.table_id,
        &ctx.prepared.schema.key_schema,
        &ctx.prepared.parsed.pk,
        ctx.req.exclusive_start_key.as_ref(),
    )?;
    ctx.view.scan_merged_range(
        ctx.snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        ctx.req.scan_index_forward,
        |k, v| {
            if !page.has_budget() {
                return Ok(false);
            }
            if row_is_expired(v) {
                return Ok(true);
            }
            let key = keys::decode_row_key(ctx.req.table_id, k)?;
            let item = ctx.view.decode_row(ctx.snap, ctx.slab, v)?;
            page.accept(key, item)?;
            Ok(true)
        },
    )
}

fn scan_branch_lsi(
    ctx: &BranchQueryCtx<'_>,
    lsi: &LocalSecondaryIndex,
    page: &mut PageCollector<'_>,
) -> Result<()> {
    enforce_split_range_snapshot(ctx.snap, ctx.req.table_id, &ctx.prepared.parsed.pk)?;
    let lsi_id = keys::deterministic_index_id(&lsi.name);
    let prefix = keys::lsi_pk_prefix(ctx.req.table_id, lsi_id, &ctx.prepared.parsed.pk)?;
    let (range_start, range_end) = lsi_sk_bounds(&prefix, ctx.prepared.parsed.sk.as_ref())?;
    let start_after = lsi_query_start_after(
        &prefix,
        lsi,
        &ctx.prepared.parsed.pk,
        ctx.req.exclusive_start_key.as_ref(),
        ctx.req.scan_index_forward,
    )?;
    ctx.view.scan_merged_range(
        ctx.snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        ctx.req.scan_index_forward,
        |k, v| {
            if !page.has_budget() {
                return Ok(false);
            }
            let (row_pk, lsi_sk, base_sk) = keys::decode_lsi_key(ctx.req.table_id, lsi_id, k)?;
            let base_key = TableKey {
                pk: row_pk.clone(),
                sk: Some(base_sk),
            };
            let Some(raw) = visible_index_base_row(ctx, &base_key)? else {
                return Ok(true);
            };
            let Some(item) = resolve_lsi_value(&ctx.prepared.schema, lsi, v, || {
                ctx.view.decode_row(ctx.snap, ctx.slab, &raw).map(Some)
            })?
            else {
                return Ok(true);
            };
            page.accept(
                TableKey {
                    pk: row_pk,
                    sk: Some(lsi_sk),
                },
                item,
            )?;
            Ok(true)
        },
    )
}

fn visible_index_base_row(
    ctx: &BranchQueryCtx<'_>,
    key: &TableKey,
) -> Result<Option<bytes::Bytes>> {
    let row_key = keys::row_key(ctx.req.table_id, key)?;
    Ok(ctx
        .view
        .get_key(ctx.snap, &row_key)?
        .filter(|raw| !row_is_expired(raw)))
}

fn scan_branch_gsi(
    ctx: &BranchQueryCtx<'_>,
    gsi: &GlobalSecondaryIndex,
    page: &mut PageCollector<'_>,
) -> Result<()> {
    let gsi_id = keys::deterministic_index_id(&gsi.name);
    let prefix = keys::gsi_pk_prefix(ctx.req.table_id, gsi_id, &ctx.prepared.parsed.pk)?;
    let (range_start, range_end) = gsi_sk_bounds(&prefix, ctx.prepared.parsed.sk.as_ref())?;
    let start_after = gsi_query_start_after(
        &prefix,
        gsi,
        &ctx.prepared.parsed.pk,
        ctx.req.exclusive_start_key.as_ref(),
        ctx.req.scan_index_forward,
    )?;
    ctx.view.scan_merged_range(
        ctx.snap,
        &range_start,
        range_end.as_deref(),
        start_after.as_deref(),
        ctx.req.scan_index_forward,
        |k, v| {
            if !page.has_budget() {
                return Ok(false);
            }
            let (gsi_pk, gsi_sk, base_key) = keys::decode_gsi_key(ctx.req.table_id, gsi_id, k)?;
            let Some(raw) = visible_index_base_row(ctx, &base_key)? else {
                return Ok(true);
            };
            let item = match decode_lsi_value(v)? {
                Some(it) => it,
                None => {
                    let full = ctx.view.decode_row(ctx.snap, ctx.slab, &raw)?;
                    project_gsi_item(&full, &ctx.prepared.schema, gsi).into_owned()
                }
            };
            page.accept(
                TableKey {
                    pk: gsi_pk,
                    sk: gsi_sk,
                },
                item,
            )?;
            Ok(true)
        },
    )
}
