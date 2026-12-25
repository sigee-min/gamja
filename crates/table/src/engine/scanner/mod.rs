#![forbid(unsafe_code)]
//! Composable bounded cursor scanner for Primary `Query`, `LSI`/`GSI` `Query`, and segmented `Scan`.

mod filter;
mod gsi;
mod primary;

pub(crate) use filter::{
    PageCollector, gsi_sk_bounds, lsi_sk_bounds, pk_segment, primary_sk_bounds,
};
pub(crate) use gsi::{GsiCandidate, gsi_batch_size, secondary_start_after};

use crate::{
    engine::{
        TableEngine,
        branch_view::{ReadView, non_main_selector},
        projection::{enforce_split_range_snapshot, validate_key_against_schema},
    },
    expr::{CompiledFilter, CompiledKeyCondition, CompiledProjection, ParsedKeyCondition},
    keys,
};
use contracts::{
    branch::BranchSelector,
    table::{
        GlobalSecondaryIndex, KeySchema, LocalSecondaryIndex, QueryReq, QueryResp, ScanReq,
        ScanResp, TableBranchContext, TableSchema,
    },
};
use filter::compile_filter_and_projection;
use gsi::{execute_gsi_query, execute_lsi_query};
use model::{Error, Result};
use primary::{execute_base_scan, execute_primary_query};
use std::{borrow::Cow, sync::Arc};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueryIndex {
    Primary,
    Lsi(usize),
    Gsi(usize),
}

pub(crate) enum ResolvedIndex<'a> {
    Primary,
    Lsi(&'a LocalSecondaryIndex),
    Gsi(&'a GlobalSecondaryIndex),
}

/// Validated, compiled `Query` plan shared by base and branch query execution paths.
pub(crate) struct PreparedQuery<'a> {
    pub schema: Arc<TableSchema>,
    index: QueryIndex,
    pub parsed: ParsedKeyCondition,
    pub filter: Option<CompiledFilter<'a>>,
    pub proj: Option<CompiledProjection>,
}

impl PreparedQuery<'_> {
    pub(crate) fn index(&self) -> ResolvedIndex<'_> {
        match self.index {
            QueryIndex::Primary => ResolvedIndex::Primary,
            QueryIndex::Lsi(idx) => ResolvedIndex::Lsi(&self.schema.lsis[idx]),
            QueryIndex::Gsi(idx) => ResolvedIndex::Gsi(&self.schema.gsis[idx]),
        }
    }
}

/// Validated, compiled `Scan` plan shared by base and branch scan execution paths.
pub(crate) struct PreparedScan<'a> {
    pub schema: Arc<TableSchema>,
    pub filter: Option<CompiledFilter<'a>>,
    pub proj: Option<CompiledProjection>,
    pub start_after: Option<Vec<u8>>,
}

impl TableEngine {
    pub(crate) fn prepare_query<'a>(&self, req: &'a QueryReq) -> Result<PreparedQuery<'a>> {
        req.validate()?;
        let schema = self.get_table_schema(req.table_id)?;
        let index = match &req.index_name {
            None => QueryIndex::Primary,
            Some(name) => {
                if let Some(idx) = schema.lsis.iter().position(|l| &l.name == name) {
                    QueryIndex::Lsi(idx)
                } else if let Some(idx) = schema.gsis.iter().position(|g| &g.name == name) {
                    QueryIndex::Gsi(idx)
                } else {
                    return Err(Error::InvalidArgument("secondary index not found".into()));
                }
            }
        };
        if matches!(index, QueryIndex::Gsi(_)) && req.consistent_read {
            return Err(Error::InvalidArgument(
                "consistent read is not supported on global secondary indexes".into(),
            ));
        }
        let target_key_schema = match index {
            QueryIndex::Primary => Cow::Borrowed(&schema.key_schema),
            QueryIndex::Lsi(idx) => Cow::Owned(KeySchema {
                partition_key: schema.key_schema.partition_key.clone(),
                sort_key: Some(schema.lsis[idx].sort_key.clone()),
            }),
            QueryIndex::Gsi(idx) => Cow::Borrowed(&schema.gsis[idx].key_schema),
        };
        let parsed = CompiledKeyCondition::compile(&req.key_condition, &target_key_schema)?;
        if req.consistent_read {
            let pk_ord = parsed.pk.encode_order_key()?;
            self.bridge.read_fence(req.table_id, Some(&pk_ord))?;
        }
        let (filter, proj) = compile_filter_and_projection(
            Some(&req.key_condition.expr_attr_names),
            req.filter.as_ref(),
            &req.expr_attr_names,
            req.selection.expression(),
        )?;
        Ok(PreparedQuery {
            schema,
            index,
            parsed,
            filter,
            proj,
        })
    }

    pub(crate) fn prepare_scan<'a>(&self, req: &'a ScanReq) -> Result<PreparedScan<'a>> {
        req.validate()?;
        if req.index_name.is_some() {
            return Err(Error::InvalidArgument(
                "secondary index scan is not supported; use Query or base Scan".into(),
            ));
        }
        let schema = self.get_table_schema(req.table_id)?;
        if req.consistent_read {
            self.bridge.read_fence(req.table_id, None)?;
        }
        let (filter, proj) = compile_filter_and_projection(
            None,
            req.filter.as_ref(),
            &req.expr_attr_names,
            req.projection_expr.as_deref(),
        )?;
        let start_after = match &req.exclusive_start_key {
            Some(k) => {
                validate_key_against_schema(k, &schema.key_schema)?;
                Some(keys::row_key(req.table_id, k)?)
            }
            None => None,
        };
        Ok(PreparedScan {
            schema,
            filter,
            proj,
            start_after,
        })
    }

    pub(crate) fn query_impl(&self, req: &QueryReq) -> Result<QueryResp> {
        self.read_query_view(req, false, None)
    }

    pub fn query_branch(
        &self,
        req: &QueryReq,
        ctx: Option<&TableBranchContext>,
    ) -> Result<QueryResp> {
        self.read_query_view(req, false, non_main_selector(ctx).as_ref())
    }

    pub(super) fn read_query(&self, req: &QueryReq, settled: bool) -> Result<QueryResp> {
        self.read_query_view(req, settled, None)
    }

    fn read_query_view(
        &self,
        req: &QueryReq,
        settled: bool,
        selector: Option<&BranchSelector>,
    ) -> Result<QueryResp> {
        let prepared = self.prepare_query(req)?;
        if selector.is_some() {
            prepared.schema.require_branchable()?;
        }
        if settled && !req.consistent_read {
            self.bridge.read_fence(req.table_id, None)?;
        }
        // Pin routing before taking the MVCC snapshot. A flip before
        // revalidation forces a retry, even for an empty page.
        let route = match prepared.index() {
            ResolvedIndex::Gsi(index) if selector.is_none() => Some(self.gsi_route(
                &prepared.schema,
                super::projection::GsiOwner::Index(&index.name, &prepared.parsed.pk),
                false,
            )?),
            _ => None,
        };
        self.with_table_io_class(&prepared.schema, || {
            let snap = self.store.snapshot()?;
            self.validate_plan(&snap, &prepared.schema)?;
            // An invisible prepared create has no index entry to check. Probe
            // the base locks on this snapshot, including for sparse indexes.
            if settled {
                let rows = match prepared.index() {
                    ResolvedIndex::Primary => {
                        keys::row_pk_prefix(req.table_id, &prepared.parsed.pk)?
                    }
                    _ => keys::row_prefix(req.table_id)?,
                };
                Self::ensure_settled_prefix(&snap, &rows)?;
            }
            let view = ReadView::open(&snap, selector)?;
            let slab = self.slab_port().as_ref();
            let resp = match prepared.index() {
                ResolvedIndex::Primary => {
                    enforce_split_range_snapshot(&snap, req.table_id, &prepared.parsed.pk)?;
                    execute_primary_query(&snap, &view, slab, req, &prepared)?
                }
                ResolvedIndex::Lsi(lsi) => {
                    enforce_split_range_snapshot(&snap, req.table_id, &prepared.parsed.pk)?;
                    execute_lsi_query(&snap, &view, slab, req, &prepared, lsi)?
                }
                ResolvedIndex::Gsi(gsi) => {
                    let mut page = PageCollector::new(
                        req.limit,
                        prepared.filter.as_ref(),
                        prepared.proj.as_ref(),
                    );
                    match selector {
                        Some(sel) => {
                            super::branch::gsi::scan(self, sel, req, &prepared, gsi, &mut page)?
                        }
                        None => execute_gsi_query(
                            &snap,
                            self,
                            req,
                            &prepared,
                            gsi,
                            route
                                .as_ref()
                                .ok_or_else(|| Error::corruption("missing GSI route"))?,
                            &mut page,
                        )?,
                    }
                    page.into_query_resp()
                }
            };
            self.record_read(req.table_id);
            Ok(resp)
        })
    }

    pub(crate) fn scan_impl(&self, req: &ScanReq) -> Result<ScanResp> {
        self.scan_view(req, None)
    }

    pub fn scan_branch(&self, req: &ScanReq, ctx: Option<&TableBranchContext>) -> Result<ScanResp> {
        self.scan_view(req, non_main_selector(ctx).as_ref())
    }

    fn scan_view(&self, req: &ScanReq, selector: Option<&BranchSelector>) -> Result<ScanResp> {
        let prepared = self.prepare_scan(req)?;
        if selector.is_some() {
            prepared.schema.require_branchable()?;
        }
        self.with_table_io_class(&prepared.schema, || {
            let snap = self.store.snapshot()?;
            self.validate_plan(&snap, &prepared.schema)?;
            let view = ReadView::open(&snap, selector)?;
            let resp = execute_base_scan(&snap, &view, self.slab_port().as_ref(), req, &prepared)?;
            self.record_read(req.table_id);
            Ok(resp)
        })
    }
}
