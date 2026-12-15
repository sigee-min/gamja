//! User Table item read paths (`get`, `query`, `scan`) with branch and time-travel routing.

use super::{
    super::{TableItemsQueryRequest, TableItemsResponse},
    resolve_table_branch_context, send_branch_table_rpc,
};
use crate::table_view::resolve_table;
use crate::user_table_codec::{client_for_key, decode_cursor, encode_cursor, parse_key_scalar_str};
use contracts::table::{
    AttributeType, BranchTableRpcReq, BranchTableRpcResp, GetItemReq, Item, KeyCondition,
    KeyScalar, MAX_QUERY_LIMIT, PartitionDirectorySnapshot, QueryReq, ScanReq, TableBranchContext,
    TableKey, TablePort, TableScanPort, TableSchema, json_codec::encode_item,
};
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use transport::{AgentPool, ControllerClient};

pub(super) struct QueryExecOpts<'a> {
    pub(super) limit: usize,
    pub(super) exclusive_start_key: Option<TableKey>,
    pub(super) branch_ctx: Option<&'a TableBranchContext>,
}

pub fn query_table_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: TableItemsQueryRequest,
) -> Result<(TableSchema, TableItemsResponse)> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, false)?;
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let limit = crate::shared::http::parse_bounded_limit(
        req.limit,
        100,
        MAX_QUERY_LIMIT,
        "limit must be within 1..=1024",
    )?;
    let exclusive_start_key = req
        .cursor
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(decode_cursor)
        .transpose()?;
    let opts = QueryExecOpts {
        limit,
        exclusive_start_key,
        branch_ctx: branch_ctx.as_ref(),
    };

    let result = match req.mode.as_str() {
        "get" => run_get_item(
            pool,
            controller,
            dir.as_ref(),
            &schema,
            &req,
            opts.branch_ctx,
        ),
        "query" => run_query_items(pool, controller, dir.as_ref(), &schema, &req, opts),
        "scan" => run_scan_items(pool, controller, dir.as_ref(), &schema, opts),
        _ => Err(Error::InvalidArgument(
            "query mode must be 'get', 'query', or 'scan'".into(),
        )),
    }?;
    Ok((schema, result))
}

fn parse_required_pk(
    raw: Option<&str>,
    kind: AttributeType,
    msg: &'static str,
) -> Result<KeyScalar> {
    let pk_raw = raw
        .filter(|s| !s.is_empty())
        .ok_or(Error::InvalidArgument(msg.into()))?;
    parse_key_scalar_str(pk_raw, kind)
}

pub(super) fn build_items_response(
    raw_items: Vec<Item>,
    last_evaluated_key: Option<TableKey>,
) -> Result<TableItemsResponse> {
    let items = raw_items
        .iter()
        .map(|item| encode_item(item).map(Value::Object))
        .collect::<Result<Vec<_>>>()?;
    let count = items.len();
    let next_cursor = last_evaluated_key.as_ref().map(encode_cursor).transpose()?;
    Ok(TableItemsResponse {
        items,
        count,
        next_cursor,
    })
}

fn run_get_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    req: &TableItemsQueryRequest,
    branch_ctx: Option<&TableBranchContext>,
) -> Result<TableItemsResponse> {
    let pk = parse_required_pk(
        req.pk.as_deref(),
        schema.key_schema.partition_key.kind,
        "get mode requires pk",
    )?;
    let sk = match (&schema.key_schema.sort_key, req.sk.as_deref()) {
        (Some(sk_attr), Some(raw)) if !raw.is_empty() => {
            Some(parse_key_scalar_str(raw, sk_attr.kind)?)
        }
        (Some(_), _) => return Err(Error::InvalidArgument("get mode requires sort key".into())),
        (None, _) => None,
    };
    let key = TableKey { pk, sk };
    key.validate()?;
    let get_req = GetItemReq {
        table_id: schema.id,
        key: key.clone(),
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    let resp = if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::GetItem {
                req: get_req,
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::GetItem(r) => r,
            _ => {
                return Err(Error::backend_message("unexpected branch GetItem response"));
            }
        }
    } else {
        let client = client_for_key(pool, controller, dir, schema.id, &key)?;
        client.get_item(&get_req)?
    };
    build_items_response(resp.item.into_iter().collect(), None)
}

fn run_query_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    req: &TableItemsQueryRequest,
    opts: QueryExecOpts<'_>,
) -> Result<TableItemsResponse> {
    let pk_scalar = parse_required_pk(
        req.pk.as_deref(),
        schema.key_schema.partition_key.kind,
        "query mode requires pk",
    )?;
    let key_for_route = TableKey {
        pk: pk_scalar.clone(),
        sk: None,
    };
    let mut expr_attr_names = BTreeMap::new();
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_names.insert("#pk".into(), schema.key_schema.partition_key.name.clone());
    expr_attr_values.insert(":pk".into(), pk_scalar.to_attribute_value());
    let mut expression = "#pk = :pk".to_owned();
    if let (Some(sk_attr), Some(sk_raw)) = (
        &schema.key_schema.sort_key,
        req.sk.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        let sk_scalar = parse_key_scalar_str(sk_raw, sk_attr.kind)?;
        expr_attr_names.insert("#sk".into(), sk_attr.name.clone());
        expr_attr_values.insert(":sk".into(), sk_scalar.to_attribute_value());
        expression.push_str(" AND #sk = :sk");
    }
    let query_req = QueryReq {
        table_id: schema.id,
        index_name: None,
        key_condition: KeyCondition {
            expression,
            expr_attr_names,
            expr_attr_values,
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        scan_index_forward: true,
        limit: opts.limit,
        exclusive_start_key: opts.exclusive_start_key,
    };
    let resp = if let Some(ctx) = opts.branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::Query {
                req: query_req,
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::Query(r) => r,
            _ => return Err(Error::backend_message("unexpected branch Query response")),
        }
    } else {
        let client = client_for_key(pool, controller, dir, schema.id, &key_for_route)?;
        client.query(&query_req)?
    };
    build_items_response(resp.items, resp.last_evaluated_key)
}

pub(super) fn run_scan_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    dir: Option<&PartitionDirectorySnapshot>,
    schema: &TableSchema,
    opts: QueryExecOpts<'_>,
) -> Result<TableItemsResponse> {
    let scan_req = ScanReq {
        table_id: schema.id,
        index_name: None,
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: false,
        segment: 0,
        total_segments: 1,
        limit: opts.limit,
        exclusive_start_key: opts.exclusive_start_key,
    };
    let resp = if let Some(ctx) = opts.branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::Scan {
                req: scan_req,
                ctx: ctx.clone(),
            },
        )? {
            BranchTableRpcResp::Scan(r) => r,
            _ => return Err(Error::backend_message("unexpected branch Scan response")),
        }
    } else {
        let mut pooled = pool.pooled_table().with_cache_capacity(1);
        if let Some(ctrl) = controller {
            pooled = pooled.with_controller(ctrl.clone());
        }
        pooled.put_cached_schema(schema.clone())?;
        if let Some(snapshot) = dir {
            pooled.put_cached_directory(snapshot.clone())?;
        }
        pooled.scan(&scan_req)?
    };
    build_items_response(resp.items, resp.last_evaluated_key)
}
