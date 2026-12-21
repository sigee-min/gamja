//! User Table item read paths (`get`, `query`, `scan`) with branch and time-travel routing.

use super::{
    super::{TableItemsQueryRequest, TableItemsResponse},
    TableExec, resolve_table_branch_context,
};
use crate::user_table_codec::{decode_cursor, encode_cursor, parse_key_scalar_str};
use contracts::table::{
    AttributeType, GetItemReq, Item, KeyAttribute, KeyCondition, KeyScalar, MAX_QUERY_LIMIT,
    QueryReq, ScanReq, TableKey, TablePort, TableScanPort, TableSchema, UNEXPECTED_SORT_KEY,
    json_codec::encode_item,
};
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use transport::{AgentPool, ControllerClient};

pub fn query_table_items(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: TableItemsQueryRequest,
) -> Result<(TableSchema, TableItemsResponse)> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, false)?;
    let (schema, exec) = TableExec::open(pool, controller, table_name, branch_ctx.as_ref())?;
    let limit = crate::shared::http::parse_bounded_limit(
        req.limit,
        100,
        MAX_QUERY_LIMIT,
        "limit must be within 1..=1024",
    )?;
    let start_key = req
        .cursor
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(decode_cursor)
        .transpose()?;

    let result = match req.mode.as_str() {
        "get" => run_get_item(&exec, &schema, &req),
        "query" => run_query_items(&exec, &schema, &req, limit, start_key),
        "scan" => run_scan_items(&exec, &schema, limit, start_key),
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

fn parse_sort_key<'a>(
    schema: &'a TableSchema,
    raw: Option<&str>,
    required: bool,
) -> Result<Option<(&'a KeyAttribute, KeyScalar)>> {
    match (&schema.key_schema.sort_key, raw.filter(|s| !s.is_empty())) {
        (Some(sk_attr), Some(raw)) => Ok(Some((sk_attr, parse_key_scalar_str(raw, sk_attr.kind)?))),
        (Some(_), None) if required => {
            Err(Error::InvalidArgument("get mode requires sort key".into()))
        }
        (None, Some(_)) => Err(Error::InvalidArgument(UNEXPECTED_SORT_KEY.into())),
        (_, None) => Ok(None),
    }
}

fn build_items_response(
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
    exec: &TableExec<'_>,
    schema: &TableSchema,
    req: &TableItemsQueryRequest,
) -> Result<TableItemsResponse> {
    let pk = parse_required_pk(
        req.pk.as_deref(),
        schema.key_schema.partition_key.kind,
        "get mode requires pk",
    )?;
    let sk = parse_sort_key(schema, req.sk.as_deref(), true)?.map(|(_, scalar)| scalar);
    let key = TableKey { pk, sk };
    key.validate()?;
    let get_req = GetItemReq {
        table_id: schema.id,
        key,
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    let resp = exec.call(&get_req, TablePort::get_item)?;
    build_items_response(resp.item.into_iter().collect(), None)
}

fn run_query_items(
    exec: &TableExec<'_>,
    schema: &TableSchema,
    req: &TableItemsQueryRequest,
    limit: usize,
    exclusive_start_key: Option<TableKey>,
) -> Result<TableItemsResponse> {
    let pk_scalar = parse_required_pk(
        req.pk.as_deref(),
        schema.key_schema.partition_key.kind,
        "query mode requires pk",
    )?;
    let mut expr_attr_names = BTreeMap::new();
    let mut expr_attr_values = BTreeMap::new();
    expr_attr_names.insert("#pk".into(), schema.key_schema.partition_key.name.clone());
    expr_attr_values.insert(":pk".into(), pk_scalar.to_attribute_value());
    let mut expression = "#pk = :pk".to_owned();
    if let Some((sk_attr, sk_scalar)) = parse_sort_key(schema, req.sk.as_deref(), false)? {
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
        limit,
        exclusive_start_key,
    };
    let resp = exec.call(&query_req, TablePort::query)?;
    build_items_response(resp.items, resp.last_evaluated_key)
}

fn run_scan_items(
    exec: &TableExec<'_>,
    schema: &TableSchema,
    limit: usize,
    exclusive_start_key: Option<TableKey>,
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
        limit,
        exclusive_start_key,
    };
    let resp = exec.call(&scan_req, TableScanPort::scan)?;
    build_items_response(resp.items, resp.last_evaluated_key)
}
