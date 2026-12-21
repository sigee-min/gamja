//! User Table item write paths (`put`, `update`, `delete`) with branch routing.

use super::{
    super::{DeleteUserTableItemRequest, PutUserTableItemRequest, UpdateUserTableItemRequest},
    TableExec, resolve_table_branch_context,
};
use contracts::table::json_codec::{decode_item, decode_key, encode_item};
use contracts::table::{
    DeleteItemReq, KeySchema, PutItemReq, ReturnValues, TableKey, TablePort, UpdateExpr,
    UpdateItemReq,
};
use model::{Error, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use transport::{AgentPool, ControllerClient};

pub fn put_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: PutUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, exec) = TableExec::open(pool, controller, table_name, branch_ctx.as_ref())?;
    let item = decode_item(&req.item)?;
    let _ = TableKey::from_item(&item, &schema.key_schema)?;
    let put_req = PutItemReq {
        table_id: schema.id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    };
    exec.call(&put_req, TablePort::put_item)?;
    Ok(serde_json::json!({ "ok": true }))
}

pub(super) fn build_patch(
    schema: &KeySchema,
    set: &Value,
    remove: Vec<String>,
) -> Result<UpdateExpr> {
    let values = decode_item(set)?;
    let mut names = BTreeMap::new();
    let mut bindings = BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for name in values.keys().chain(&remove) {
        if name == &schema.partition_key.name
            || schema.sort_key.as_ref().is_some_and(|sk| &sk.name == name)
        {
            return Err(Error::InvalidArgument(
                "key attributes are immutable".into(),
            ));
        }
        if !seen.insert(name) {
            return Err(Error::InvalidArgument(
                "duplicate attribute in update".into(),
            ));
        }
    }
    let mut clauses = Vec::new();
    if !values.is_empty() {
        let mut assignments = Vec::with_capacity(values.len());
        for (i, (name, value)) in values.into_iter().enumerate() {
            names.insert(format!("#u{i}"), name);
            bindings.insert(format!(":u{i}"), value);
            assignments.push(format!("#u{i} = :u{i}"));
        }
        clauses.push(format!("SET {}", assignments.join(", ")));
    }
    if !remove.is_empty() {
        let mut removals = Vec::with_capacity(remove.len());
        for (i, name) in remove.into_iter().enumerate() {
            names.insert(format!("#r{i}"), name);
            removals.push(format!("#r{i}"));
        }
        clauses.push(format!("REMOVE {}", removals.join(", ")));
    }
    let update = UpdateExpr {
        expression: clauses.join(" "),
        expr_attr_names: names,
        expr_attr_values: bindings,
    };
    update.validate()?;
    Ok(update)
}

pub fn update_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: UpdateUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, exec) = TableExec::open(pool, controller, table_name, branch_ctx.as_ref())?;
    let key = decode_key(&req.key, &schema.key_schema)?;
    let update = build_patch(&schema.key_schema, &req.set, req.remove)?;
    let update_req = UpdateItemReq {
        table_id: schema.id,
        key,
        update,
        condition: None,
        return_values: ReturnValues::AllNew,
    };
    let resp = exec.call(&update_req, TablePort::update_item)?;
    Ok(serde_json::json!({
        "ok": true,
        "attributes": resp.attributes.as_ref().map(encode_item).transpose()?,
    }))
}

pub fn delete_table_item(
    pool: &AgentPool,
    controller: Option<&ControllerClient>,
    table_name: &str,
    req: DeleteUserTableItemRequest,
) -> Result<Value> {
    let branch_ctx = resolve_table_branch_context(req.branch_name.as_deref(), req.as_of_ms, true)?;
    let (schema, exec) = TableExec::open(pool, controller, table_name, branch_ctx.as_ref())?;
    let key = decode_key(&req.key, &schema.key_schema)?;
    let delete_req = DeleteItemReq {
        table_id: schema.id,
        key,
        condition: None,
        return_values: ReturnValues::None,
    };
    exec.call(&delete_req, TablePort::delete_item)?;
    Ok(serde_json::json!({ "ok": true }))
}
