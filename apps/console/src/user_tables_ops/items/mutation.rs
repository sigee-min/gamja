//! User Table item write paths (`put`, `update`, `delete`) with branch routing.

use super::{
    super::{DeleteUserTableItemRequest, PutUserTableItemRequest, UpdateUserTableItemRequest},
    resolve_table_branch_context, send_branch_table_rpc,
};
use crate::table_view::resolve_table;
use crate::user_table_codec::client_for_key;
use contracts::table::json_codec::{decode_item, decode_key, encode_item};
use contracts::table::{
    BranchTableRpcReq, BranchTableRpcResp, DeleteItemReq, KeySchema, PutItemReq, ReturnValues,
    TableKey, TablePort, UpdateExpr, UpdateItemReq,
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
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let item = decode_item(&req.item)?;
    let key = TableKey::from_item(&item, &schema.key_schema)?;
    let put_req = PutItemReq {
        table_id: schema.id,
        item,
        condition: None,
        return_values: ReturnValues::None,
    };
    if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(pool, &BranchTableRpcReq::PutItem { req: put_req, ctx })? {
            BranchTableRpcResp::PutItem(_) => {}
            _ => {
                return Err(Error::backend_message("unexpected branch PutItem response"));
            }
        }
    } else {
        let client = client_for_key(pool, controller, dir.as_ref(), schema.id, &key)?;
        client.put_item(&put_req)?;
    }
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
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = decode_key(&req.key, &schema.key_schema)?;
    let update = build_patch(&schema.key_schema, &req.set, req.remove)?;
    let update_req = UpdateItemReq {
        table_id: schema.id,
        key: key.clone(),
        update,
        condition: None,
        return_values: ReturnValues::AllNew,
    };
    let resp = if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::UpdateItem {
                req: update_req,
                ctx,
            },
        )? {
            BranchTableRpcResp::UpdateItem(r) => r,
            _ => {
                return Err(Error::backend_message(
                    "unexpected branch UpdateItem response",
                ));
            }
        }
    } else {
        let client = client_for_key(pool, controller, dir.as_ref(), schema.id, &key)?;
        client.update_item(&update_req)?
    };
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
    let (schema, dir) = resolve_table(pool, controller, table_name)?;
    let key = decode_key(&req.key, &schema.key_schema)?;
    let delete_req = DeleteItemReq {
        table_id: schema.id,
        key: key.clone(),
        condition: None,
        return_values: ReturnValues::None,
    };
    if let Some(ctx) = branch_ctx {
        match send_branch_table_rpc(
            pool,
            &BranchTableRpcReq::DeleteItem {
                req: delete_req,
                ctx,
            },
        )? {
            BranchTableRpcResp::DeleteItem(_) => {}
            _ => {
                return Err(Error::backend_message(
                    "unexpected branch DeleteItem response",
                ));
            }
        }
    } else {
        let client = client_for_key(pool, controller, dir.as_ref(), schema.id, &key)?;
        client.delete_item(&delete_req)?;
    }
    Ok(serde_json::json!({ "ok": true }))
}
