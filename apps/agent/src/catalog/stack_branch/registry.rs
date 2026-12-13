#![forbid(unsafe_code)]
//! Persistent `_gamja.branch.stacks` registry backed by `TablePort` with strict CAS etags
//! and synchronous GSI queries (`by_account`, `by_state`).

use contracts::{
    branch_stack::{
        Page, PageReq, StackAuthContext, StackBranchError, StackBranchResult, StackMember,
        StackRef, StackShardCut, StackState, stack_arn,
    },
    table::{
        AttributeValue, ConditionExpr, DeleteItemReq, EnsurePlatformTablesRequest, GetItemReq,
        Item, KeyCondition, KeyScalar, PartitionDirectoryPort, PlatformTableEnsurePort, PutItemReq,
        QueryReq, ReturnValues, TableId, TableKey, TableName, TablePort,
        platform_specs::{
            BRANCH_STACKS_BY_ACCOUNT_INDEX, BRANCH_STACKS_BY_STATE_INDEX, BRANCH_STACKS_TABLE,
            branch_platform_table_specs, branch_stack_attrs as attrs, branch_stack_pk,
        },
    },
};
use model::Error;
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

/// Registry row paired with its monotonic optimistic-concurrency `row_etag`,
/// monotonic incarnation fence `lease_epoch`, and immutable per-shard snapshot cuts.
#[derive(Clone, Debug)]
pub(super) struct StackRow {
    pub(super) stack: StackRef,
    pub(super) row_etag: u64,
    pub(super) lease_epoch: u64,
    pub(super) shard_cuts: Vec<StackShardCut>,
}

/// Platform-table registry adapter for `_gamja.branch.stacks`.
pub(super) struct StackRegistry {
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
    directory: Arc<dyn PartitionDirectoryPort>,
    table_id: OnceLock<TableId>,
}

impl StackRegistry {
    pub(super) fn new(
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        directory: Arc<dyn PartitionDirectoryPort>,
    ) -> Self {
        Self {
            table,
            ensure,
            directory,
            table_id: OnceLock::new(),
        }
    }

    fn table_id(&self) -> StackBranchResult<TableId> {
        if let Some(&id) = self.table_id.get() {
            return Ok(id);
        }
        let reply = self
            .ensure
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: branch_platform_table_specs(),
            })
            .map_err(|e| {
                StackBranchError::Internal(format!("ensure {BRANCH_STACKS_TABLE}: {e}"))
            })?;
        let id = reply
            .tables
            .into_iter()
            .find(|t| t.name == BRANCH_STACKS_TABLE)
            .map(|t| t.table_id)
            .ok_or_else(|| {
                StackBranchError::Internal(format!(
                    "{BRANCH_STACKS_TABLE} missing from ensure reply"
                ))
            })?;
        let _ = self.table_id.set(id);
        Ok(id)
    }

    pub(super) fn get(
        &self,
        ctx: &StackAuthContext,
        name: &str,
    ) -> StackBranchResult<Option<StackRow>> {
        let table_id = self.table_id()?;
        let resp = self
            .table
            .get_item(&GetItemReq {
                table_id,
                key: primary_key(&ctx.account, name),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(map_table_err)?;
        resp.item
            .as_ref()
            .filter(|item| in_scope(item, ctx))
            .map(decode_row)
            .transpose()
    }

    /// Atomically inserts a new `Creating` stack row (`attribute_not_exists(pk)`).
    /// Returns [`StackBranchError::StackExists`] if a row with the same `(account, name)` exists.
    pub(super) fn insert_creating(&self, row: &StackRow) -> StackBranchResult<u64> {
        let table_id = self.table_id()?;
        let initial_etag = 1u64;
        let item = encode_row(row, initial_etag)?;
        let req = PutItemReq {
            table_id,
            item,
            condition: Some(ConditionExpr {
                expression: format!("attribute_not_exists({})", attrs::PK),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            return_values: ReturnValues::None,
        };
        match self.table.put_item(&req) {
            Ok(_) => Ok(initial_etag),
            Err(Error::Conflict(_)) => Err(StackBranchError::StackExists(row.stack.name.clone())),
            Err(err) => Err(map_table_err(err)),
        }
    }

    pub(super) fn cas_update(&self, row: &StackRow, expected_etag: u64) -> StackBranchResult<u64> {
        let next_etag = expected_etag.saturating_add(1);
        let req = PutItemReq {
            table_id: self.table_id()?,
            item: encode_row(row, next_etag)?,
            condition: Some(write_condition(&row.stack, expected_etag)),
            return_values: ReturnValues::None,
        };
        match self.table.put_item(&req) {
            Ok(_) => Ok(next_etag),
            Err(Error::Conflict(_)) => Err(StackBranchError::StackBusy {
                state: row.stack.state,
            }),
            Err(err) => Err(map_table_err(err)),
        }
    }

    pub(super) fn cas_delete(&self, row: &StackRow) -> StackBranchResult<()> {
        let req = DeleteItemReq {
            table_id: self.table_id()?,
            key: primary_key(&row.stack.account, &row.stack.name),
            condition: Some(write_condition(&row.stack, row.row_etag)),
            return_values: ReturnValues::None,
        };
        match self.table.delete_item(&req) {
            Ok(_) => Ok(()),
            Err(Error::Conflict(_)) => Err(StackBranchError::StackBusy {
                state: StackState::Deleting,
            }),
            Err(err) => Err(map_table_err(err)),
        }
    }

    /// Lists visible stack rows for the caller via synchronous GSI `by_account` (`O(log N + K)`).
    pub(super) fn list_scoped(
        &self,
        ctx: &StackAuthContext,
        prefix: Option<&str>,
        page: &PageReq,
    ) -> StackBranchResult<Page<StackRef>> {
        let table_id = self.table_id()?;
        let mut values = BTreeMap::new();
        values.insert(":acc".to_owned(), AttributeValue::S(ctx.account.clone()));
        let expression = match prefix.filter(|p| !p.is_empty()) {
            Some(pfx) => {
                values.insert(":pfx".to_owned(), AttributeValue::S(pfx.to_owned()));
                format!(
                    "{} = :acc AND begins_with({}, :pfx)",
                    attrs::ACCOUNT,
                    attrs::STACK_NAME
                )
            }
            None => format!("{} = :acc", attrs::ACCOUNT),
        };
        let mut query = QueryReq {
            table_id,
            index_name: Some(BRANCH_STACKS_BY_ACCOUNT_INDEX.to_owned()),
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: values,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: page.effective_limit(),
            exclusive_start_key: page
                .cursor
                .as_deref()
                .map(|token| decode_cursor(token, ctx, prefix))
                .transpose()?,
        };
        let limit = query.limit;
        let mut items = Vec::with_capacity(limit);
        let mut next_cursor = None;
        loop {
            let resp = self.table.query(&query).map_err(map_table_err)?;
            for raw in &resp.items {
                if !in_scope(raw, ctx) {
                    continue;
                }
                if items.len() == limit {
                    return Ok(Page { items, next_cursor });
                }
                items.push(decode_row(raw)?.stack);
            }
            let Some(key) = resp.last_evaluated_key else {
                return Ok(Page {
                    items,
                    next_cursor: None,
                });
            };
            if query.exclusive_start_key.as_ref() == Some(&key) {
                return Err(StackBranchError::Internal(
                    "stack index cursor did not advance".into(),
                ));
            }
            // Stop exactly on a visible row. Look ahead across foreign rows so neither
            // their keys nor a trailing empty page escape through the public cursor.
            if items.len() == limit {
                if next_cursor.is_none() {
                    next_cursor = Some(encode_cursor(&key, ctx, prefix)?);
                    query.limit = PageReq::default().effective_limit();
                }
            } else {
                query.limit = limit - items.len();
            }
            query.exclusive_start_key = Some(key);
        }
    }

    /// Discovery for recovery is read-only: an empty deployment has no saga to resume.
    /// The periodic worker must not originate platform DDL on every replica during failover.
    pub(super) fn existing_table_id(&self) -> StackBranchResult<Option<TableId>> {
        if let Some(&id) = self.table_id.get() {
            return Ok(Some(id));
        }
        let name = TableName::parse(BRANCH_STACKS_TABLE).map_err(map_table_err)?;
        match self.directory.get_table_schema_by_name(&name) {
            Ok(schema) => Ok(Some(schema.id)),
            Err(Error::NotFound) => Ok(None),
            Err(err) => Err(map_table_err(err)),
        }
    }

    /// Queries stuck rows in `state` with `updated_at_ms <= cutoff_ms` via synchronous GSI `by_state`.
    pub(super) fn query_expired_in_state(
        &self,
        table_id: TableId,
        state: StackState,
        cutoff_ms: u64,
        limit: usize,
    ) -> StackBranchResult<Vec<StackRow>> {
        let mut names = BTreeMap::new();
        names.insert("#st".to_owned(), attrs::STATE.to_owned());
        let mut values = BTreeMap::new();
        values.insert(
            ":st".to_owned(),
            AttributeValue::S(state.as_str().to_owned()),
        );
        values.insert(
            ":cutoff".to_owned(),
            AttributeValue::N(cutoff_ms.to_string()),
        );
        let resp = self
            .table
            .query(&QueryReq {
                table_id,
                index_name: Some(BRANCH_STACKS_BY_STATE_INDEX.to_owned()),
                key_condition: KeyCondition {
                    expression: format!("#st = :st AND {} <= :cutoff", attrs::UPDATED_AT_MS),
                    expr_attr_names: names,
                    expr_attr_values: values,
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: limit.max(1),
                exclusive_start_key: None,
            })
            .map_err(map_table_err)?;

        let mut out = Vec::with_capacity(resp.items.len());
        for raw in &resp.items {
            // One malformed scope cannot authorize recovery or block valid peers.
            if stored_scope(raw).is_some() {
                out.push(decode_row(raw)?);
            }
        }
        Ok(out)
    }
}

// A regional deployment may isolate registries, but shared tables must be safe too.
// Compare typed attributes before decoding any member plan or attempting recovery.
fn in_scope(item: &Item, ctx: &StackAuthContext) -> bool {
    stored_scope(item) == Some((ctx.account.as_str(), ctx.region.as_str()))
}

fn stored_scope(item: &Item) -> Option<(&str, &str)> {
    match (item.get(attrs::ACCOUNT), item.get(attrs::REGION)) {
        (Some(AttributeValue::S(account)), Some(AttributeValue::S(region))) => {
            Some((account, region))
        }
        _ => None,
    }
}

fn write_condition(stack: &StackRef, etag: u64) -> ConditionExpr {
    ConditionExpr {
        expression: "#account = :account AND #region = :region AND #id = :id AND #etag = :etag"
            .into(),
        expr_attr_names: BTreeMap::from([
            ("#account".into(), attrs::ACCOUNT.into()),
            ("#region".into(), attrs::REGION.into()),
            ("#id".into(), attrs::STACK_ID.into()),
            ("#etag".into(), attrs::ROW_ETAG.into()),
        ]),
        expr_attr_values: BTreeMap::from([
            (":account".into(), AttributeValue::S(stack.account.clone())),
            (":region".into(), AttributeValue::S(stack.region.clone())),
            (":id".into(), AttributeValue::S(stack.stack_id.clone())),
            (":etag".into(), AttributeValue::N(etag.to_string())),
        ]),
    }
}

fn encode_cursor(
    key: &TableKey,
    ctx: &StackAuthContext,
    prefix: Option<&str>,
) -> StackBranchResult<String> {
    serde_json::to_string(&(&ctx.region, prefix, key))
        .map_err(|e| StackBranchError::Internal(format!("encode stack cursor: {e}")))
}

fn decode_cursor(
    token: &str,
    ctx: &StackAuthContext,
    prefix: Option<&str>,
) -> StackBranchResult<TableKey> {
    let invalid = || StackBranchError::InvalidArgument("invalid stack cursor".into());
    let (region, bound_prefix, key): (String, Option<String>, TableKey) =
        serde_json::from_str(token).map_err(|_| invalid())?;
    if region != ctx.region
        || bound_prefix.as_deref() != prefix
        || !matches!(&key.pk, KeyScalar::String(account) if account == &ctx.account)
        || !matches!(&key.sk, Some(KeyScalar::Binary(_)))
    {
        return Err(invalid());
    }
    Ok(key)
}

fn primary_key(account: &str, name: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(branch_stack_pk(account, name)),
        sk: None,
    }
}

fn map_table_err(err: Error) -> StackBranchError {
    StackBranchError::Internal(format!("stack registry error: {err}"))
}

fn encode_row(row: &StackRow, row_etag: u64) -> StackBranchResult<Item> {
    let stack = &row.stack;
    let members_json = serde_json::to_string(&stack.members)
        .map_err(|e| StackBranchError::Internal(format!("encode stack members: {e}")))?;
    let shard_cuts_json = serde_json::to_string(&row.shard_cuts)
        .map_err(|e| StackBranchError::Internal(format!("encode stack shard cuts: {e}")))?;
    let mut item = Item::new();
    item.insert(
        attrs::PK.to_owned(),
        AttributeValue::S(branch_stack_pk(&stack.account, &stack.name)),
    );
    item.insert(
        attrs::ACCOUNT.to_owned(),
        AttributeValue::S(stack.account.clone()),
    );
    item.insert(
        attrs::STACK_NAME.to_owned(),
        AttributeValue::S(stack.name.clone()),
    );
    item.insert(
        attrs::STACK_ID.to_owned(),
        AttributeValue::S(stack.stack_id.clone()),
    );
    item.insert(
        attrs::REGION.to_owned(),
        AttributeValue::S(stack.region.clone()),
    );
    item.insert(
        attrs::AS_OF_MS.to_owned(),
        AttributeValue::N(stack.as_of_ms.to_string()),
    );
    item.insert(
        attrs::STATE.to_owned(),
        AttributeValue::S(stack.state.as_str().to_owned()),
    );
    item.insert(
        attrs::STEP.to_owned(),
        AttributeValue::N(stack.step.to_string()),
    );
    item.insert(
        attrs::CREATED_AT_MS.to_owned(),
        AttributeValue::N(stack.created_at_ms.to_string()),
    );
    item.insert(
        attrs::UPDATED_AT_MS.to_owned(),
        AttributeValue::N(stack.updated_at_ms.to_string()),
    );
    item.insert(
        attrs::ROW_ETAG.to_owned(),
        AttributeValue::N(row_etag.to_string()),
    );
    item.insert(
        attrs::LEASE_EPOCH.to_owned(),
        AttributeValue::N(row.lease_epoch.to_string()),
    );
    item.insert(
        attrs::OWNER_PRINCIPAL.to_owned(),
        AttributeValue::S(stack.owner_principal.clone()),
    );
    item.insert(
        attrs::MEMBERS_JSON.to_owned(),
        AttributeValue::S(members_json),
    );
    item.insert(
        attrs::SHARD_CUTS_JSON.to_owned(),
        AttributeValue::S(shard_cuts_json),
    );
    if let Some(err) = &stack.error {
        item.insert(attrs::ERROR.to_owned(), AttributeValue::S(err.clone()));
    }
    Ok(item)
}

fn decode_row(item: &Item) -> StackBranchResult<StackRow> {
    let account = req_str(item, attrs::ACCOUNT)?;
    let name = req_str(item, attrs::STACK_NAME)?;
    let region = req_str(item, attrs::REGION)?;
    let members_raw = req_str(item, attrs::MEMBERS_JSON)?;
    let members: Vec<StackMember> = serde_json::from_str(&members_raw)
        .map_err(|e| StackBranchError::Internal(format!("decode stack members: {e}")))?;
    let shard_cuts_raw = req_str(item, attrs::SHARD_CUTS_JSON)?;
    let shard_cuts: Vec<StackShardCut> = serde_json::from_str(&shard_cuts_raw)
        .map_err(|e| StackBranchError::Internal(format!("decode stack shard cuts: {e}")))?;
    let arn = stack_arn(&region, &account, &name);
    let stack = StackRef {
        stack_id: req_str(item, attrs::STACK_ID)?,
        name,
        account,
        region,
        arn,
        as_of_ms: req_u64(item, attrs::AS_OF_MS)?,
        state: StackState::parse(&req_str(item, attrs::STATE)?)?,
        step: req_u64(item, attrs::STEP)? as u32,
        members,
        created_at_ms: req_u64(item, attrs::CREATED_AT_MS)?,
        updated_at_ms: req_u64(item, attrs::UPDATED_AT_MS)?,
        owner_principal: req_str(item, attrs::OWNER_PRINCIPAL)?,
        error: opt_str(item, attrs::ERROR),
    };
    let row_etag = req_u64(item, attrs::ROW_ETAG)?;
    let lease_epoch = req_u64(item, attrs::LEASE_EPOCH)?;
    Ok(StackRow {
        stack,
        row_etag,
        lease_epoch,
        shard_cuts,
    })
}

fn req_str(item: &Item, key: &str) -> StackBranchResult<String> {
    match item.get(key) {
        Some(AttributeValue::S(v)) => Ok(v.clone()),
        _ => Err(StackBranchError::Internal(format!(
            "corrupt stack row: missing string attribute '{key}'"
        ))),
    }
}

fn opt_str(item: &Item, key: &str) -> Option<String> {
    match item.get(key) {
        Some(AttributeValue::S(v)) => Some(v.clone()),
        _ => None,
    }
}

fn req_u64(item: &Item, key: &str) -> StackBranchResult<u64> {
    match item.get(key) {
        Some(AttributeValue::N(v)) => v.parse::<u64>().map_err(|_| {
            StackBranchError::Internal(format!("corrupt stack row: invalid u64 '{key}'"))
        }),
        _ => Err(StackBranchError::Internal(format!(
            "corrupt stack row: missing numeric attribute '{key}'"
        ))),
    }
}
