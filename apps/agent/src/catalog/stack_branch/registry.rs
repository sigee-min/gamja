#![forbid(unsafe_code)]
//! Persistent `_gamja.branch.stacks` registry backed by `TablePort` with strict CAS etags
//! and synchronous GSI queries (`by_account`, `by_state`).

mod checkpoint;
mod plan;
mod recovery;
mod restore;
use super::cut::PlanIndex;
use crate::runtime::microstore_routing::{MicroStoreTableRouter, PlatformDiscovery};
use checkpoint::req_str;
pub(super) use checkpoint::{decode_listing, decode_row, encode_checkpoint};
use contracts::{
    branch_stack::{
        Page, PageReq, StackAuthContext, StackBranchError, StackBranchResult, StackMember,
        StackRef, StackShardCut, StackState, generate_stack_ulid, stack_arn,
    },
    table::{
        AttributeValue, ConditionExpr, EnsurePlatformTablesRequest, GetItemReq, Item, KeyCondition,
        KeyScalar, MAX_QUERY_LIMIT, PlatformTableEnsurePort, PutItemReq, QueryReq, ReturnValues,
        TableId, TableKey, TableName, TablePort, TransactWriteAction, TransactWriteReq,
        platform_specs::{
            BRANCH_STACKS_BY_ACCOUNT_INDEX, BRANCH_STACKS_TABLE, StackPlanPart,
            branch_platform_table_specs, branch_stack_attrs as attrs, branch_stack_pk,
        },
    },
};
use model::{Error, cache::ShardedCache};
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    sync::{Arc, OnceLock},
};

/// Registry row paired with its monotonic optimistic-concurrency `row_etag`,
/// monotonic incarnation fence `lease_epoch`, and immutable per-shard snapshot cuts.
#[derive(Clone, Debug)]
pub(super) struct StackRow {
    pub(super) stack: StackRef,
    pub(super) creation_token: Option<String>,
    pub(super) operation: Option<String>,
    pub(super) reader: Option<String>,
    pub(super) source: Option<(String, String)>,
    pub(super) row_etag: u64,
    pub(super) lease_epoch: u64,
    pub(super) index: PlanIndex,
    pub(super) anchored_count: usize,
    pub(super) cuts_published: bool,
    pub(super) shard_cuts: Vec<StackShardCut>,
}

impl StackRow {
    pub(super) fn requested_as_of(&self) -> Option<contracts::branch::AsOfPoint> {
        let first = self.shard_cuts.first()?;
        if !self.shard_cuts.iter().all(|cut| cut.latest == first.latest) {
            return None;
        }
        if first.latest {
            Some(contracts::branch::AsOfPoint::Latest)
        } else {
            Some(contracts::branch::AsOfPoint::TimestampMs(
                self.stack.as_of_ms,
            ))
        }
    }
}

#[derive(Clone)]
struct ListCursor {
    owner: contracts::branch::BranchOwner,
    region: String,
    prefix: Option<String>,
    key: TableKey,
}

const RESTORE_PIN: &str = "RestorePin";
const CHECKPOINT: &str = "checkpoint";

fn next(value: u64) -> StackBranchResult<u64> {
    value
        .checked_add(1)
        .ok_or_else(|| StackBranchError::Internal("stack fence exhausted".into()))
}

/// Platform-table registry adapter for `_gamja.branch.stacks`.
pub(super) struct StackRegistry {
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
    pub(super) directory: Arc<MicroStoreTableRouter>,
    pub(super) discovery: Mutex<PlatformDiscovery>,
    table_id: OnceLock<TableId>,
    // Keep physical GSI keys private. Eviction or Agent restart requires a fresh list.
    cursors: ShardedCache<String, ListCursor>,
    recovery: Mutex<BTreeMap<&'static str, TableKey>>,
}

impl StackRegistry {
    pub(super) fn new(
        table: Arc<dyn TablePort>,
        ensure: Arc<dyn PlatformTableEnsurePort>,
        directory: Arc<MicroStoreTableRouter>,
    ) -> Self {
        Self {
            table,
            ensure,
            directory,
            discovery: Mutex::default(),
            table_id: OnceLock::new(),
            cursors: ShardedCache::new(4096),
            recovery: Mutex::default(),
        }
    }

    fn table_id(&self) -> StackBranchResult<TableId> {
        if let Some(&id) = self.table_id.get() {
            return Ok(id);
        }
        let id = self.ensure_table(BRANCH_STACKS_TABLE)?;
        let _ = self.table_id.set(id);
        Ok(id)
    }
    fn ensure_table(&self, name: &str) -> StackBranchResult<TableId> {
        let reply = self
            .ensure
            .ensure_platform_tables(&EnsurePlatformTablesRequest {
                tables: branch_platform_table_specs(),
            })
            .map_err(|e| {
                StackBranchError::Internal(format!("ensure {BRANCH_STACKS_TABLE}: {e}"))
            })?;
        reply
            .tables
            .into_iter()
            .find(|t| t.name == name)
            .map(|t| t.table_id)
            .ok_or_else(|| StackBranchError::Internal(format!("{name} missing from ensure reply")))
    }

    fn get_consistent(&self, table_id: TableId, key: TableKey) -> StackBranchResult<Option<Item>> {
        self.table
            .get_item(&GetItemReq {
                table_id,
                key,
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map(|resp| resp.item)
            .map_err(map_table_err)
    }

    fn decode_cursor(
        &self,
        token: Option<&str>,
        ctx: &StackAuthContext,
        prefix: Option<&str>,
        expected_pk: &str,
        err_msg: &str,
    ) -> StackBranchResult<Option<TableKey>> {
        token
            .map(|t| {
                self.cursors
                    .get(t)
                    .filter(|c| {
                        c.owner.owns(&ctx.owner)
                            && c.region == ctx.region
                            && c.prefix.as_deref() == prefix
                            && matches!(&c.key.pk, KeyScalar::String(pk) if pk == expected_pk)
                    })
                    .map(|c| c.key)
                    .ok_or_else(|| StackBranchError::InvalidArgument(err_msg.into()))
            })
            .transpose()
    }

    fn mint_cursor(
        &self,
        ctx: &StackAuthContext,
        prefix: Option<&str>,
        key: TableKey,
    ) -> StackBranchResult<String> {
        let token = generate_stack_ulid(model::time::now_ms())?;
        self.cursors.insert(
            token.clone(),
            ListCursor {
                owner: ctx.owner.clone(),
                region: ctx.region.clone(),
                prefix: prefix.map(str::to_owned),
                key,
            },
        );
        Ok(token)
    }

    pub(super) fn get(
        &self,
        ctx: &StackAuthContext,
        name: &str,
    ) -> StackBranchResult<Option<StackRow>> {
        let Some(table_id) = self.existing_table_id()? else {
            return Ok(None);
        };
        let item = self.get_consistent(table_id, key(branch_stack_pk(&ctx.account, name)))?;
        self.hydrate(
            table_id,
            item.filter(|item| in_scope(item, ctx))
                .into_iter()
                .collect(),
            |_, err| Err(err),
            decode_row,
        )
        .map(|mut rows| rows.pop())
    }

    pub(super) fn claim_create(
        &self,
        row: &StackRow,
        pin_expiry_ms: Option<u64>,
        mut items: Vec<TransactWriteAction>,
    ) -> StackBranchResult<u64> {
        let id = self.table_id()?;
        // The point's TTL may remove its row before reconciliation. Index
        // the backing pin in the claim transaction, before any member exists.
        let mut members = plan::record(row, StackPlanPart::Members)?;
        if let Some(expiry) = pin_expiry_ms {
            members.insert(attrs::STATE.into(), AttributeValue::S(RESTORE_PIN.into()));
            members.insert(
                attrs::UPDATED_AT_MS.into(),
                AttributeValue::N(expiry.to_string()),
            );
            members.insert(
                CHECKPOINT.into(),
                AttributeValue::S(branch_stack_pk(&row.stack.account, &row.stack.name)),
            );
        }
        items.push(plan::insert(id, encode_checkpoint(row, 1)));
        items.push(plan::insert(id, members));
        if row.cuts_published {
            items.push(plan::insert(id, plan::record(row, StackPlanPart::Cuts)?));
        }
        self.write_stack_items(items, StackBranchError::StackExists(row.stack.name.clone()))?;
        Ok(1)
    }

    /// Keep checkpoint conditions and plan mutations in one table transaction.
    /// The table engine owns index updates and commits through the shard’s KvDurabilityPort.
    fn write_stack_items(
        &self,
        items: Vec<TransactWriteAction>,
        conflict: StackBranchError,
    ) -> StackBranchResult<()> {
        self.table
            .transact_write(&TransactWriteReq::untokenized(items))
            .map(|_| ())
            .map_err(|err| match err {
                Error::Conflict(_) => conflict,
                other => map_table_err(other),
            })
    }

    /// Publish the Latest sample and its checkpoint together before anchoring.
    pub(super) fn publish_cuts(&self, row: &StackRow) -> StackBranchResult<u64> {
        let etag = next(row.row_etag)?;
        self.write_stack_items(
            vec![
                self.replace_checkpoint(row)?,
                plan::insert(self.table_id()?, plan::record(row, StackPlanPart::Cuts)?),
            ],
            StackBranchError::StackBusy {
                state: row.stack.state,
            },
        )?;
        Ok(etag)
    }

    fn replace_checkpoint(&self, row: &StackRow) -> StackBranchResult<TransactWriteAction> {
        Ok(TransactWriteAction::Put {
            table_id: self.table_id()?,
            item: encode_checkpoint(row, next(row.row_etag)?),
            condition: Some(write_condition(&row.stack, row.row_etag, row.lease_epoch)),
        })
    }

    pub(super) fn takeover(&self, row: &mut StackRow, now: u64) -> StackBranchResult<()> {
        self.takeover_expected(row, now, None)
    }

    pub(super) fn takeover_expected(
        &self,
        row: &mut StackRow,
        now: u64,
        expected_stack_id: Option<&str>,
    ) -> StackBranchResult<()> {
        let previous = row.lease_epoch;
        row.lease_epoch = next(previous)?;
        row.stack.updated_at_ms = now;
        row.row_etag = self.checkpoint_for_id(
            row,
            expected_stack_id.unwrap_or(&row.stack.stack_id),
            row.row_etag,
            previous,
        )?;
        Ok(())
    }

    pub(super) fn cas_update(&self, row: &StackRow, expected_etag: u64) -> StackBranchResult<u64> {
        self.checkpoint_for_id(row, &row.stack.stack_id, expected_etag, row.lease_epoch)
    }

    fn checkpoint_for_id(
        &self,
        row: &StackRow,
        expected_stack_id: &str,
        expected_etag: u64,
        epoch: u64,
    ) -> StackBranchResult<u64> {
        let etag = next(expected_etag)?;
        let req = PutItemReq {
            table_id: self.table_id()?,
            item: encode_checkpoint(row, etag),
            condition: Some(write_condition_for_id(
                &row.stack,
                expected_stack_id,
                expected_etag,
                epoch,
            )),
            return_values: ReturnValues::None,
        };
        match self.table.put_item(&req) {
            Ok(_) => Ok(etag),
            Err(Error::Conflict(_)) => Err(StackBranchError::StackBusy {
                state: row.stack.state,
            }),
            Err(err) => Err(map_table_err(err)),
        }
    }

    pub(super) fn cas_delete(&self, row: &StackRow) -> StackBranchResult<()> {
        let stack = &row.stack;
        let table_id = self.table_id()?;
        let mut items = vec![TransactWriteAction::Delete {
            table_id,
            key: key(branch_stack_pk(&stack.account, &stack.name)),
            condition: Some(write_condition(stack, row.row_etag, row.lease_epoch)),
        }];
        for part in [StackPlanPart::Members, StackPlanPart::Cuts] {
            items.push(TransactWriteAction::Delete {
                table_id,
                key: key(part.pk(&stack.stack_id)),
                condition: None,
            });
        }
        self.write_stack_items(
            items,
            StackBranchError::StackBusy {
                state: StackState::Deleting,
            },
        )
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
        let limit = page.effective_limit();
        let exclusive_start_key = self.decode_cursor(
            page.cursor.as_deref(),
            ctx,
            prefix,
            &ctx.account,
            "invalid stack cursor",
        )?;
        let query = QueryReq {
            table_id,
            index_name: Some(BRANCH_STACKS_BY_ACCOUNT_INDEX.to_owned()),
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: values,
            },
            filter: None,
            selection: Default::default(),
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            // One bounded read even for a sparse region and a one-item page.
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key,
        };
        let resp = self.table.query(&query).map_err(map_table_err)?;
        let checkpoints = resp
            .items
            .into_iter()
            .filter(|row| in_scope(row, ctx))
            .collect();
        let items = self.hydrate(table_id, checkpoints, |_, err| Err(err), decode_listing)?;

        // The query never reads past the page budget. Even a wholly foreign
        // page must resume at the backend's complete, opaque GSI position.
        let next_cursor = match resp.last_evaluated_key {
            Some(key) if query.exclusive_start_key.as_ref() == Some(&key) => {
                return Err(StackBranchError::Internal(
                    "stack index cursor did not advance".into(),
                ));
            }
            Some(key) => Some(self.mint_cursor(ctx, prefix, key)?),
            None => None,
        };
        Ok(Page { items, next_cursor })
    }

    /// Discovery for recovery is read-only: an empty deployment has no saga to resume.
    /// The periodic worker must not originate platform DDL on every replica during failover.
    pub(super) fn existing_table_id(&self) -> StackBranchResult<Option<TableId>> {
        if let Some(&id) = self.table_id.get() {
            return Ok(Some(id));
        }
        let name = TableName::parse(BRANCH_STACKS_TABLE).map_err(map_table_err)?;
        self.directory
            .discover_platform(&name, &mut self.discovery.lock())
            .map_err(map_table_err)
    }
}

// The old owner_principal field is an audit label, even if it happens to
// contain a parseable identity. Only this versioned attribute is evidence.
pub(super) const QUALIFIED_OWNER: &str = "qualified_owner_v1";

fn stored_owner(item: &Item) -> Option<contracts::branch::BranchOwner> {
    let AttributeValue::S(encoded) = item.get(QUALIFIED_OWNER)? else {
        return None;
    };
    contracts::branch::BranchOwner::parse(encoded).ok()
}

// A regional deployment may isolate registries, but shared tables must be safe too.
// Compare typed attributes before decoding any member plan or attempting recovery.
fn in_scope(item: &Item, ctx: &StackAuthContext) -> bool {
    stored_scope(item) == Some((ctx.account.as_str(), ctx.region.as_str()))
        && stored_owner(item).is_some_and(|owner| owner.owns(&ctx.owner))
}

fn stored_scope(item: &Item) -> Option<(&str, &str)> {
    match (item.get(attrs::ACCOUNT), item.get(attrs::REGION)) {
        (Some(AttributeValue::S(account)), Some(AttributeValue::S(region))) => {
            Some((account, region))
        }
        _ => None,
    }
}

fn write_condition(stack: &StackRef, etag: u64, epoch: u64) -> ConditionExpr {
    write_condition_for_id(stack, &stack.stack_id, etag, epoch)
}

fn write_condition_for_id(
    stack: &StackRef,
    expected_stack_id: &str,
    etag: u64,
    epoch: u64,
) -> ConditionExpr {
    ConditionExpr {
        expression: "#account = :account AND #region = :region AND #id = :id AND #etag = :etag AND #epoch = :epoch"
            .into(),
        expr_attr_names: BTreeMap::from([
            ("#account".into(), attrs::ACCOUNT.into()),
            ("#region".into(), attrs::REGION.into()),
            ("#id".into(), attrs::STACK_ID.into()),
            ("#epoch".into(), attrs::LEASE_EPOCH.into()),
            ("#etag".into(), attrs::ROW_ETAG.into()),
        ]),
        expr_attr_values: BTreeMap::from([
            (":account".into(), AttributeValue::S(stack.account.clone())),
            (":region".into(), AttributeValue::S(stack.region.clone())),
            (":id".into(), AttributeValue::S(expected_stack_id.to_owned())),
            (":epoch".into(), AttributeValue::N(epoch.to_string())),
            (":etag".into(), AttributeValue::N(etag.to_string())),
        ]),
    }
}

fn key(pk: String) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk),
        sk: None,
    }
}

fn map_table_err(err: Error) -> StackBranchError {
    StackBranchError::Internal(format!("stack registry error: {err}"))
}
