#![forbid(unsafe_code)]
//! Persistent `_gamja.branch.stacks` registry backed by `TablePort` with strict CAS etags
//! and synchronous GSI queries (`by_account`, `by_state`).

mod checkpoint;
mod plan;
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
            BRANCH_STACKS_BY_ACCOUNT_INDEX, BRANCH_STACKS_BY_STATE_INDEX, BRANCH_STACKS_TABLE,
            StackPlanPart, branch_platform_table_specs, branch_stack_attrs as attrs,
            branch_stack_pk,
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

#[cfg(test)]
#[derive(Default, Clone, Copy)]
pub(super) struct ListReads {
    pub(super) queries: usize,
    pub(super) rows: usize,
    pub(super) bytes: usize,
}

/// Platform-table registry adapter for `_gamja.branch.stacks`.
pub(super) struct StackRegistry {
    table: Arc<dyn TablePort>,
    ensure: Arc<dyn PlatformTableEnsurePort>,
    directory: Arc<MicroStoreTableRouter>,
    pub(super) discovery: Mutex<PlatformDiscovery>,
    table_id: OnceLock<TableId>,
    // Keep physical GSI keys private. Eviction or Agent restart requires a fresh list.
    cursors: ShardedCache<String, ListCursor>,
    recovery: Mutex<BTreeMap<&'static str, TableKey>>,
    #[cfg(test)]
    pub(super) list_reads: Mutex<ListReads>,
}

impl super::StackBranchService {
    pub(crate) fn unresolved_stack_owners(&self) -> model::Result<Vec<String>> {
        use contracts::table::{ScanReq, TableScanPort};
        let registry = &self.registry;
        // The periodic recovery cursor may probe a single shard on a later tick.
        // Certification always starts with fresh discovery across all mounts.
        let Some(table_id) = registry.directory.discover_platform(
            &TableName::parse(BRANCH_STACKS_TABLE)?,
            &mut PlatformDiscovery::default(),
        )?
        else {
            return Ok(Vec::new());
        };
        let mut req = ScanReq {
            table_id,
            index_name: None,
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            segment: 0,
            total_segments: 1,
            limit: 128,
            exclusive_start_key: None,
        };
        let mut ids = Vec::new();
        loop {
            let page = registry.directory.scan(&req)?;
            for item in page.items {
                let Some(AttributeValue::S(pk)) = item.get(attrs::PK) else {
                    return Err(Error::corruption("invalid stack key"));
                };
                // Plans have slash-free keys. Only named checkpoints carry an owner.
                if !pk.contains('/') {
                    continue;
                }
                if !matches!((stored_scope(&item), item.get(attrs::STACK_NAME),stored_owner(&item)),
                    (Some((account,_)),Some(AttributeValue::S(name)),Some(owner))
                        if owner.account_id()==account && *pk == branch_stack_pk(account,name))
                {
                    ids.push(pk.clone());
                }
            }
            let Some(next) = page.last_evaluated_key else {
                return Ok(ids);
            };
            if req.exclusive_start_key.as_ref() == Some(&next) {
                return Err(Error::corruption("stalled stack inventory"));
            }
            req.exclusive_start_key = Some(next);
        }
    }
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
            #[cfg(test)]
            list_reads: Default::default(),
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
        let id = reply
            .tables
            .into_iter()
            .find(|t| t.name == name)
            .map(|t| t.table_id)
            .ok_or_else(|| {
                StackBranchError::Internal(format!("{name} missing from ensure reply"))
            })?;

        Ok(id)
    }

    pub(super) fn get(
        &self,
        ctx: &StackAuthContext,
        name: &str,
    ) -> StackBranchResult<Option<StackRow>> {
        let Some(table_id) = self.existing_table_id()? else {
            return Ok(None);
        };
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
        self.hydrate(
            table_id,
            resp.item
                .filter(|item| in_scope(item, ctx))
                .into_iter()
                .collect(),
            |_, err| Err(err),
            decode_row,
        )
        .map(|mut rows| rows.pop())
    }

    pub(super) fn insert_creating(
        &self,
        row: &StackRow,
        pin_expiry_ms: Option<u64>,
    ) -> StackBranchResult<u64> {
        self.claim_create(row, pin_expiry_ms, Vec::new())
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
        let table_id = self.table_id()?;
        let etag = next(row.row_etag)?;
        self.write_stack_items(
            vec![
                TransactWriteAction::Put {
                    table_id,
                    item: encode_checkpoint(row, etag),
                    condition: Some(write_condition(&row.stack, row.row_etag, row.lease_epoch)),
                },
                plan::insert(table_id, plan::record(row, StackPlanPart::Cuts)?),
            ],
            StackBranchError::StackBusy {
                state: row.stack.state,
            },
        )?;
        Ok(etag)
    }

    pub(super) fn takeover(&self, row: &mut StackRow, now: u64) -> StackBranchResult<()> {
        let previous = row.lease_epoch;
        row.lease_epoch = next(previous)?;
        row.stack.updated_at_ms = now;
        row.row_etag = self.checkpoint(row, row.row_etag, previous)?;
        Ok(())
    }

    pub(super) fn cas_update(&self, row: &StackRow, expected_etag: u64) -> StackBranchResult<u64> {
        self.checkpoint(row, expected_etag, row.lease_epoch)
    }

    fn checkpoint(&self, row: &StackRow, expected_etag: u64, epoch: u64) -> StackBranchResult<u64> {
        let etag = next(expected_etag)?;
        let req = PutItemReq {
            table_id: self.table_id()?,
            item: encode_checkpoint(row, etag),
            condition: Some(write_condition(&row.stack, expected_etag, epoch)),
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
            key: primary_key(&stack.account, &stack.name),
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
        let query = QueryReq {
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
            // One bounded read even for a sparse region and a one-item page.
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key: page
                .cursor
                .as_deref()
                .map(|token| {
                    self.cursors
                        .get(token)
                        .filter(|c| {
                            c.owner.owns(&ctx.owner)
                                && c.region == ctx.region
                                && c.prefix.as_deref() == prefix
                                && matches!(&c.key.pk, KeyScalar::String(a) if a == &ctx.account)
                        })
                        .map(|c| c.key)
                        .ok_or_else(|| {
                            StackBranchError::InvalidArgument("invalid stack cursor".into())
                        })
                })
                .transpose()?,
        };
        let resp = self.table.query(&query).map_err(map_table_err)?;
        #[cfg(test)]
        {
            let mut reads = self.list_reads.lock();
            reads.queries += 1;
            reads.rows += resp.scanned_count;
            reads.bytes += resp
                .items
                .iter()
                .map(|item| contracts::table::validated_item_bytes(item, usize::MAX).unwrap())
                .sum::<usize>();
        }
        let checkpoints = resp
            .items
            .into_iter()
            .filter(|row| in_scope(row, ctx))
            .collect();
        let items = self.hydrate(table_id, checkpoints, |_, err| Err(err), decode_listing)?;

        // The query never reads past the page budget. Even a wholly foreign
        // page must resume at the backend's complete, opaque GSI position.
        let next_cursor = if let Some(key) = resp.last_evaluated_key {
            if query.exclusive_start_key.as_ref() == Some(&key) {
                return Err(StackBranchError::Internal(
                    "stack index cursor did not advance".into(),
                ));
            }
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
            Some(token)
        } else {
            None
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

    /// Queries stuck rows in `state` with `updated_at_ms <= cutoff_ms` via synchronous GSI `by_state`.
    pub(super) fn query_expired_in_state(
        &self,
        table_id: TableId,
        state: StackState,
        cutoff_ms: u64,
        limit: usize,
        errors: &mut usize,
    ) -> StackBranchResult<Vec<StackRow>> {
        let checkpoints = self.due(table_id, state.as_str(), cutoff_ms, limit)?;
        self.hydrate_recovery(table_id, checkpoints, errors)
    }

    fn hydrate_recovery(
        &self,
        table_id: TableId,
        mut items: Vec<Item>,
        errors: &mut usize,
    ) -> StackBranchResult<Vec<StackRow>> {
        items.retain(|item| {
            let valid = matches!(
                (stored_scope(item), item.get(attrs::STACK_NAME), item.get(attrs::PK)),
                (Some((account, _)), Some(AttributeValue::S(name)), Some(AttributeValue::S(pk)))
                    if branch_stack_pk(account, name) == *pk
                        && stored_owner(item).is_some_and(|owner| owner.account_id() == account)
            );
            if !valid {
                malformed(item, errors);
            }
            valid
        });
        self.hydrate(
            table_id,
            items,
            |item, _| {
                malformed(item, errors);
                Ok(())
            },
            decode_row,
        )
    }

    pub(super) fn expired_pins(
        &self,
        table_id: TableId,
        now: u64,
        limit: usize,
        errors: &mut usize,
    ) -> StackBranchResult<Vec<StackRow>> {
        let mut pins = BTreeMap::new();
        for item in self.due(table_id, RESTORE_PIN, now, limit)? {
            match (req_str(&item, CHECKPOINT), req_str(&item, attrs::PK)) {
                (Ok(name), Ok(pk))
                    if !name.is_empty()
                        && name.len() <= contracts::table::MAX_PARTITION_KEY_BYTES =>
                {
                    pins.insert(name, pk);
                }
                _ => malformed(&item, errors),
            }
        }
        let records = self.batch_records(table_id, pins.keys().cloned().map(key).collect())?;
        let mut expired = Vec::new();
        for (name, item) in records {
            // Never follow a stale index entry to a replacement or an active rollback.
            match (
                req_str(&item, attrs::STATE).and_then(|s| StackState::parse(&s)),
                req_str(&item, attrs::STACK_ID),
            ) {
                (Ok(StackState::Ready | StackState::Failed), Ok(id))
                    if pins.get(&name) == Some(&StackPlanPart::Members.pk(&id)) =>
                {
                    expired.push(item)
                }
                (Err(_), _) | (_, Err(_)) => malformed(&item, errors),
                _ => {}
            }
        }
        self.hydrate_recovery(table_id, expired, errors)
    }

    fn due(
        &self,
        table_id: TableId,
        state: &'static str,
        cutoff_ms: u64,
        limit: usize,
    ) -> StackBranchResult<Vec<Item>> {
        let mut names = BTreeMap::new();
        names.insert("#st".to_owned(), attrs::STATE.to_owned());
        let mut values = BTreeMap::new();
        values.insert(":st".to_owned(), AttributeValue::S(state.to_owned()));
        values.insert(
            ":cutoff".to_owned(),
            AttributeValue::N(cutoff_ms.to_string()),
        );
        let start = self.recovery.lock().get(state).cloned();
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
                exclusive_start_key: start,
            })
            .map_err(map_table_err)?;

        // One page per state per sweep, even when every row lacks scope.
        // Wrap at the end so earlier leases can become eligible again.
        {
            let mut recovery = self.recovery.lock();
            if let Some(key) = resp.last_evaluated_key {
                recovery.insert(state, key);
            } else {
                recovery.remove(state);
            }
        }
        Ok(resp.items)
    }
}

fn malformed(item: &Item, errors: &mut usize) {
    use std::hash::{DefaultHasher, Hash, Hasher};
    *errors += 1;
    let mut hash = DefaultHasher::new();
    if let Some(AttributeValue::S(pk)) = item.get(attrs::PK) {
        pk.hash(&mut hash);
    }
    model::log::warn(
        "agent.stack",
        "invalid_recovery_row",
        &[model::log::Field::u64("key_hash", hash.finish())],
    );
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
            (":id".into(), AttributeValue::S(stack.stack_id.clone())),
            (":epoch".into(), AttributeValue::N(epoch.to_string())),
            (":etag".into(), AttributeValue::N(etag.to_string())),
        ]),
    }
}

fn primary_key(account: &str, name: &str) -> TableKey {
    key(branch_stack_pk(account, name))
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

use contracts::{branch_stack::RestorePoint, table::platform_specs::BRANCH_RESTORE_POINTS_TABLE};
impl StackRegistry {
    pub(super) fn save_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
    ) -> StackBranchResult<()> {
        let table = self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?;
        let item = Item::from([
            (
                attrs::PK.into(),
                AttributeValue::S(point_partition(ctx, scope)),
            ),
            ("name".into(), AttributeValue::S(point.name.clone())),
            (
                QUALIFIED_OWNER.into(),
                AttributeValue::S(ctx.owner.encode()),
            ),
            (attrs::REGION.into(), AttributeValue::S(ctx.region.clone())),
            (
                "expires_at".into(),
                AttributeValue::N(point.expires_at.to_string()),
            ),
            (
                "point".into(),
                AttributeValue::S(
                    serde_json::to_string(point)
                        .map_err(|e| StackBranchError::Internal(e.to_string()))?,
                ),
            ),
        ]);
        self.write_stack_items(
            vec![plan::insert(table, item)],
            StackBranchError::StackExists(point.name.clone()),
        )
    }
    pub(super) fn load_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        name: &str,
        now: u64,
    ) -> StackBranchResult<RestorePoint> {
        let missing = || StackBranchError::StackNotFound(name.to_owned());
        let item = self
            .table
            .get_item(&GetItemReq {
                table_id: self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?,
                key: TableKey {
                    pk: KeyScalar::String(point_partition(ctx, scope)),
                    sk: Some(KeyScalar::String(name.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(map_table_err)?
            .item
            .ok_or_else(missing)?;
        let point: RestorePoint = serde_json::from_str(&req_str(&item, "point")?)
            .map_err(|e| StackBranchError::Internal(e.to_string()))?;
        if point.expires_at <= now
            || point.name != name
            || !stored_owner(&item).is_some_and(|owner| owner.owns(&ctx.owner))
            || req_str(&item, attrs::REGION)? != ctx.region
        {
            return Err(missing());
        }
        Ok(point)
    }
}

fn point_partition(ctx: &StackAuthContext, scope: &str) -> String {
    // Named scopes retain their original keys. A slash cannot occur in a stack name.
    if scope == "main" {
        format!("{}/main/{}", ctx.account, ctx.region)
    } else {
        branch_stack_pk(&ctx.account, scope)
    }
}

impl StackRegistry {
    pub(super) fn points(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        page: PageReq,
        now: u64,
    ) -> StackBranchResult<Page<RestorePoint>> {
        let pk = point_partition(ctx, scope);
        let start = page
            .cursor
            .as_ref()
            .map(|token| {
                self.cursors
                    .get(token)
                    .filter(|c| {
                        c.owner.owns(&ctx.owner)
                            && c.region == ctx.region
                            && c.prefix.is_none()
                            && c.key.pk == KeyScalar::String(pk.clone())
                    })
                    .map(|c| c.key)
                    .ok_or_else(|| {
                        StackBranchError::InvalidArgument("invalid restore point cursor".into())
                    })
            })
            .transpose()?;
        let result = self
            .table
            .query(&QueryReq {
                table_id: self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".into(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(":pk".into(), AttributeValue::S(pk))]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: page.effective_limit().min(MAX_QUERY_LIMIT),
                exclusive_start_key: start,
            })
            .map_err(map_table_err)?;
        let mut items = Vec::new();
        for item in result.items {
            if !stored_owner(&item).is_some_and(|owner| owner.owns(&ctx.owner))
                || req_str(&item, attrs::REGION)? != ctx.region
            {
                continue;
            }
            let point: RestorePoint = serde_json::from_str(&req_str(&item, "point")?)
                .map_err(|e| StackBranchError::Internal(e.to_string()))?;
            if point.expires_at > now && point.name == req_str(&item, "name")? {
                items.push(point);
            }
        }
        let next_cursor = if let Some(key) = result.last_evaluated_key {
            let token = generate_stack_ulid(model::time::now_ms())?;
            self.cursors.insert(
                token.clone(),
                ListCursor {
                    owner: ctx.owner.clone(),
                    region: ctx.region.clone(),
                    prefix: None,
                    key,
                },
            );
            Some(token)
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// The point disappears in the transaction that makes its exact backing
    /// incarnation recoverably Deleting. A rollback claim competes on the same CAS.
    pub(super) fn retire_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
        mut row: StackRow,
        now: u64,
    ) -> StackBranchResult<StackRow> {
        if row.stack.stack_id != point.stack_id
            || row.stack.name != point.stack
            || point.expires_at <= now / 1000
        {
            return Err(StackBranchError::StackNotFound(point.name.clone()));
        }
        if row.reader.is_some()
            || !matches!(row.stack.state, StackState::Ready | StackState::Failed)
        {
            return Err(StackBranchError::StackBusy {
                state: row.stack.state,
            });
        }
        let condition = write_condition(&row.stack, row.row_etag, row.lease_epoch);
        row.row_etag = next(row.row_etag)?;
        row.lease_epoch = next(row.lease_epoch)?;
        row.stack.state = StackState::Deleting;
        row.stack.updated_at_ms = now;
        let (table_id, key, point_guard) = self.point_guard(ctx, scope, point)?;
        self.write_stack_items(
            vec![
                TransactWriteAction::Delete {
                    table_id,
                    key,
                    condition: Some(point_guard),
                },
                TransactWriteAction::Put {
                    table_id: self.table_id()?,
                    item: encode_checkpoint(&row, row.row_etag),
                    condition: Some(condition),
                },
            ],
            StackBranchError::StackBusy {
                state: StackState::Deleting,
            },
        )?;
        Ok(row)
    }
}

impl StackRegistry {
    fn point_guard(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
    ) -> StackBranchResult<(TableId, TableKey, ConditionExpr)> {
        let raw =
            serde_json::to_string(point).map_err(|e| StackBranchError::Internal(e.to_string()))?;
        Ok((
            self.ensure_table(BRANCH_RESTORE_POINTS_TABLE)?,
            TableKey {
                pk: KeyScalar::String(point_partition(ctx, scope)),
                sk: Some(KeyScalar::String(point.name.clone())),
            },
            ConditionExpr {
                expression: "#point = :point AND #region = :region AND #owner = :owner".into(),
                expr_attr_names: BTreeMap::from([
                    ("#point".into(), "point".into()),
                    ("#owner".into(), QUALIFIED_OWNER.into()),
                    ("#region".into(), attrs::REGION.into()),
                ]),
                expr_attr_values: BTreeMap::from([
                    (":point".into(), AttributeValue::S(raw)),
                    (":owner".into(), AttributeValue::S(ctx.owner.encode())),
                    (":region".into(), AttributeValue::S(ctx.region.clone())),
                ]),
            },
        ))
    }

    fn replace_checkpoint(&self, row: &StackRow) -> StackBranchResult<TransactWriteAction> {
        Ok(TransactWriteAction::Put {
            table_id: self.table_id()?,
            item: encode_checkpoint(row, next(row.row_etag)?),
            condition: Some(write_condition(&row.stack, row.row_etag, row.lease_epoch)),
        })
    }

    pub(super) fn fork_point(
        &self,
        ctx: &StackAuthContext,
        scope: &str,
        point: &RestorePoint,
        mut source: StackRow,
        destination: &StackRow,
    ) -> StackBranchResult<()> {
        let (table_id, key, condition) = self.point_guard(ctx, scope, point)?;
        source.reader = Some(destination.stack.stack_id.clone());
        self.claim_create(
            destination,
            None,
            vec![
                TransactWriteAction::ConditionCheck {
                    table_id,
                    key,
                    condition,
                },
                self.replace_checkpoint(&source)?,
            ],
        )
        .map(|_| ())
    }

    // The source stays pinned across restart until either all child pins
    // are durable or compensation has removed them all.
    pub(super) fn finish_create(&self, row: &StackRow) -> StackBranchResult<()> {
        let Some((name, id)) = &row.source else {
            return self.cas_update(row, row.row_etag).map(|_| ());
        };
        let ctx = StackAuthContext::new(
            &row.stack.owner_principal,
            row.stack.qualified_owner()?.clone(),
            &row.stack.region,
        );
        let mut source = self
            .get(&ctx, name)?
            .filter(|r| r.stack.stack_id == *id && r.reader.as_ref() == Some(&row.stack.stack_id))
            .ok_or_else(|| StackBranchError::StackNotFound(name.clone()))?;
        source.reader = None;
        self.write_stack_items(
            vec![
                self.replace_checkpoint(&source)?,
                self.replace_checkpoint(row)?,
            ],
            StackBranchError::StackBusy {
                state: StackState::Creating,
            },
        )
    }
}
