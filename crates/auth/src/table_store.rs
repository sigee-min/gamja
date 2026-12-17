//! Platform-table persistence adapter for `_gamja.auth.{policies, resource_policies, sessions}`.

use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, EnsurePlatformTableSpec,
    FilterExpr, GetItemReq, Item, KeyCondition, KeyScalar, MAX_BATCH_GET_ITEMS, MAX_QUERY_LIMIT,
    PlatformTableClient, QueryReq, TableId, TableKey, TransactWriteAction, TransactWriteReq,
    UpdateExpr,
    platform_specs::{auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec},
};
#[cfg(test)]
use contracts::table::{PutItemReq, ReturnValues};
use model::{ChunkId, Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BATCH_GET_RETRIES: usize = 4;
const COUNTER_SK: &str = "v1";
const COUNTER_ATTR: &str = "cnt";
const LIMIT_ATTR: &str = "lim";
const DRAINING_ATTR: &str = "draining";
const POLICY_GEN_ATTR: &str = "policy_gen";

pub(crate) const INITIAL_POLICY_GENERATION: u64 = 1;

pub(crate) type RecordLoader<'a> = &'a dyn Fn(&str) -> Result<Option<Vec<u8>>>;
pub(crate) type RecordVisitor<'a> = dyn FnMut(RecordLoader<'_>) -> Result<()> + 'a;

/// Optimistic concurrency precondition for an [`AuthRecordMutation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RecordCondition {
    Missing,
    Revision(ChunkId),
}

impl RecordCondition {
    pub(crate) fn from_raw(raw: Option<&[u8]>) -> Self {
        match raw {
            Some(bytes) => Self::Revision(ChunkId::from_bytes(bytes)),
            None => Self::Missing,
        }
    }
}

/// Conditional write/delete mutation against an [`AuthTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthRecordMutation {
    pub key: String,
    pub condition: RecordCondition,
    pub value: Option<Vec<u8>>,
    pub ttl_secs: Option<u64>,
    pub epoch: Option<u64>,
}

impl AuthRecordMutation {
    pub(crate) fn put(key: impl Into<String>, condition: RecordCondition, value: Vec<u8>) -> Self {
        Self {
            key: key.into(),
            condition,
            value: Some(value),
            ttl_secs: None,
            epoch: None,
        }
    }

    pub(crate) fn delete(key: impl Into<String>, condition: RecordCondition) -> Self {
        Self {
            key: key.into(),
            condition,
            value: None,
            ttl_secs: None,
            epoch: None,
        }
    }

    pub(crate) fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = Some(epoch);
        self
    }
}

/// Durable per-stripe counter and quota-transition state stored on `(pk, sk = "v1")`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CounterStripeState {
    pub count: u64,
    pub limit: u64,
    pub draining: bool,
    pub generation: u64,
}

impl CounterStripeState {
    fn draining_num(self) -> &'static str {
        if self.draining { "1" } else { "0" }
    }
}

/// Atomic conditional update against a single striped counter row (`pk`, `sk = "v1"`).
///
/// Counter rows omit `key_bucket`/`full_key` so stripe updates never write-amplify
/// the `by_key` GSI partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CounterStripeUpdate {
    Init {
        pk: String,
        limit: u64,
        generation: u64,
    },
    Increment {
        pk: String,
        max_pre: u64,
        limit: u64,
        generation: u64,
    },
    Decrement {
        pk: String,
    },
    Reconcile {
        pk: String,
        expected: CounterStripeState,
        target: CounterStripeState,
    },
}

impl CounterStripeUpdate {
    pub(crate) fn init(pk: impl Into<String>, limit: u64, generation: u64) -> Self {
        Self::Init {
            pk: pk.into(),
            limit,
            generation,
        }
    }

    pub(crate) fn increment(
        pk: impl Into<String>,
        max_pre: u64,
        limit: u64,
        generation: u64,
    ) -> Self {
        Self::Increment {
            pk: pk.into(),
            max_pre,
            limit,
            generation,
        }
    }

    pub(crate) fn decrement(pk: impl Into<String>) -> Self {
        Self::Decrement { pk: pk.into() }
    }

    pub(crate) fn reconcile(
        pk: impl Into<String>,
        expected: CounterStripeState,
        target: CounterStripeState,
    ) -> Self {
        Self::Reconcile {
            pk: pk.into(),
            expected,
            target,
        }
    }
}

/// Cursor-paginated key page returned by [`AuthTable::list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthKeyPage {
    pub keys: Vec<String>,
    pub next_cursor: Option<String>,
}

/// Epoch-indexed metadata entry returned by GSI `by_epoch` incremental sync queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EpochRecord {
    pub key: String,
    pub epoch: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum AuthTableKind {
    Policies,
    ResourcePolicies,
    Sessions,
}

/// Keep the first underscore so a single-underscore prefix still matches both
/// ordinary and escaped IDs. Insert '^' (outside base64url, immediately before
/// '_' in ASCII) to preserve valid ID order. Escape the marker itself too, so
/// even arbitrary caller input cannot name another ID's row. Reads recover the
/// logical key directly from full_key, including for continuation cursors.
fn session_sort_key(partition: &str, tail: &str) -> String {
    if matches!(partition, "session" | "flow") && (tail.starts_with("__") || tail.starts_with("_^"))
    {
        return format!("_^{}", &tail[1..]);
    }
    tail.to_owned()
}

impl AuthTableKind {
    pub(crate) fn spec(self) -> EnsurePlatformTableSpec {
        match self {
            Self::Policies => auth_policies_spec(),
            Self::ResourcePolicies => auth_resource_policies_spec(),
            Self::Sessions => auth_sessions_spec(),
        }
    }

    fn split_key(self, key: &str) -> (String, String) {
        match self {
            Self::Policies => {
                if let Some(tail) = key.strip_prefix("authz/v1/ns/") {
                    if let Some((ns, rest)) = tail.split_once('/') {
                        return (format!("ns:{ns}"), rest.to_owned());
                    }
                    return ("namespaces".to_owned(), tail.to_owned());
                }
                if key == "authz/v1/epoch" {
                    return ("meta".to_owned(), "epoch".to_owned());
                }
                if key == "authz/v1/meta/ns_count" {
                    return ("meta".to_owned(), "ns_count".to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
            Self::ResourcePolicies => {
                if let Some(bucket) = key.strip_prefix("authz-resource/v1/s3/") {
                    return ("s3".to_owned(), bucket.to_owned());
                }
                if key == "authz-resource/v1/epoch" {
                    return ("meta".to_owned(), "epoch".to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
            Self::Sessions => {
                if let Some(rest) = key.strip_prefix("auth/v1/") {
                    if let Some((seg, tail)) = rest.split_once('/') {
                        return (seg.to_owned(), session_sort_key(seg, tail));
                    }
                    return ("meta".to_owned(), format!("v1/{rest}"));
                }
                if let Some(leaf) = key.strip_prefix("auth/")
                    && !leaf.contains('/')
                {
                    return ("meta".to_owned(), leaf.to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
        }
    }

    fn split_prefix(self, prefix: &str) -> (Option<String>, String) {
        match self {
            Self::Policies => {
                if prefix == "authz/v1/ns/" {
                    return (Some("namespaces".to_owned()), String::new());
                }
                if let Some(tail) = prefix.strip_prefix("authz/v1/ns/")
                    && let Some((ns, sub_prefix)) = tail.split_once('/')
                {
                    return (Some(format!("ns:{ns}")), sub_prefix.to_owned());
                }
                if prefix.starts_with("auth/") {
                    return (Some("other".to_owned()), prefix.to_owned());
                }
                (None, prefix.to_owned())
            }
            Self::ResourcePolicies => {
                if let Some(rest) = prefix.strip_prefix("authz-resource/v1/s3/") {
                    return (Some("s3".to_owned()), rest.to_owned());
                }
                (None, prefix.to_owned())
            }
            Self::Sessions => {
                if let Some(rest) = prefix.strip_prefix("auth/v1/")
                    && let Some((seg, tail_prefix)) = rest.split_once('/')
                {
                    return (Some(seg.to_owned()), session_sort_key(seg, tail_prefix));
                }
                (None, prefix.to_owned())
            }
        }
    }
}

/// Platform-table KV + CAS + TTL + `by_epoch` GSI wrapper for `crates/auth`.
#[derive(Clone)]
pub(crate) struct AuthTable {
    client: PlatformTableClient,
    kind: AuthTableKind,
    spec: EnsurePlatformTableSpec,
    #[cfg(test)]
    inline_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl AuthTable {
    pub(crate) fn new(client: PlatformTableClient, kind: AuthTableKind) -> Self {
        Self {
            client,
            kind,
            spec: kind.spec(),
            #[cfg(test)]
            inline_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    pub(crate) fn inline_calls(&self) -> usize {
        self.inline_calls.load(std::sync::atomic::Ordering::Acquire)
    }

    pub(crate) fn active_bucket_owner(
        &self,
        bucket: &str,
    ) -> Result<Option<contracts::containers::ownership::BucketOwnerRecord>> {
        let Some(id) = self.resolve_ro()? else {
            return Ok(None);
        };
        contracts::containers::ownership::read_active_owner(id, bucket, |req| {
            self.client.tables().get_item(req)
        })
    }

    pub(crate) fn resolve_ro(&self) -> Result<Option<TableId>> {
        self.client.ensure_or_resolve(&self.spec)
    }

    fn ensure_rw(&self) -> Result<TableId> {
        self.client.ensure_table(&self.spec)
    }

    fn table_key(&self, key: &str) -> TableKey {
        let (pk, sk) = self.kind.split_key(key);
        TableKey {
            pk: KeyScalar::String(pk),
            sk: Some(KeyScalar::String(sk)),
        }
    }

    fn counter_key(pk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::String(COUNTER_SK.to_owned())),
        }
    }

    fn build_item(
        &self,
        key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        epoch: Option<u64>,
    ) -> Item {
        let (pk, sk) = self.kind.split_key(key);
        let rev = ChunkId::from_bytes(bytes).0.to_vec();
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(sk)),
            ("key_bucket".to_owned(), AttributeValue::S("all".to_owned())),
            ("full_key".to_owned(), AttributeValue::S(key.to_owned())),
            ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        if let Some(ttl) = ttl_secs.or_else(|| infer_ttl_secs(self.kind, key, bytes)) {
            item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
        }
        if let Some(ep) = epoch {
            item.insert(
                "epoch_bucket".to_owned(),
                AttributeValue::S("all".to_owned()),
            );
            item.insert("epoch".to_owned(), AttributeValue::N(ep.to_string()));
        }
        item
    }

    fn build_condition(&self, cond: &RecordCondition) -> Option<ConditionExpr> {
        match cond {
            RecordCondition::Missing => Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            RecordCondition::Revision(rev) => {
                Some(contracts::containers::ownership::revision_condition(*rev))
            }
        }
    }

    pub(crate) fn load(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(None);
        };
        let resp = self.client.tables().get_item(&GetItemReq {
            table_id,
            key: self.table_key(key),
            consistent_read: true,
            projection_expr: Some("val".to_owned()),
            expr_attr_names: BTreeMap::new(),
        })?;
        resp.item.map(Self::take_value).transpose()
    }

    pub(crate) fn load_snapshot_pair(
        &self,
        first: &str,
        second: &str,
    ) -> Result<BTreeMap<String, Vec<u8>>> {
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(BTreeMap::new());
        };
        let response = self
            .client
            .tables()
            .batch_get_snapshot(&BatchGetTableKeys {
                table_id,
                keys: vec![self.table_key(first), self.table_key(second)],
                consistent_read: true,
                projection_expr: Some("full_key, val".to_owned()),
                expr_attr_names: BTreeMap::new(),
            })?;
        let [table] = response
            .tables
            .try_into()
            .map_err(|_| Error::corruption("invalid snapshot table count"))?;
        if table.table_id != table_id || !table.unprocessed_keys.is_empty() {
            return Err(Error::backend_message("incomplete auth snapshot"));
        }
        let mut rows = BTreeMap::new();
        for item in table.items {
            let (key, value) = Self::take_key_and_value(item)?;
            if (key != first && key != second) || rows.insert(key, value).is_some() {
                return Err(Error::corruption("invalid auth snapshot key"));
            }
        }
        Ok(rows)
    }

    fn batch_get_dedup<V>(
        &self,
        keys: &[String],
        to_key: impl Fn(&str) -> TableKey,
        projection: String,
        label: &str,
        decode_row: impl Fn(Item) -> Result<(String, V)>,
    ) -> Result<BTreeMap<String, V>> {
        if keys.is_empty() {
            return Ok(BTreeMap::new());
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(BTreeMap::new());
        };
        let mut seen = BTreeSet::new();
        let mut unique_keys = Vec::with_capacity(keys.len());
        for key in keys {
            if seen.insert(key.as_str()) {
                unique_keys.push(to_key(key));
            }
        }
        let mut out = BTreeMap::new();
        for chunk in unique_keys.chunks(MAX_BATCH_GET_ITEMS) {
            let mut pending = chunk.to_vec();
            for _ in 0..=MAX_BATCH_GET_RETRIES {
                let resp = self.client.tables().batch_get(&BatchGetReq {
                    page_bytes: None,
                    tables: vec![BatchGetTableKeys {
                        table_id,
                        keys: pending,
                        consistent_read: true,
                        projection_expr: Some(projection.clone()),
                        expr_attr_names: BTreeMap::new(),
                    }],
                })?;
                let mut next_pending = Vec::new();
                for table in resp.tables {
                    if table.table_id != table_id {
                        return Err(Error::Corruption(
                            format!("{label} batch_get returned unexpected table_id").into(),
                        ));
                    }
                    for item in table.items {
                        let (k, v) = decode_row(item)?;
                        out.insert(k, v);
                    }
                    next_pending.extend(table.unprocessed_keys);
                }
                if next_pending.is_empty() {
                    pending = Vec::new();
                    break;
                }
                pending = next_pending;
            }
            if !pending.is_empty() {
                return Err(Error::backend_message(format!(
                    "{label} batch_get left unprocessed keys"
                )));
            }
        }
        Ok(out)
    }

    /// Fetch deduplicated keys via bounded, strongly consistent `BatchGet` chunks.
    pub(crate) fn load_batch(&self, keys: &[String]) -> Result<BTreeMap<String, Vec<u8>>> {
        self.batch_get_dedup(
            keys,
            |k| self.table_key(k),
            "full_key, val".to_owned(),
            "auth table",
            Self::take_key_and_value,
        )
    }

    /// Fetch counter stripe state via strongly-consistent `BatchGet` chunks.
    pub(crate) fn load_counter_stripes(
        &self,
        pks: &[String],
    ) -> Result<BTreeMap<String, CounterStripeState>> {
        self.batch_get_dedup(
            pks,
            Self::counter_key,
            format!("pk, {COUNTER_ATTR}, {LIMIT_ATTR}, {DRAINING_ATTR}, {POLICY_GEN_ATTR}"),
            "auth counter",
            Self::take_counter_row,
        )
    }

    fn take_key_and_value(mut item: Item) -> Result<(String, Vec<u8>)> {
        let key = match item.remove("full_key") {
            Some(AttributeValue::S(key)) => key,
            _ => {
                return Err(Error::Corruption(
                    "auth table item missing string 'full_key'".into(),
                ));
            }
        };
        Ok((key, Self::take_value(item)?))
    }

    fn take_value(mut item: Item) -> Result<Vec<u8>> {
        match item.remove("val") {
            Some(AttributeValue::B(bytes)) => Ok(bytes),
            _ => Err(Error::Corruption(
                "auth table item missing binary 'val'".into(),
            )),
        }
    }

    fn take_counter_row(mut item: Item) -> Result<(String, CounterStripeState)> {
        let pk = match item.remove("pk") {
            Some(AttributeValue::S(pk)) => pk,
            _ => {
                return Err(Error::Corruption(
                    "auth counter stripe missing string 'pk'".into(),
                ));
            }
        };
        let count = Self::take_u64_attr(&mut item, COUNTER_ATTR)?;
        let limit = Self::take_u64_attr(&mut item, LIMIT_ATTR)?;
        let draining = match Self::take_u64_attr(&mut item, DRAINING_ATTR)? {
            0 => false,
            1 => true,
            _ => {
                return Err(Error::Corruption(
                    "auth counter stripe has invalid 'draining' state".into(),
                ));
            }
        };
        let generation = Self::take_u64_attr(&mut item, POLICY_GEN_ATTR)?;
        if generation < INITIAL_POLICY_GENERATION {
            return Err(Error::Corruption(
                "auth counter stripe has invalid 'policy_gen' state".into(),
            ));
        }
        Ok((
            pk,
            CounterStripeState {
                count,
                limit,
                draining,
                generation,
            },
        ))
    }

    fn take_u64_attr(item: &mut Item, attr: &str) -> Result<u64> {
        match item.remove(attr) {
            Some(AttributeValue::N(raw)) => raw.parse::<u64>().map_err(|_| {
                Error::Corruption(
                    format!("auth counter stripe has invalid numeric '{attr}'").into(),
                )
            }),
            _ => Err(Error::Corruption(
                format!("auth counter stripe missing numeric '{attr}'").into(),
            )),
        }
    }

    fn build_counter_action(
        &self,
        table_id: TableId,
        update: &CounterStripeUpdate,
    ) -> TransactWriteAction {
        match update {
            CounterStripeUpdate::Init {
                pk,
                limit,
                generation,
            } => TransactWriteAction::Put {
                table_id,
                item: BTreeMap::from([
                    ("pk".to_owned(), AttributeValue::S(pk.clone())),
                    ("sk".to_owned(), AttributeValue::S(COUNTER_SK.to_owned())),
                    (COUNTER_ATTR.to_owned(), AttributeValue::N("0".to_owned())),
                    (LIMIT_ATTR.to_owned(), AttributeValue::N(limit.to_string())),
                    (DRAINING_ATTR.to_owned(), AttributeValue::N("0".to_owned())),
                    (
                        POLICY_GEN_ATTR.to_owned(),
                        AttributeValue::N(generation.to_string()),
                    ),
                ]),
                condition: Some(ConditionExpr {
                    expression: "attribute_not_exists(pk)".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                }),
            },
            CounterStripeUpdate::Increment {
                pk,
                max_pre,
                limit,
                generation,
            } => TransactWriteAction::Update {
                table_id,
                key: Self::counter_key(pk),
                update: UpdateExpr {
                    expression: format!("ADD {COUNTER_ATTR} :delta"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":delta".to_owned(),
                        AttributeValue::N("1".to_owned()),
                    )]),
                },
                condition: Some(ConditionExpr {
                    expression: format!(
                        "{COUNTER_ATTR} <= :max AND {LIMIT_ATTR} = :lim AND {DRAINING_ATTR} = :zero AND {POLICY_GEN_ATTR} = :gen"
                    ),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (":max".to_owned(), AttributeValue::N(max_pre.to_string())),
                        (":lim".to_owned(), AttributeValue::N(limit.to_string())),
                        (":zero".to_owned(), AttributeValue::N("0".to_owned())),
                        (":gen".to_owned(), AttributeValue::N(generation.to_string())),
                    ]),
                }),
            },
            CounterStripeUpdate::Decrement { pk } => TransactWriteAction::Update {
                table_id,
                key: Self::counter_key(pk),
                update: UpdateExpr {
                    expression: format!("ADD {COUNTER_ATTR} :delta"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":delta".to_owned(),
                        AttributeValue::N("-1".to_owned()),
                    )]),
                },
                condition: Some(ConditionExpr {
                    expression: format!("{COUNTER_ATTR} >= :min"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":min".to_owned(),
                        AttributeValue::N("1".to_owned()),
                    )]),
                }),
            },
            CounterStripeUpdate::Reconcile {
                pk,
                expected,
                target,
            } => {
                let condition = ConditionExpr {
                    expression: format!(
                        "{COUNTER_ATTR} = :exp_cnt AND {LIMIT_ATTR} = :exp_lim AND {DRAINING_ATTR} = :exp_drain AND {POLICY_GEN_ATTR} = :exp_gen"
                    ),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (
                            ":exp_cnt".to_owned(),
                            AttributeValue::N(expected.count.to_string()),
                        ),
                        (
                            ":exp_lim".to_owned(),
                            AttributeValue::N(expected.limit.to_string()),
                        ),
                        (
                            ":exp_drain".to_owned(),
                            AttributeValue::N(expected.draining_num().to_owned()),
                        ),
                        (
                            ":exp_gen".to_owned(),
                            AttributeValue::N(expected.generation.to_string()),
                        ),
                    ]),
                };
                if expected == target {
                    TransactWriteAction::ConditionCheck {
                        table_id,
                        key: Self::counter_key(pk),
                        condition,
                    }
                } else {
                    TransactWriteAction::Update {
                        table_id,
                        key: Self::counter_key(pk),
                        update: UpdateExpr {
                            expression: format!(
                                "SET {COUNTER_ATTR} = :cnt, {LIMIT_ATTR} = :lim, {DRAINING_ATTR} = :drain, {POLICY_GEN_ATTR} = :gen"
                            ),
                            expr_attr_names: BTreeMap::new(),
                            expr_attr_values: BTreeMap::from([
                                (
                                    ":cnt".to_owned(),
                                    AttributeValue::N(target.count.to_string()),
                                ),
                                (
                                    ":lim".to_owned(),
                                    AttributeValue::N(target.limit.to_string()),
                                ),
                                (
                                    ":drain".to_owned(),
                                    AttributeValue::N(target.draining_num().to_owned()),
                                ),
                                (
                                    ":gen".to_owned(),
                                    AttributeValue::N(target.generation.to_string()),
                                ),
                            ]),
                        },
                        condition: Some(condition),
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let table_id = self.ensure_rw()?;
        let item = self.build_item(key, bytes, None, None);
        self.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    pub(crate) fn read_inline(&self, visit: &mut RecordVisitor<'_>) -> Result<()> {
        #[cfg(test)]
        self.inline_calls
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        visit(&|key| self.load(key))
    }

    pub(crate) fn apply(&self, changes: &[AuthRecordMutation]) -> Result<()> {
        self.apply_with_counters(&[], changes)
    }

    /// Atomically apply counter stripe updates and record mutations in one `TransactWriteReq`.
    pub(crate) fn apply_with_counters(
        &self,
        counters: &[CounterStripeUpdate],
        changes: &[AuthRecordMutation],
    ) -> Result<()> {
        if counters.is_empty() && changes.is_empty() {
            return Ok(());
        }
        let table_id = self.ensure_rw()?;
        let mut actions = Vec::with_capacity(counters.len() + changes.len());
        for counter in counters {
            actions.push(self.build_counter_action(table_id, counter).into());
        }
        for change in changes {
            actions.push(self.record_action(table_id, change).into());
        }
        self.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    pub(crate) fn record_action(
        &self,
        table_id: TableId,
        change: &AuthRecordMutation,
    ) -> TransactWriteAction {
        let condition = self.build_condition(&change.condition);
        match &change.value {
            Some(bytes) => TransactWriteAction::Put {
                table_id,
                item: self.build_item(&change.key, bytes, change.ttl_secs, change.epoch),
                condition,
            },
            None => TransactWriteAction::Delete {
                table_id,
                key: self.table_key(&change.key),
                condition,
            },
        }
    }

    pub(crate) fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<AuthKeyPage> {
        let (keys, next_cursor) =
            self.query_page(prefix, after, limit, "full_key", |key, _, _| Ok(Some(key)))?;
        Ok(AuthKeyPage { keys, next_cursor })
    }

    pub(crate) fn list_records<T>(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        decode: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<(Vec<T>, Option<String>)> {
        self.query_page(
            prefix,
            after,
            limit,
            "full_key, val",
            |key, item, primary| {
                if primary {
                    decode(&Self::take_value(item)?).map(Some)
                } else {
                    self.load(&key)?.as_deref().map(&decode).transpose()
                }
            },
        )
    }

    fn query_page<T>(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        primary_projection: &str,
        map: impl Fn(String, Item, bool) -> Result<Option<T>>,
    ) -> Result<(Vec<T>, Option<String>)> {
        if limit == 0 {
            return Ok((Vec::new(), None));
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok((Vec::new(), None));
        };
        let (pk_opt, sk_prefix) = self.kind.split_prefix(prefix);
        let primary = pk_opt.is_some();
        let (index_name, partition_attr, partition_value, sort_attr, exclusive_start_key) =
            if let Some(pk) = pk_opt {
                (None, "pk", pk, "sk", after.map(|key| self.table_key(key)))
            } else {
                let start = after.map(|key| TableKey {
                    pk: KeyScalar::String("all".to_owned()),
                    sk: Some(KeyScalar::String(key.to_owned())),
                });
                (
                    Some("by_key".to_owned()),
                    "key_bucket",
                    "all".to_owned(),
                    "full_key",
                    start,
                )
            };
        let mut expression = format!("{partition_attr} = :pk");
        let mut expr_attr_values =
            BTreeMap::from([(":pk".to_owned(), AttributeValue::S(partition_value))]);
        if !sk_prefix.is_empty() {
            expression.push_str(&format!(" AND begins_with({sort_attr}, :sk)"));
            expr_attr_values.insert(":sk".to_owned(), AttributeValue::S(sk_prefix));
        }
        let projection = if primary {
            primary_projection
        } else {
            "full_key"
        };
        let resp = self.client.tables().query(&QueryReq {
            table_id,
            index_name,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: Some(projection.to_owned()),
            expr_attr_names: BTreeMap::new(),
            consistent_read: primary,
            scan_index_forward: true,
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key,
        })?;
        let mut records = Vec::with_capacity(resp.items.len());
        let mut next_cursor = None;
        let mut rows = resp
            .items
            .into_iter()
            .filter_map(|mut item| match item.remove("full_key") {
                Some(AttributeValue::S(key)) => Some((key, item)),
                _ => None,
            })
            .peekable();
        while let Some((key, item)) = rows.next() {
            if resp.last_evaluated_key.is_some() && rows.peek().is_none() {
                next_cursor = Some(key.clone());
            }
            if let Some(value) = map(key, item, primary)? {
                records.push(value);
            }
        }
        Ok((records, next_cursor))
    }

    /// Incremental sync via GSI `by_epoch` (`epoch_bucket = "all" AND epoch > after_epoch`).
    pub(crate) fn list_since_epoch(
        &self,
        after_epoch: u64,
        limit: usize,
    ) -> Result<Vec<EpochRecord>> {
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(Vec::new());
        };
        let resp = self.client.tables().query(&QueryReq {
            table_id,
            index_name: Some("by_epoch".to_owned()),
            key_condition: KeyCondition {
                expression: "epoch_bucket = :b AND epoch > :ep".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (":b".to_owned(), AttributeValue::S("all".to_owned())),
                    (":ep".to_owned(), AttributeValue::N(after_epoch.to_string())),
                ]),
            },
            filter: Some(FilterExpr {
                expression: "attribute_type(val, :binary_type)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":binary_type".to_owned(),
                    AttributeValue::S("B".to_owned()),
                )]),
            }),
            projection_expr: Some("full_key, epoch".to_owned()),
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: limit.clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })?;
        let mut out = Vec::with_capacity(resp.items.len());
        for mut item in resp.items {
            if let Some(AttributeValue::N(ep)) = item.get("epoch")
                && let Ok(epoch) = ep.parse::<u64>()
                && let Some(AttributeValue::S(key)) = item.remove("full_key")
            {
                out.push(EpochRecord { key, epoch });
            }
        }
        Ok(out)
    }
}

fn infer_ttl_secs(kind: AuthTableKind, key: &str, bytes: &[u8]) -> Option<u64> {
    if !matches!(kind, AuthTableKind::Sessions) {
        return None;
    }
    if !(key.starts_with("auth/v1/session/")
        || key.starts_with("auth/v1/flow/")
        || key.starts_with("auth/v1/credential/"))
    {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    val.get("expires")
        .or_else(|| val.get("expires_at"))
        .and_then(|v| v.as_u64())
}

#[cfg(test)]
mod tests;
