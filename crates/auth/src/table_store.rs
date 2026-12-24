//! Platform-table persistence adapter for `_gamja.auth.{policies, resource_policies, sessions}`.

use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, EnsurePlatformTableSpec,
    GetItemReq, Item, KeyCondition, KeyScalar, MAX_BATCH_GET_ITEMS, MAX_QUERY_LIMIT,
    PartitionRange, PlatformTableClient, QueryReq, TableId, TableKey, TransactWriteAction,
    TransactWriteReq, UpdateExpr,
    platform_specs::{auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec},
};
use model::{ChunkId, Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BATCH_GET_RETRIES: usize = 4;
const COUNTER_SK: &str = "v1";
const COUNTER_ATTR: &str = "cnt";
const LIMIT_ATTR: &str = "lim";
const DRAINING_ATTR: &str = "draining";
const POLICY_GEN_ATTR: &str = "policy_gen";
const SEAL_ATTR: &str = "seal";

pub(crate) const INITIAL_POLICY_GENERATION: u64 = 1;

/// Directory epoch and range of a table that is one partition.
pub(crate) type Placement = (u64, PartitionRange);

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
    pub epoch: Option<u64>,
}

impl AuthRecordMutation {
    pub(crate) fn put(key: impl Into<String>, condition: RecordCondition, value: Vec<u8>) -> Self {
        Self {
            key: key.into(),
            condition,
            value: Some(value),
            epoch: None,
        }
    }

    pub(crate) fn delete(key: impl Into<String>, condition: RecordCondition) -> Self {
        Self {
            key: key.into(),
            condition,
            value: None,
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
    /// Only ever rises, so a state observed under one seal never matches again after the next.
    pub seal: u64,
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

/// Cursor-paginated key page returned by [`AuthTable::list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthKeyPage {
    pub keys: Vec<String>,
    pub next_cursor: Option<String>,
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

fn attr_s(v: impl Into<String>) -> AttributeValue {
    AttributeValue::S(v.into())
}

fn attr_n(v: impl ToString) -> AttributeValue {
    AttributeValue::N(v.to_string())
}

fn attr_map<const N: usize>(
    entries: [(&str, AttributeValue); N],
) -> BTreeMap<String, AttributeValue> {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
}

pub(crate) fn kv_key(pk: impl Into<String>, sk: impl Into<String>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

pub(crate) fn absent_condition() -> ConditionExpr {
    cond_expr("attribute_not_exists(pk)", [])
}

fn cond_expr<const N: usize>(
    expression: impl Into<String>,
    values: [(&str, AttributeValue); N],
) -> ConditionExpr {
    ConditionExpr {
        expression: expression.into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: attr_map(values),
    }
}

fn update_expr<const N: usize>(
    expression: impl Into<String>,
    values: [(&str, AttributeValue); N],
) -> UpdateExpr {
    UpdateExpr {
        expression: expression.into(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: attr_map(values),
    }
}

/// Platform-table KV + CAS + TTL + `by_epoch` GSI wrapper for `crates/auth`.
#[derive(Clone)]
pub(crate) struct AuthTable {
    client: PlatformTableClient,
    kind: AuthTableKind,
    spec: EnsurePlatformTableSpec,
}

impl AuthTable {
    pub(crate) fn new(client: PlatformTableClient, kind: AuthTableKind) -> Self {
        Self {
            client,
            kind,
            spec: kind.spec(),
        }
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
        kv_key(pk, sk)
    }

    fn counter_key(pk: &str) -> TableKey {
        kv_key(pk, COUNTER_SK)
    }

    fn build_item(&self, key: &str, bytes: &[u8], epoch: Option<u64>) -> Item {
        let (pk, sk) = self.kind.split_key(key);
        let mut item = attr_map([
            ("pk", attr_s(pk)),
            ("sk", attr_s(sk)),
            ("key_bucket", attr_s("all")),
            ("full_key", attr_s(key)),
            ("val", AttributeValue::B(bytes.to_vec())),
            (
                "rev",
                AttributeValue::B(ChunkId::from_bytes(bytes).0.to_vec()),
            ),
        ]);
        if let Some(ep) = epoch {
            item.insert("epoch_bucket".to_owned(), attr_s("all"));
            item.insert("epoch".to_owned(), attr_n(ep));
        }
        item
    }

    fn build_condition(&self, cond: &RecordCondition) -> Option<ConditionExpr> {
        Some(match cond {
            RecordCondition::Missing => absent_condition(),
            RecordCondition::Revision(rev) => {
                contracts::containers::ownership::revision_condition(*rev)
            }
        })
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
            format!(
                "pk, {COUNTER_ATTR}, {LIMIT_ATTR}, {DRAINING_ATTR}, {POLICY_GEN_ATTR}, {SEAL_ATTR}"
            ),
            "auth counter",
            Self::take_counter_row,
        )
    }

    fn take_key_and_value(mut item: Item) -> Result<(String, Vec<u8>)> {
        let Some(AttributeValue::S(key)) = item.remove("full_key") else {
            return Err(Error::corruption(
                "auth table item missing string 'full_key'",
            ));
        };
        Ok((key, Self::take_value(item)?))
    }

    fn take_value(mut item: Item) -> Result<Vec<u8>> {
        match item.remove("val") {
            Some(AttributeValue::B(bytes)) => Ok(bytes),
            _ => Err(Error::corruption("auth table item missing binary 'val'")),
        }
    }

    fn take_counter_row(mut item: Item) -> Result<(String, CounterStripeState)> {
        let Some(AttributeValue::S(pk)) = item.remove("pk") else {
            return Err(Error::corruption("auth counter stripe missing string 'pk'"));
        };
        let count = Self::take_u64_attr(&mut item, COUNTER_ATTR)?;
        let limit = Self::take_u64_attr(&mut item, LIMIT_ATTR)?;
        let draining = match Self::take_u64_attr(&mut item, DRAINING_ATTR)? {
            0 => false,
            1 => true,
            _ => {
                return Err(Error::corruption(
                    "auth counter stripe has invalid 'draining' state",
                ));
            }
        };
        let generation = Self::take_u64_attr(&mut item, POLICY_GEN_ATTR)?;
        if generation < INITIAL_POLICY_GENERATION {
            return Err(Error::corruption(
                "auth counter stripe has invalid 'policy_gen' state",
            ));
        }
        let seal = match item.contains_key(SEAL_ATTR) {
            true => Self::take_u64_attr(&mut item, SEAL_ATTR)?,
            false => 0,
        };
        Ok((
            pk,
            CounterStripeState {
                count,
                limit,
                draining,
                generation,
                seal,
            },
        ))
    }

    fn take_u64_attr(item: &mut Item, attr: &str) -> Result<u64> {
        match item.remove(attr) {
            Some(AttributeValue::N(raw)) => raw.parse().map_err(|_| {
                Error::corruption(format!("auth counter stripe has invalid numeric '{attr}'"))
            }),
            _ => Err(Error::corruption(format!(
                "auth counter stripe missing numeric '{attr}'"
            ))),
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
                item: attr_map([
                    ("pk", attr_s(pk)),
                    ("sk", attr_s(COUNTER_SK)),
                    (COUNTER_ATTR, attr_n(0)),
                    (LIMIT_ATTR, attr_n(limit)),
                    (DRAINING_ATTR, attr_n(0)),
                    (POLICY_GEN_ATTR, attr_n(generation)),
                ]),
                condition: Some(absent_condition()),
            },
            CounterStripeUpdate::Increment {
                pk,
                max_pre,
                limit,
                generation,
            } => TransactWriteAction::Update {
                table_id,
                key: Self::counter_key(pk),
                update: update_expr(
                    format!("ADD {COUNTER_ATTR} :delta"),
                    [(":delta", attr_n(1))],
                ),
                condition: Some(cond_expr(
                    format!(
                        "{COUNTER_ATTR} <= :max AND {LIMIT_ATTR} = :lim AND {DRAINING_ATTR} = :zero AND {POLICY_GEN_ATTR} = :gen"
                    ),
                    [
                        (":max", attr_n(max_pre)),
                        (":lim", attr_n(limit)),
                        (":zero", attr_n(0)),
                        (":gen", attr_n(generation)),
                    ],
                )),
            },
            CounterStripeUpdate::Decrement { pk } => TransactWriteAction::Update {
                table_id,
                key: Self::counter_key(pk),
                update: update_expr(
                    format!("ADD {COUNTER_ATTR} :delta"),
                    [(":delta", attr_n(-1))],
                ),
                condition: Some(cond_expr(
                    format!("{COUNTER_ATTR} >= :min"),
                    [(":min", attr_n(1))],
                )),
            },
            CounterStripeUpdate::Reconcile {
                pk,
                expected,
                target,
            } => {
                // A stripe that was never sealed has no seal attribute.
                let sealed = match expected.seal {
                    0 => format!("attribute_not_exists({SEAL_ATTR})"),
                    _ => format!("{SEAL_ATTR} = :exp_seal"),
                };
                let mut condition = cond_expr(
                    format!(
                        "{COUNTER_ATTR} = :exp_cnt AND {LIMIT_ATTR} = :exp_lim AND {DRAINING_ATTR} = :exp_drain AND {POLICY_GEN_ATTR} = :exp_gen AND {sealed}"
                    ),
                    [
                        (":exp_cnt", attr_n(expected.count)),
                        (":exp_lim", attr_n(expected.limit)),
                        (":exp_drain", attr_n(expected.draining_num())),
                        (":exp_gen", attr_n(expected.generation)),
                    ],
                );
                if expected.seal > 0 {
                    let seal = attr_n(expected.seal);
                    condition.expr_attr_values.insert(":exp_seal".into(), seal);
                }
                if expected == target {
                    return TransactWriteAction::ConditionCheck {
                        table_id,
                        key: Self::counter_key(pk),
                        condition,
                    };
                }
                let mut set = format!(
                    "SET {COUNTER_ATTR} = :cnt, {LIMIT_ATTR} = :lim, {DRAINING_ATTR} = :drain, {POLICY_GEN_ATTR} = :gen"
                );
                let mut update = update_expr(
                    "",
                    [
                        (":cnt", attr_n(target.count)),
                        (":lim", attr_n(target.limit)),
                        (":drain", attr_n(target.draining_num())),
                        (":gen", attr_n(target.generation)),
                    ],
                );
                if target.seal != expected.seal {
                    set.push_str(&format!(", {SEAL_ATTR} = :seal"));
                    let seal = attr_n(target.seal);
                    update.expr_attr_values.insert(":seal".into(), seal);
                }
                update.expression = set;
                TransactWriteAction::Update {
                    table_id,
                    key: Self::counter_key(pk),
                    update,
                    condition: Some(condition),
                }
            }
        }
    }

    /// The directory epoch and the range while this table is one partition covering every key, so
    /// that every create is one atomic write and an ordinary consistent query sees all of it. A
    /// settled query over the platform table would replace this check.
    pub(crate) fn sole_placement(&self) -> Result<Option<Placement>> {
        let (Some(table_id), Some(directory)) = (self.resolve_ro()?, self.client.directory())
        else {
            return Ok(None);
        };
        let mut directory = directory.get_directory(table_id)?;
        let sole = directory.partitions.pop();
        Ok(sole
            .filter(|range| {
                directory.partitions.is_empty()
                    && directory.table_id == table_id
                    && range.table_id == table_id
                    && range.start_key.is_empty()
                    && range.end_key.is_none()
            })
            .map(|range| (directory.epoch, range)))
    }

    /// Count one engine page of the partition `pk`, rewriting any row that is not in the current
    /// form. Returns the row count, whether a row was rewritten, and where the next page starts.
    /// Only a page without a continuation is the last one.
    pub(crate) fn count_page(
        &self,
        pk: &str,
        after: Option<TableKey>,
        limit: usize,
    ) -> Result<(u64, bool, Option<TableKey>)> {
        let table_id = self.ensure_rw()?;
        let page = self.client.tables().query(&QueryReq {
            table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: "pk = :pk".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: attr_map([(":pk", attr_s(pk))]),
            },
            filter: None,
            selection: contracts::table::QuerySelection::Specific("sk, rev, ttl_secs".to_owned()),
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key: after,
        })?;
        let rows = page.items.len() as u64;
        let mut rewrote = false;
        for mut item in page.items {
            if !item.contains_key("ttl_secs") {
                continue;
            }
            rewrote = true;
            let (Some(AttributeValue::S(sk)), Some(rev)) = (item.remove("sk"), item.remove("rev"))
            else {
                continue;
            };
            let rewrite = TransactWriteAction::Update {
                table_id,
                key: kv_key(pk, sk),
                update: update_expr("REMOVE ttl_secs", []),
                condition: Some(cond_expr("rev = :rev", [(":rev", rev)])),
            };
            match self.client.tables().transact_write(&TransactWriteReq {
                client_request_token: None,
                items: vec![rewrite.into()],
            }) {
                // A row changed or removed meanwhile no longer has what was read.
                Ok(_) | Err(Error::Conflict(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok((rows, rewrote, page.last_evaluated_key))
    }

    pub(crate) fn read_inline(&self, visit: &mut RecordVisitor<'_>) -> Result<()> {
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
                item: self.build_item(&change.key, bytes, change.epoch),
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
                let start = after.map(|key| kv_key("all", key));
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
            selection: contracts::table::QuerySelection::Specific(projection.to_owned()),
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
}
