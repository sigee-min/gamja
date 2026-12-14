//! `TransactGetItems` mapper for DynamoDB JSON 1.0 with bounded parallel scatter-gather.

use super::{as_obj, opt_str};
use crate::{
    admission::{TableAdmissionController, transact_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{decode_attr_names, decode_key, encode_item},
    error::{CancellationCode, DynamoError, DynamoErrorCode, DynamoErrorMapper},
};
use contracts::table::{
    GetItemReq, Item, TableConflictReason, TableId, TablePort, TableSchema,
    is_partition_moved_error,
};
use serde_json::{Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

/// Maximum items in a single DynamoDB `TransactGetItems` request.
pub(crate) const MAX_TRANSACT_GET_ITEMS: usize = 100;

struct ParsedGetItem {
    index: usize,
    table_id: TableId,
    pk_bytes: Vec<u8>,
    req: GetItemReq,
}

struct ParsedTransactGet {
    items: Vec<ParsedGetItem>,
    per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize)>,
}

struct TransactGetTask {
    index: usize,
    table_id: TableId,
    pk_bytes: Vec<u8>,
    port: Arc<dyn TablePort>,
    req: GetItemReq,
}

enum GetAttempt {
    Ready { index: usize, item: Option<Item> },
    Moved(ParsedGetItem),
    Failed { index: usize, err: model::Error },
}

pub(super) fn handle_transact_get(
    body: &Value,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let parsed = parse_transact_get_items(body, executor)?;
    admit_transact_get_tables(admission, parsed.per_table_counts)?;

    let total_items = parsed.items.len();
    let tasks = route_tasks(parsed.items, executor)?;
    let items = execute_transact_get_tasks(total_items, tasks, executor)?;
    encode_transact_get_response(items)
}

fn parse_transact_get_items(
    body: &Value,
    executor: &dyn PartitionExecutor,
) -> Result<ParsedTransactGet, DynamoError> {
    let obj = as_obj(body, "TransactGetItems")?;
    let raw_items = obj
        .get("TransactItems")
        .and_then(Value::as_array)
        .ok_or_else(|| DynamoError::validation("TransactGetItems requires TransactItems"))?;
    if raw_items.is_empty() {
        return Err(DynamoError::validation(
            "TransactGetItems requires at least 1 item",
        ));
    }
    if raw_items.len() > MAX_TRANSACT_GET_ITEMS {
        return Err(DynamoError::validation(format!(
            "TransactGetItems exceeds maximum of {MAX_TRANSACT_GET_ITEMS} items"
        )));
    }

    let mut schema_cache: BTreeMap<&str, Arc<TableSchema>> = BTreeMap::new();
    let mut per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize)> = BTreeMap::new();
    let mut parsed = Vec::with_capacity(raw_items.len());

    for (index, entry) in raw_items.iter().enumerate() {
        let (schema, item) = parse_single_get_entry(index, entry, executor, &mut schema_cache)?;
        let tid = schema.id;
        per_table_counts
            .entry(tid)
            .and_modify(|(_, count)| *count += 1)
            .or_insert((schema, 1));
        parsed.push(item);
    }

    Ok(ParsedTransactGet {
        items: parsed,
        per_table_counts,
    })
}

fn parse_single_get_entry<'a>(
    index: usize,
    entry: &'a Value,
    executor: &dyn PartitionExecutor,
    schema_cache: &mut BTreeMap<&'a str, Arc<TableSchema>>,
) -> Result<(Arc<TableSchema>, ParsedGetItem), DynamoError> {
    let entry_obj = entry
        .as_object()
        .ok_or_else(|| DynamoError::validation("TransactGetItem must be an object"))?;
    if entry_obj.len() != 1 {
        return Err(DynamoError::validation(
            "TransactGetItem must contain only the Get operation",
        ));
    }
    let get_obj = entry_obj
        .get("Get")
        .and_then(Value::as_object)
        .ok_or_else(|| DynamoError::validation("TransactGetItem requires a Get object"))?;

    let table_name = get_obj
        .get("TableName")
        .and_then(Value::as_str)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| DynamoError::validation("TransactGet Get requires TableName"))?;

    let schema = match schema_cache.get(table_name) {
        Some(cached) => Arc::clone(cached),
        None => {
            let resolved = executor.resolve_schema(table_name)?;
            schema_cache.insert(table_name, Arc::clone(&resolved));
            resolved
        }
    };

    let key = decode_key(
        get_obj
            .get("Key")
            .ok_or_else(|| DynamoError::validation("TransactGet Get requires Key"))?,
        &schema.key_schema,
    )?;
    let pk_bytes = key
        .encode_partition_key()
        .map_err(|e| DynamoError::validation(e.to_string()))?;

    let req = GetItemReq {
        table_id: schema.id,
        key,
        consistent_read: true,
        projection_expr: opt_str(get_obj, "ProjectionExpression"),
        expr_attr_names: decode_attr_names(get_obj.get("ExpressionAttributeNames"))?,
    };

    Ok((
        Arc::clone(&schema),
        ParsedGetItem {
            index,
            table_id: schema.id,
            pk_bytes,
            req,
        },
    ))
}

fn admit_transact_get_tables(
    admission: &TableAdmissionController,
    per_table_counts: BTreeMap<TableId, (Arc<TableSchema>, usize)>,
) -> Result<(), DynamoError> {
    for (tid, (schema, count)) in per_table_counts {
        admission.admit_read(tid, schema.throughput, transact_cost_rcu(count))?;
    }
    Ok(())
}

fn route_tasks(
    parsed: Vec<ParsedGetItem>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<TransactGetTask>, DynamoError> {
    let mut tasks = Vec::with_capacity(parsed.len());
    for item in parsed {
        let range = executor.route_key(item.table_id, &item.pk_bytes)?;
        let port = executor.port_for_partition(item.table_id, range.id)?;
        tasks.push(TransactGetTask {
            index: item.index,
            table_id: item.table_id,
            pk_bytes: item.pk_bytes,
            port,
            req: item.req,
        });
    }
    Ok(tasks)
}

fn execute_transact_get_tasks(
    total_items: usize,
    tasks: Vec<TransactGetTask>,
    executor: &dyn PartitionExecutor,
) -> Result<Vec<Option<Item>>, DynamoError> {
    let attempts = run_fanout(tasks, "transact_get worker panicked", run_get_once)?;
    let mut results: Vec<Option<Item>> = vec![None; total_items];
    let mut moved: Vec<ParsedGetItem> = Vec::new();
    let mut failures: Vec<(usize, model::Error)> = Vec::new();

    for attempt in attempts {
        match attempt {
            GetAttempt::Ready { index, item } => results[index] = item,
            GetAttempt::Moved(item) => moved.push(item),
            GetAttempt::Failed { index, err } => failures.push((index, err)),
        }
    }

    if !moved.is_empty() {
        let mut refreshed = BTreeSet::new();
        for item in &moved {
            if refreshed.insert(item.table_id) {
                let _ = executor.refresh_directory(item.table_id)?;
            }
        }
        let retry_tasks = route_tasks(moved, executor)?;
        let retried = run_fanout(
            retry_tasks,
            "transact_get retry worker panicked",
            run_get_retry,
        )?;
        for (index, outcome) in retried {
            match outcome {
                Ok(item) => results[index] = item,
                Err(err) => failures.push((index, err)),
            }
        }
    }

    if !failures.is_empty() {
        return Err(classify_transact_get_failures(total_items, failures));
    }

    Ok(results)
}

fn run_get_once(task: TransactGetTask) -> GetAttempt {
    match task.port.get_item(&task.req) {
        Ok(resp) => GetAttempt::Ready {
            index: task.index,
            item: resp.item,
        },
        Err(err) if is_partition_moved_error(&err) => GetAttempt::Moved(ParsedGetItem {
            index: task.index,
            table_id: task.table_id,
            pk_bytes: task.pk_bytes,
            req: task.req,
        }),
        Err(err) => GetAttempt::Failed {
            index: task.index,
            err,
        },
    }
}

fn run_get_retry(task: TransactGetTask) -> (usize, model::Result<Option<Item>>) {
    (task.index, task.port.get_item(&task.req).map(|r| r.item))
}

fn run_fanout<T, R, F>(items: Vec<T>, panic_msg: &'static str, f: F) -> Result<Vec<R>, DynamoError>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(T) -> R + Send + Sync + 'static,
{
    model::exec::global_fanout_pool()
        .map(items, f)
        .map_err(|_| DynamoError::new(DynamoErrorCode::InternalServerError, panic_msg))
}

fn classify_transact_get_failures(
    total_items: usize,
    mut failures: Vec<(usize, model::Error)>,
) -> DynamoError {
    failures.sort_by_key(|(idx, _)| *idx);
    let mut cancel_failures: Vec<(usize, CancellationCode, String)> = Vec::new();
    let mut request_failure: Option<DynamoError> = None;

    for (index, err) in failures {
        match err {
            model::Error::Conflict(msg) => {
                match CancellationCode::for_conflict(TableConflictReason::classify(&msg)) {
                    Some(code) => cancel_failures.push((index, code, msg.into_owned())),
                    None => {
                        request_failure.get_or_insert_with(|| {
                            DynamoErrorMapper::from_model_error(model::Error::Conflict(msg))
                        });
                    }
                }
            }
            other => {
                request_failure.get_or_insert_with(|| DynamoErrorMapper::from_model_error(other));
            }
        }
    }

    if let Some(err) = request_failure {
        return err;
    }
    DynamoError::transaction_canceled_for_reasons(total_items, &cancel_failures)
}

fn encode_transact_get_response(items: Vec<Option<Item>>) -> Result<Value, DynamoError> {
    let responses: Vec<Value> = items
        .into_iter()
        .map(|opt| {
            let mut slot = Map::new();
            if let Some(item) = opt {
                slot.insert("Item".into(), Value::Object(encode_item(&item)?));
            }
            Ok(Value::Object(slot))
        })
        .collect::<Result<_, DynamoError>>()?;
    Ok(serde_json::json!({ "Responses": responses }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        mapper::inspect_target_auth,
        test_support::{
            ConcurrencyProbe, MapCluster, TestTablePort, encode_pk, http_post_json,
            impl_table_port, make_range, make_schema, split_dir, start_gateway, test_adm,
        },
    };
    use contracts::table::{
        AttributeValue, CompactVectorsReq, CompactVectorsResp, GetItemResp, KeyScalar,
        PartitionDirectorySnapshot, PartitionId, TableConflict, VectorQueryReq, VectorQueryResp,
        VectorSearchPort,
    };
    use model::{Error as ModelError, Result as ModelResult};
    use parking_lot::Mutex;
    use serde_json::json;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[derive(Clone, Default)]
    struct MockGetPort {
        rows: Arc<Mutex<BTreeMap<(TableId, String), Item>>>,
        locked_keys: Arc<Mutex<BTreeSet<(TableId, String)>>>,
        fail_moved: Arc<AtomicBool>,
        get_calls: Arc<AtomicUsize>,
        all_consistent: Arc<AtomicBool>,
        probe: Option<Arc<ConcurrencyProbe>>,
    }

    impl MockGetPort {
        fn new(probe: Option<Arc<ConcurrencyProbe>>) -> Self {
            Self {
                all_consistent: Arc::new(AtomicBool::new(true)),
                probe,
                ..Default::default()
            }
        }

        fn put(&self, table_id: TableId, pk: &str, attrs: &[(&str, &str)]) {
            let mut item = BTreeMap::from([("pk".into(), AttributeValue::S(pk.into()))]);
            for &(k, v) in attrs {
                item.insert(k.into(), AttributeValue::S(v.into()));
            }
            self.rows.lock().insert((table_id, pk.into()), item);
        }

        fn lock_key(&self, table_id: TableId, pk: &str) {
            self.locked_keys.lock().insert((table_id, pk.into()));
        }
    }

    impl TestTablePort for MockGetPort {
        fn get_item(&self, req: &GetItemReq) -> ModelResult<GetItemResp> {
            self.get_calls.fetch_add(1, Ordering::Relaxed);
            if !req.consistent_read {
                self.all_consistent.store(false, Ordering::Relaxed);
            }
            if let Some(p) = &self.probe {
                p.enter_and_wait();
            }
            if self.fail_moved.swap(false, Ordering::AcqRel) {
                return Err(ModelError::Conflict(
                    contracts::table::PARTITION_OUT_OF_SPLIT_RANGE.into(),
                ));
            }
            let KeyScalar::String(pk) = &req.key.pk else {
                return Err(ModelError::InvalidArgument("expected string pk".into()));
            };
            if self
                .locked_keys
                .lock()
                .contains(&(req.table_id, pk.clone()))
            {
                return Err(TableConflict::ItemLocked.into());
            }
            let item = self
                .rows
                .lock()
                .get(&(req.table_id, pk.clone()))
                .cloned()
                .map(|full| apply_mock_projection(full, req));
            Ok(GetItemResp { item })
        }
        fn with_schema_fences(&self, _fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
            Some(Arc::new(self.clone()))
        }
    }
    impl_table_port!(MockGetPort, scan);

    impl VectorSearchPort for MockGetPort {
        fn vector_query(&self, _: &VectorQueryReq) -> ModelResult<VectorQueryResp> {
            Err(ModelError::InvalidArgument("unused".into()))
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> ModelResult<CompactVectorsResp> {
            Err(ModelError::InvalidArgument("unused".into()))
        }
    }

    /// Minimal projection helper matching DynamoDB `ProjectionExpression` + `ExpressionAttributeNames`.
    fn apply_mock_projection(full: Item, req: &GetItemReq) -> Item {
        let Some(expr) = &req.projection_expr else {
            return full;
        };
        let mut out = Item::new();
        for token in expr.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let attr = req
                .expr_attr_names
                .get(token)
                .map(String::as_str)
                .unwrap_or(token);
            if let Some(val) = full.get(attr) {
                out.insert(attr.to_owned(), val.clone());
            }
        }
        out
    }

    fn multi_table_cluster(probe: Option<Arc<ConcurrencyProbe>>) -> Arc<MapCluster<MockGetPort>> {
        let s1 = make_schema(10, "orders", false, 0, 0);
        let s2 = make_schema(20, "users", false, 0, 0);
        let d1 = split_dir(s1.id, 1, &["m"]);
        let d2 = PartitionDirectorySnapshot {
            table_id: s2.id,
            epoch: 1,
            partitions: vec![
                make_range(3, s2.id, vec![], Some(encode_pk("m")), 1),
                make_range(4, s2.id, encode_pk("m"), None, 1),
            ],
        };
        let ports = BTreeMap::from([
            (PartitionId(1), Arc::new(MockGetPort::new(probe.clone()))),
            (PartitionId(2), Arc::new(MockGetPort::new(probe.clone()))),
            (PartitionId(3), Arc::new(MockGetPort::new(probe.clone()))),
            (PartitionId(4), Arc::new(MockGetPort::new(probe))),
        ]);
        let cluster = MapCluster::with_ports(Some(s1), Some(d1), ports);
        cluster.schemas.lock().unwrap().insert(s2.name.clone(), s2);
        cluster
            .dirs
            .lock()
            .unwrap()
            .insert(TableId(20), Arc::new(d2));
        cluster
    }

    #[test]
    fn multi_table_multi_partition_preserves_order_missing_and_projection() {
        let probe = Arc::new(ConcurrencyProbe::new(4));
        let cluster = multi_table_cluster(Some(Arc::clone(&probe)));
        cluster.port(PartitionId(1)).put(
            TableId(10),
            "alpha",
            &[("status", "open"), ("secret", "x")],
        );
        cluster.port(PartitionId(2)).put(
            TableId(10),
            "zeta",
            &[("status", "shipped"), ("total", "99")],
        );
        cluster.port(PartitionId(3)).put(
            TableId(20),
            "alice",
            &[("name", "Alice"), ("role", "admin")],
        );
        // PartitionId(4) intentionally omits "zoe" so index 3 returns empty `{}`.

        let body = json!({
            "TransactItems": [
                {
                    "Get": {
                        "TableName": "orders",
                        "Key": { "pk": { "S": "zeta" } },
                        "ProjectionExpression": "#st, total",
                        "ExpressionAttributeNames": { "#st": "status" }
                    }
                },
                {
                    "Get": {
                        "TableName": "users",
                        "Key": { "pk": { "S": "alice" } },
                        "ProjectionExpression": "#nm",
                        "ExpressionAttributeNames": { "#nm": "name" }
                    }
                },
                {
                    "Get": {
                        "TableName": "orders",
                        "Key": { "pk": { "S": "alpha" } }
                    }
                },
                {
                    "Get": {
                        "TableName": "users",
                        "Key": { "pk": { "S": "zoe" } }
                    }
                }
            ]
        });

        let resp = handle_transact_get(&body, cluster.as_ref(), &test_adm()).unwrap();
        assert_eq!(
            probe.peak(),
            4,
            "all 4 partitions should execute in parallel"
        );
        for pid in [1, 2, 3, 4] {
            let p = cluster.port(PartitionId(pid));
            assert_eq!(p.get_calls.load(Ordering::Relaxed), 1);
            assert!(
                p.all_consistent.load(Ordering::Relaxed),
                "TransactGetItems must issue strongly consistent reads"
            );
        }

        let responses = resp["Responses"].as_array().unwrap();
        assert_eq!(responses.len(), 4);
        // Index 0: orders/zeta with ProjectionExpression "#st, total"
        assert_eq!(
            responses[0],
            json!({ "Item": { "status": { "S": "shipped" }, "total": { "S": "99" } } })
        );
        // Index 1: users/alice with ProjectionExpression "#nm"
        assert_eq!(
            responses[1],
            json!({ "Item": { "name": { "S": "Alice" } } })
        );
        // Index 2: orders/alpha full item
        assert_eq!(
            responses[2],
            json!({ "Item": { "pk": { "S": "alpha" }, "status": { "S": "open" }, "secret": { "S": "x" } } })
        );
        // Index 3: missing item returns empty object `{}`
        assert_eq!(responses[3], json!({}));
    }

    #[test]
    fn partition_moved_refreshes_directory_and_preserves_order() {
        let cluster = multi_table_cluster(None);
        let new_part = Arc::new(MockGetPort::new(None));
        new_part.put(TableId(10), "alpha", &[("v", "from-p5")]);
        cluster
            .ports
            .lock()
            .unwrap()
            .insert(PartitionId(5), Arc::clone(&new_part));
        cluster
            .port(PartitionId(2))
            .put(TableId(10), "zeta", &[("v", "from-p2")]);
        cluster
            .port(PartitionId(1))
            .fail_moved
            .store(true, Ordering::Release);

        let split = encode_pk("m");
        *cluster.refreshed_dir.lock().unwrap() = Some(Arc::new(PartitionDirectorySnapshot {
            table_id: TableId(10),
            epoch: 2,
            partitions: vec![
                make_range(5, TableId(10), vec![], Some(split.clone()), 2),
                make_range(2, TableId(10), split, None, 2),
            ],
        }));

        let body = json!({
            "TransactItems": [
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "alpha" } } } },
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "zeta" } } } }
            ]
        });
        let resp = handle_transact_get(&body, cluster.as_ref(), &test_adm()).unwrap();
        let responses = resp["Responses"].as_array().unwrap();
        assert_eq!(responses[0]["Item"]["v"]["S"], "from-p5");
        assert_eq!(responses[1]["Item"]["v"]["S"], "from-p2");
        assert_eq!(new_part.get_calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn lock_conflict_maps_to_transaction_canceled_with_aligned_reasons() {
        let cluster = multi_table_cluster(None);
        cluster.port(PartitionId(1)).put(TableId(10), "alpha", &[]);
        cluster.port(PartitionId(2)).lock_key(TableId(10), "zeta");
        cluster.port(PartitionId(3)).put(TableId(20), "alice", &[]);

        let body = json!({
            "TransactItems": [
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "alpha" } } } },
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "zeta" } } } },
                { "Get": { "TableName": "users", "Key": { "pk": { "S": "alice" } } } }
            ]
        });
        let err = handle_transact_get(&body, cluster.as_ref(), &test_adm()).unwrap_err();
        assert_eq!(err.code, DynamoErrorCode::TransactionCanceledException);
        assert_eq!(err.cancellation_reasons.len(), 3);
        assert_eq!(err.cancellation_reasons[0].code, "None");
        assert!(err.cancellation_reasons[0].message.is_none());
        assert_eq!(err.cancellation_reasons[1].code, "TransactionConflict");
        assert!(err.cancellation_reasons[1].message.is_some());
        assert_eq!(err.cancellation_reasons[2].code, "None");
        assert!(err.cancellation_reasons[2].message.is_none());
    }

    #[test]
    fn admission_charges_two_rcu_per_item() {
        let schema = make_schema(55, "metered", false, 4, 0);
        let dir = split_dir(schema.id, 1, &[]);
        let port = Arc::new(MockGetPort::new(None));
        port.put(TableId(55), "a", &[]);
        port.put(TableId(55), "b", &[]);
        let cluster = MapCluster::with_ports(
            Some(schema),
            Some(dir),
            BTreeMap::from([(PartitionId(1), port)]),
        );
        let adm = TableAdmissionController::new(1024 * 1024, 0, 0, 1).unwrap();
        let body = json!({
            "TransactItems": [
                { "Get": { "TableName": "metered", "Key": { "pk": { "S": "a" } } } },
                { "Get": { "TableName": "metered", "Key": { "pk": { "S": "b" } } } }
            ]
        });
        // 2 items * 2 RCU/item = 4 RCU consumes the entire 4 RCU burst.
        handle_transact_get(&body, cluster.as_ref(), &adm).unwrap();
        let err = handle_transact_get(&body, cluster.as_ref(), &adm).unwrap_err();
        assert_eq!(
            err.code,
            DynamoErrorCode::ProvisionedThroughputExceededException
        );
    }

    #[test]
    fn validation_rejects_malformed_and_out_of_bounds_requests() {
        let cluster = multi_table_cluster(None);
        let adm = test_adm();

        let over_limit: Vec<Value> = (0..=MAX_TRANSACT_GET_ITEMS)
            .map(|i| {
                json!({
                    "Get": { "TableName": "orders", "Key": { "pk": { "S": format!("k{i}") } } }
                })
            })
            .collect();

        let invalid_cases = [
            json!("not-an-object"),
            json!({}),
            json!({ "TransactItems": [] }),
            json!({ "TransactItems": over_limit }),
            json!({ "TransactItems": ["not-an-object"] }),
            json!({ "TransactItems": [{}] }),
            json!({
                "TransactItems": [{
                    "Put": { "TableName": "orders", "Key": { "pk": { "S": "a" } } }
                }]
            }),
            json!({
                "TransactItems": [{
                    "Get": { "TableName": "orders", "Key": { "pk": { "S": "a" } } },
                    "Extra": {}
                }]
            }),
            json!({ "TransactItems": [{ "Get": "not-an-object" }] }),
            json!({ "TransactItems": [{ "Get": { "Key": { "pk": { "S": "a" } } } }] }),
            json!({
                "TransactItems": [{ "Get": { "TableName": "", "Key": { "pk": { "S": "a" } } } }]
            }),
            json!({ "TransactItems": [{ "Get": { "TableName": "orders" } }] }),
            json!({
                "TransactItems": [{
                    "Get": { "TableName": "orders", "Key": { "pk": { "N": "123" } } }
                }]
            }),
        ];

        for body in invalid_cases {
            let err = handle_transact_get(&body, cluster.as_ref(), &adm).unwrap_err();
            assert_eq!(
                err.code,
                DynamoErrorCode::ValidationException,
                "expected ValidationException for {body}"
            );
        }
    }

    #[test]
    fn iam_auth_meta_extracts_all_referenced_tables_deduplicated() {
        let body = json!({
            "TransactItems": [
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "a" } } } },
                { "Get": { "TableName": "users", "Key": { "pk": { "S": "b" } } } },
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "c" } } } },
                { "Get": { "TableName": "inventory", "Key": { "pk": { "S": "d" } } } }
            ]
        });
        let meta = inspect_target_auth("DynamoDB_20120810.TransactGetItems", &body).unwrap();
        assert_eq!(meta.iam_action, "dynamodb:TransactGetItems");
        assert!(!meta.access_mode.is_write());
        assert_eq!(meta.table_names, vec!["orders", "users", "inventory"]);
    }

    #[tokio::test]
    async fn http_gateway_enforces_per_table_rbac_on_transact_get() {
        let cluster = multi_table_cluster(None);
        cluster.port(PartitionId(1)).put(TableId(10), "alpha", &[]);
        cluster.port(PartitionId(3)).put(TableId(20), "alice", &[]);

        // Allow TransactGetItems on orders, explicitly deny on users.
        let policy = r#"{
            "Version": "2012-10-17",
            "Statement": [
                { "Effect": "Allow", "Action": "dynamodb:TransactGetItems", "Resource": "*" },
                { "Effect": "Deny", "Action": "dynamodb:TransactGetItems", "Resource": "arn:aws:dynamodb:*:*:table/users" }
            ]
        }"#;
        let (addr, tx, srv) = start_gateway(cluster, true, Some(policy)).await;

        let allowed_body = json!({
            "TransactItems": [
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "alpha" } } } }
            ]
        });
        let (st, ok_resp) = http_post_json(
            addr,
            "/",
            Some("DynamoDB_20120810.TransactGetItems"),
            Some("dynamodb"),
            &allowed_body,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(ok_resp["Responses"][0]["Item"]["pk"]["S"], "alpha");

        let denied_body = json!({
            "TransactItems": [
                { "Get": { "TableName": "orders", "Key": { "pk": { "S": "alpha" } } } },
                { "Get": { "TableName": "users", "Key": { "pk": { "S": "alice" } } } }
            ]
        });
        let (st, err_resp) = http_post_json(
            addr,
            "/",
            Some("DynamoDB_20120810.TransactGetItems"),
            Some("dynamodb"),
            &denied_body,
        )
        .await;
        assert_eq!(st, 400);
        assert!(
            err_resp["__type"]
                .as_str()
                .unwrap_or_default()
                .ends_with("AccessDeniedException"),
            "expected AccessDeniedException, got {err_resp}"
        );

        let _ = tx.send(true);
        srv.await.unwrap();
    }
}
