//! Round 2 regression tests for stale-target retry authz preservation and fail-closed fencing.

use super::{
    FencedExecutor, FencedMemStorage, PinnedSchemaExecutor, UnusedBackend, schema_with_keys,
};
use crate::{
    admission::TableAdmissionController,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DynamoError, DynamoErrorCode},
    leading_keys::extract_for_table,
    mapper::{TargetOp, dispatch_target},
};
use contracts::{
    replication::ReplicaGroupId,
    table::{
        PartitionDirectorySnapshot, PartitionId, PartitionRange, PutItemReq, PutItemResp, ScanReq,
        ScanResp, TableId, TablePort, TableScanPort, TableSchema,
    },
};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// Round 2 Finding 1: Stale-target retries must fail closed when a replacement table under a
/// new TableId changes the key schema (either partition key or sort key), preserving authz.
#[test]
fn stale_table_id_retry_rejects_changed_key_schema_under_authz_lock() {
    let admission = TableAdmissionController::new(16 * 1024 * 1024, 1000, 1000, 10).unwrap();

    // Case A: Replacement changes partition key (`tenant_id` -> `other_pk`) under a new TableId.
    let storage_pk = Arc::new(FencedMemStorage::new());
    let v1 = Arc::new(schema_with_keys(10, "orders", "tenant_id", None, 1_000));
    let v2_pk = Arc::new(schema_with_keys(20, "orders", "other_pk", None, 2_000));
    storage_pk.create_table(&v2_pk);
    let inner_pk = Arc::new(FencedExecutor::new(
        Arc::clone(&storage_pk),
        Arc::clone(&v1),
    ));
    inner_pk.set_latest(Arc::clone(&v2_pk));
    let pinned_pk = Arc::new(PinnedSchemaExecutor::new(
        Arc::clone(&inner_pk) as Arc<dyn PartitionExecutor>,
        8,
    ));
    let put_pk = json!({
        "TableName": "orders",
        "Item": { "tenant_id": { "S": "alice" }, "other_pk": { "S": "victim" } }
    });
    assert_eq!(
        extract_for_table(TargetOp::PutItem, "orders", &put_pk, pinned_pk.as_ref()).unwrap(),
        vec!["alice".to_owned()]
    );
    let coord_pk = TransactCoordinator::new(Arc::clone(&pinned_pk) as Arc<dyn PartitionExecutor>);
    let err_pk = dispatch_target(
        "DynamoDB_20120810.PutItem",
        &put_pk,
        &UnusedBackend,
        pinned_pk.as_ref(),
        &UnusedBackend,
        &coord_pk,
        &admission,
    )
    .expect_err("stale-target retry must reject replacement with changed partition key");
    assert_eq!(err_pk.code, DynamoErrorCode::ResourceNotFoundException);
    assert!(storage_pk.rows.lock().is_empty());

    // Case B: Replacement keeps PK but adds a sort key (`None` -> `Some("sk")`) under new TableId.
    let storage_sk = Arc::new(FencedMemStorage::new());
    let v2_sk = Arc::new(schema_with_keys(
        21,
        "orders",
        "tenant_id",
        Some("sk"),
        2_000,
    ));
    storage_sk.create_table(&v2_sk);
    let inner_sk = Arc::new(FencedExecutor::new(
        Arc::clone(&storage_sk),
        Arc::clone(&v1),
    ));
    inner_sk.set_latest(Arc::clone(&v2_sk));
    let pinned_sk = Arc::new(PinnedSchemaExecutor::new(
        Arc::clone(&inner_sk) as Arc<dyn PartitionExecutor>,
        8,
    ));
    let put_sk = json!({
        "TableName": "orders",
        "Item": { "tenant_id": { "S": "alice" }, "sk": { "S": "row-1" } }
    });
    assert_eq!(
        extract_for_table(TargetOp::PutItem, "orders", &put_sk, pinned_sk.as_ref()).unwrap(),
        vec!["alice".to_owned()]
    );
    let coord_sk = TransactCoordinator::new(Arc::clone(&pinned_sk) as Arc<dyn PartitionExecutor>);
    let err_sk = dispatch_target(
        "DynamoDB_20120810.PutItem",
        &put_sk,
        &UnusedBackend,
        pinned_sk.as_ref(),
        &UnusedBackend,
        &coord_sk,
        &admission,
    )
    .expect_err("stale-target retry must reject replacement with changed sort key");
    assert_eq!(err_sk.code, DynamoErrorCode::ResourceNotFoundException);
    assert!(storage_sk.rows.lock().is_empty());
}

struct UnfencedPort {
    calls: AtomicUsize,
}

impl crate::test_support::TestTablePort for UnfencedPort {
    fn put_item(&self, _: &PutItemReq) -> model::Result<PutItemResp> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(PutItemResp { attributes: None })
    }
    fn scan(&self, _: &ScanReq) -> model::Result<ScanResp> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ScanResp {
            items: Vec::new(),
            scanned_count: 0,
            last_evaluated_key: None,
        })
    }
}
crate::test_support::impl_table_port!(UnfencedPort, scan);

struct UnfencedExecutor {
    schema: Arc<TableSchema>,
    port: Arc<UnfencedPort>,
}

impl PartitionExecutor for UnfencedExecutor {
    fn resolve_schema(&self, _: &str) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::clone(&self.schema))
    }
    fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::clone(&self.schema))
    }
    fn directory(&self, tid: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        Ok(Arc::new(PartitionDirectorySnapshot {
            table_id: tid,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: Vec::new(),
                end_key: None,
                group_id: ReplicaGroupId([1; 16]),
                epoch: 1,
            }],
        }))
    }
    fn refresh_directory(
        &self,
        tid: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(tid)
    }
    fn route_key(&self, tid: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id: tid,
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId([1; 16]),
            epoch: 1,
        })
    }
    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::clone(&self.port) as Arc<dyn TablePort>)
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::clone(&self.port) as Arc<dyn TablePort>)
    }
    fn scan_port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TableScanPort>, DynamoError> {
        Ok(Arc::clone(&self.port) as Arc<dyn TableScanPort>)
    }
    fn primary_scan_port(&self) -> Result<Arc<dyn TableScanPort>, DynamoError> {
        Ok(Arc::clone(&self.port) as Arc<dyn TableScanPort>)
    }
}

/// Round 2 Finding 3: `PinnedSchemaExecutor` must fail closed when a `TablePort` or
/// `TableScanPort` returns `None` from `with_schema_fences`, instead of falling back unfenced.
#[test]
fn pinned_executor_fails_closed_when_table_or_scan_port_does_not_support_fencing() {
    let port = Arc::new(UnfencedPort {
        calls: AtomicUsize::new(0),
    });
    let schema = Arc::new(schema_with_keys(55, "orders", "pk", None, 1_000));
    let inner = Arc::new(UnfencedExecutor {
        schema: Arc::clone(&schema),
        port: Arc::clone(&port),
    });
    let pinned = Arc::new(PinnedSchemaExecutor::new(inner, 4));
    assert!(Arc::ptr_eq(
        &pinned.resolve_schema("orders").unwrap(),
        &schema
    ));

    for err in [
        pinned
            .port_for_partition(schema.id, PartitionId(1))
            .err()
            .unwrap(),
        pinned.primary_port().err().unwrap(),
        pinned
            .scan_port_for_partition(schema.id, PartitionId(1))
            .err()
            .unwrap(),
        pinned.primary_scan_port().err().unwrap(),
    ] {
        assert_eq!(err.code, DynamoErrorCode::InternalServerError);
    }

    let admission = TableAdmissionController::new(16 * 1024 * 1024, 1000, 1000, 10).unwrap();
    let coord = TransactCoordinator::new(Arc::clone(&pinned) as Arc<dyn PartitionExecutor>);
    let put_err = dispatch_target(
        "DynamoDB_20120810.PutItem",
        &json!({ "TableName": "orders", "Item": { "pk": { "S": "a" } } }),
        &UnusedBackend,
        pinned.as_ref(),
        &UnusedBackend,
        &coord,
        &admission,
    )
    .expect_err("PutItem must fail closed on non-fencing TablePort");
    assert_eq!(put_err.code, DynamoErrorCode::InternalServerError);

    let scan_err = dispatch_target(
        "DynamoDB_20120810.Scan",
        &json!({ "TableName": "orders" }),
        &UnusedBackend,
        pinned.as_ref(),
        &UnusedBackend,
        &coord,
        &admission,
    )
    .expect_err("Scan must fail closed on non-fencing TableScanPort");
    assert_eq!(scan_err.code, DynamoErrorCode::InternalServerError);
    assert_eq!(port.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn query_and_batch_ops_refresh_on_mismatch_and_pin_against_concurrent_invalidation() {
    use super::super::tests::{SwappableSchemaExecutor, schema_with_keys as typed_schema};
    use contracts::table::AttributeType;

    let v1 = typed_schema(1, "qtable", "pk", AttributeType::String, None);
    let v2 = typed_schema(2, "qtable", "user_id", AttributeType::String, None);

    // Query refreshes from V1 -> V2 during extract_for_table and pins V2.
    let backend_q = SwappableSchemaExecutor::new(Arc::clone(&v1), Some(Arc::clone(&v2)));
    let pinned_q =
        PinnedSchemaExecutor::new(Arc::clone(&backend_q) as Arc<dyn PartitionExecutor>, 1);
    let query_body = json!({
        "TableName": "qtable",
        "KeyConditionExpression": "user_id = :u",
        "ExpressionAttributeValues": { ":u": { "S": "tenant-good" } }
    });
    let q_keys = extract_for_table(TargetOp::Query, "qtable", &query_body, &pinned_q).unwrap();
    assert_eq!(q_keys, vec!["tenant-good".to_owned()]);
    assert_eq!(backend_q.refresh_calls.load(Ordering::SeqCst), 1);
    assert!(Arc::ptr_eq(
        &pinned_q.resolve_schema("qtable").unwrap(),
        &v2
    ));

    // BatchGetItem pins V1 and resists concurrent swap to V2 before dispatch.
    let backend_b = SwappableSchemaExecutor::new(Arc::clone(&v1), None);
    let pinned_b =
        PinnedSchemaExecutor::new(Arc::clone(&backend_b) as Arc<dyn PartitionExecutor>, 1);
    let batch_body = json!({
        "RequestItems": {
            "qtable": { "Keys": [{ "pk": { "S": "tenant-good" } }] }
        }
    });
    let b_keys =
        extract_for_table(TargetOp::BatchGetItem, "qtable", &batch_body, &pinned_b).unwrap();
    assert_eq!(b_keys, vec!["tenant-good".to_owned()]);
    backend_b.swap_cached(Arc::clone(&v2));
    assert!(Arc::ptr_eq(
        &pinned_b.resolve_schema("qtable").unwrap(),
        &v1
    ));
}

#[test]
fn upgraded_gateway_fences_pre_upgrade_zero_incarnation_and_rejects_v2_recreation() {
    let admission = TableAdmissionController::new(16 * 1024 * 1024, 1000, 1000, 10).unwrap();

    // Simulate a pre-upgrade table decoded from v1 bytes (`incarnation: 0`).
    let mut legacy_v1 = schema_with_keys(42, "orders", "tenant_id", None, 1_700_000_000_000);
    legacy_v1.incarnation = 0;
    let legacy_v1 = Arc::new(legacy_v1);
    let v1_fp = legacy_v1.incarnation_fingerprint();
    assert_ne!(v1_fp, 0);

    // Phase 1: Upgraded gateway dispatches a fenced PutItem against the existing pre-upgrade table.
    let storage = Arc::new(FencedMemStorage::new());
    storage.create_table(&legacy_v1);
    let inner = Arc::new(FencedExecutor::new(
        Arc::clone(&storage),
        Arc::clone(&legacy_v1),
    ));
    let pinned_ok = Arc::new(PinnedSchemaExecutor::new(
        Arc::clone(&inner) as Arc<dyn PartitionExecutor>,
        8,
    ));
    let put_body = json!({
        "TableName": "orders",
        "Item": { "tenant_id": { "S": "alice" } }
    });
    assert_eq!(
        extract_for_table(TargetOp::PutItem, "orders", &put_body, pinned_ok.as_ref()).unwrap(),
        vec!["alice".to_owned()]
    );
    let coord_ok = TransactCoordinator::new(Arc::clone(&pinned_ok) as Arc<dyn PartitionExecutor>);
    dispatch_target(
        "DynamoDB_20120810.PutItem",
        &put_body,
        &UnusedBackend,
        pinned_ok.as_ref(),
        &UnusedBackend,
        &coord_ok,
        &admission,
    )
    .expect("upgraded gateway must interoperate with existing pre-upgrade v1 table");
    assert_eq!(storage.rows.lock().len(), 1);

    // Phase 2: Same table deleted and recreated on an upgraded node with identical TableId, name,
    // key_schema, and created_at_ms, receiving a newly allocated non-zero v2 incarnation.
    let mut recreated_v2 = (*legacy_v1).clone();
    recreated_v2.incarnation = contracts::table::allocate_table_incarnation();
    assert_ne!(recreated_v2.incarnation, 0);
    let recreated_v2 = Arc::new(recreated_v2);
    assert_ne!(v1_fp, recreated_v2.incarnation_fingerprint());

    let pinned_stale = Arc::new(PinnedSchemaExecutor::new(
        Arc::clone(&inner) as Arc<dyn PartitionExecutor>,
        8,
    ));
    let put_bob = json!({
        "TableName": "orders",
        "Item": { "tenant_id": { "S": "bob" } }
    });
    // Authorize against the pre-upgrade v1 schema, then swap storage to the recreated v2 table
    // before execution.
    assert_eq!(
        extract_for_table(TargetOp::PutItem, "orders", &put_bob, pinned_stale.as_ref()).unwrap(),
        vec!["bob".to_owned()]
    );
    storage.create_table(&recreated_v2);
    let coord_stale =
        TransactCoordinator::new(Arc::clone(&pinned_stale) as Arc<dyn PartitionExecutor>);
    let err = dispatch_target(
        "DynamoDB_20120810.PutItem",
        &put_bob,
        &UnusedBackend,
        pinned_stale.as_ref(),
        &UnusedBackend,
        &coord_stale,
        &admission,
    )
    .expect_err("stale pre-upgrade v1 fence must fail closed against recreated v2 table");
    assert_eq!(err.code, DynamoErrorCode::InternalServerError);
    assert_eq!(storage.rows.lock().len(), 1);
}
