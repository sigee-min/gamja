//! Regression tests for schema incarnation fencing (Finding 1), fail-closed LeadingKeys
//! resolution (Finding 2), and ID-only stale-table convergence (Finding 5).

use super::PinnedSchemaExecutor;
use crate::{
    admission::TableAdmissionController,
    coordinator_2pc::{PartitionExecutor, TransactCoordinator},
    error::{DynamoError, DynamoErrorCode},
    leading_keys::extract_for_table,
    mapper::{TableControlPlane, TargetOp, dispatch_target},
    test_support::make_schema,
    vector::VectorGatewayBackend,
};
use contracts::table::{
    AttributeType, CompactVectorsReq, CompactVectorsResp, GetItemReq, GetItemResp, Item,
    KeyAttribute, KeyScalar, KeySchema, PartitionDirectorySnapshot, PartitionId, PartitionRange,
    PutItemReq, PutItemResp, ReplicaGroupId, TableId, TableKey, TableMetricsSnapshot, TablePort,
    TableSchema, VectorSearchPort,
};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

struct UnusedBackend;

impl TableControlPlane for UnusedBackend {
    fn region(&self) -> &str {
        "us-east-1"
    }
    fn update_table_schema(
        &self,
        _: &str,
        _: &contracts::table::TableSchemaUpdate,
    ) -> Result<DescribeTableReply, DynamoError> {
        Err(DynamoError::validation("unexpected test schema update"))
    }

    fn create_table(&self, _: &CreateTableRequest) -> Result<CreateTableReply, DynamoError> {
        unreachable!()
    }
    fn describe_table(&self, _: &str) -> Result<DescribeTableReply, DynamoError> {
        unreachable!()
    }
    fn list_tables(&self, _: &ListTablesRequest) -> Result<ListTablesReply, DynamoError> {
        unreachable!()
    }
    fn delete_table(&self, _: &str) -> Result<DeleteTableReply, DynamoError> {
        unreachable!()
    }
}

impl VectorGatewayBackend for UnusedBackend {
    fn vector_port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        unreachable!()
    }
    fn primary_vector_port(&self) -> Result<Arc<dyn VectorSearchPort>, DynamoError> {
        unreachable!()
    }
    fn compact_vectors_cluster(
        &self,
        _: &CompactVectorsReq,
    ) -> Result<CompactVectorsResp, DynamoError> {
        unreachable!()
    }
}
use parking_lot::Mutex;
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

fn schema_with_keys(
    id: u64,
    name: &str,
    pk_name: &str,
    sk_name: Option<&str>,
    created_at_ms: u64,
) -> TableSchema {
    let mut s = make_schema(id, name, sk_name.is_some(), 100, 100);
    s.key_schema = KeySchema {
        partition_key: KeyAttribute {
            name: pk_name.to_owned(),
            kind: AttributeType::String,
        },
        sort_key: sk_name.map(|n| KeyAttribute {
            name: n.to_owned(),
            kind: AttributeType::String,
        }),
    };
    s.created_at_ms = created_at_ms;
    s
}

type RowMap = Arc<Mutex<BTreeMap<(TableId, Vec<u8>), Item>>>;

/// In-memory storage port mirroring `TableEngine`'s incarnation fencing and schema-derived write keys.
#[derive(Clone)]
struct FencedMemStorage {
    schemas: Arc<Mutex<BTreeMap<TableId, TableSchema>>>,
    rows: RowMap,
    fences: Arc<[(TableId, u64)]>,
}

impl FencedMemStorage {
    fn new() -> Self {
        Self {
            schemas: Arc::new(Mutex::new(BTreeMap::new())),
            rows: Arc::new(Mutex::new(BTreeMap::new())),
            fences: Arc::from([]),
        }
    }

    fn create_table(&self, schema: &TableSchema) {
        self.schemas.lock().insert(schema.id, schema.clone());
    }

    fn delete_table(&self, table_id: TableId) {
        self.schemas.lock().remove(&table_id);
        self.rows.lock().retain(|(tid, _), _| *tid != table_id);
    }

    fn load_fenced_schema(&self, table_id: TableId) -> model::Result<TableSchema> {
        let schema = self
            .schemas
            .lock()
            .get(&table_id)
            .cloned()
            .ok_or(model::Error::NotFound)?;
        if !self.fences.is_empty() {
            let Some((_, expected)) = self.fences.iter().find(|(tid, _)| *tid == table_id) else {
                return Err(model::Error::Conflict(
                    format!(
                        "table '{}' ({}) is not in the authorized schema fence set",
                        schema.name, table_id.0
                    )
                    .into(),
                ));
            };
            let actual = schema.incarnation_fingerprint();
            if actual != *expected {
                return Err(model::Error::Conflict(
                    format!(
                        "table '{}' ({}) schema mismatch: expected incarnation {expected:#018x}, got {actual:#018x}",
                        schema.name, table_id.0
                    )
                    .into(),
                ));
            }
        }
        Ok(schema)
    }
}

impl contracts::test_support::TestTablePort for FencedMemStorage {
    fn unexpected_call(&self) -> model::Error {
        unreachable!()
    }
    fn put_item(&self, req: &PutItemReq) -> model::Result<PutItemResp> {
        let schema = self.load_fenced_schema(req.table_id)?;
        let key = TableKey::from_item(&req.item, &schema.key_schema)?;
        let comp = key.encode_composite_key()?;
        self.rows
            .lock()
            .insert((req.table_id, comp), req.item.clone());
        Ok(PutItemResp { attributes: None })
    }

    fn get_item(&self, req: &GetItemReq) -> model::Result<GetItemResp> {
        let _schema = self.load_fenced_schema(req.table_id)?;
        let comp = req.key.encode_composite_key()?;
        Ok(GetItemResp {
            item: self.rows.lock().get(&(req.table_id, comp)).cloned(),
        })
    }

    fn table_metrics(&self, _: TableId) -> model::Result<TableMetricsSnapshot> {
        unreachable!()
    }
    fn with_schema_fences(&self, fences: &[(TableId, u64)]) -> Option<Arc<dyn TablePort>> {
        let mut cloned = self.clone();
        cloned.fences = Arc::from(fences);
        Some(Arc::new(cloned))
    }
}
contracts::test_support::impl_table_port!(FencedMemStorage);

struct FencedExecutor {
    storage: Arc<FencedMemStorage>,
    cached: Mutex<Arc<TableSchema>>,
    latest: Mutex<Arc<TableSchema>>,
    refresh_calls: AtomicUsize,
}

impl FencedExecutor {
    fn new(storage: Arc<FencedMemStorage>, initial: Arc<TableSchema>) -> Self {
        Self {
            storage,
            cached: Mutex::new(Arc::clone(&initial)),
            latest: Mutex::new(initial),
            refresh_calls: AtomicUsize::new(0),
        }
    }

    fn set_latest(&self, schema: Arc<TableSchema>) {
        *self.latest.lock() = schema;
    }
}

impl PartitionExecutor for FencedExecutor {
    fn resolve_schema(&self, _: &str) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::clone(&self.cached.lock()))
    }
    fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        Ok(Arc::clone(&self.cached.lock()))
    }
    fn directory(&self, table_id: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        Ok(Arc::new(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![PartitionRange {
                id: PartitionId(1),
                table_id,
                group_id: ReplicaGroupId([1; 16]),
                start_key: Vec::new(),
                end_key: None,
                epoch: 1,
            }],
        }))
    }
    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(table_id)
    }
    fn route_key(&self, table_id: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
        Ok(PartitionRange {
            id: PartitionId(1),
            table_id,
            group_id: ReplicaGroupId([1; 16]),
            start_key: Vec::new(),
            end_key: None,
            epoch: 1,
        })
    }
    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::clone(&self.storage) as Arc<dyn TablePort>)
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        Ok(Arc::clone(&self.storage) as Arc<dyn TablePort>)
    }
    fn try_refresh_schema_on_mismatch(
        &self,
        _: &str,
    ) -> Result<Option<Arc<TableSchema>>, DynamoError> {
        self.refresh_calls.fetch_add(1, Ordering::SeqCst);
        let fresh = Arc::clone(&self.latest.lock());
        *self.cached.lock() = Arc::clone(&fresh);
        Ok(Some(fresh))
    }
}

/// Finding 1: Same-ID delete+recreate between LeadingKeys authz and execution must be
/// rejected fail-closed by storage before permitting any write on the recreated table.
#[test]
fn same_id_delete_recreate_rejects_request_authorized_against_old_incarnation() {
    let storage = Arc::new(FencedMemStorage::new());
    let v1 = Arc::new(schema_with_keys(42, "orders", "tenant_id", None, 1_000));
    storage.create_table(&v1);

    let inner = Arc::new(FencedExecutor::new(Arc::clone(&storage), Arc::clone(&v1)));
    let pinned = Arc::new(PinnedSchemaExecutor::new(
        Arc::clone(&inner) as Arc<dyn PartitionExecutor>,
        8,
    ));

    // Payload carries both the v1 PK ("alice", allowed) and v2 PK ("victim", unauthorized).
    let put_body = json!({
        "TableName": "orders",
        "Item": {
            "tenant_id": { "S": "alice" },
            "other_pk": { "S": "victim" }
        }
    });

    // Step 1: Authz extracts LeadingKeys against v1 and pins v1 (authz_locked = true).
    let keys = extract_for_table(TargetOp::PutItem, "orders", &put_body, pinned.as_ref()).unwrap();
    assert_eq!(keys, vec!["alice".to_owned()]);

    // Step 2: Table is deleted and recreated with the SAME TableId(42) and a DIFFERENT PK.
    storage.delete_table(v1.id);
    let v2 = Arc::new(schema_with_keys(42, "orders", "other_pk", None, 2_000));
    storage.create_table(&v2);
    inner.set_latest(Arc::clone(&v2));
    assert_ne!(v1.incarnation_fingerprint(), v2.incarnation_fingerprint());

    // Step 3: Dispatch PutItem through the pinned request boundary. Storage MUST reject
    // the mismatched incarnation before writing "victim" into the recreated table.
    let admission = TableAdmissionController::new(16 * 1024 * 1024, 1000, 1000, 10).unwrap();
    let coord = TransactCoordinator::new(Arc::clone(&pinned) as Arc<dyn PartitionExecutor>);
    let err = dispatch_target(
        "DynamoDB_20120810.PutItem",
        &put_body,
        &UnusedBackend,
        pinned.as_ref(),
        &UnusedBackend,
        &coord,
        &admission,
    )
    .expect_err("write authorized against old incarnation must be rejected on recreated table");
    assert_ne!(err.code, DynamoErrorCode::ValidationException);

    // Verify zero items were written under "victim" on the recreated table.
    let got = storage
        .get_item(&GetItemReq {
            table_id: v2.id,
            key: TableKey {
                pk: KeyScalar::String("victim".into()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })
        .unwrap();
    assert!(
        got.item.is_none(),
        "recreated table must not contain unauthorized item written via stale incarnation"
    );
}

/// Finding 5: When a table is recreated with a NEW TableId and IDENTICAL key schema (PK + SK),
/// key extraction succeeds on the stale pin, execution hits the retired TableId, and
/// `exec_with_stale_table_retry` converges cleanly on the new TableId while preserving
/// `authz_locked` PK invariance.
#[test]
fn stale_table_id_with_identical_key_schema_converges_after_authz_lock() {
    let storage = Arc::new(FencedMemStorage::new());
    let v1 = Arc::new(schema_with_keys(10, "orders", "pk", Some("sk"), 1_000));
    let v2 = Arc::new(schema_with_keys(20, "orders", "pk", Some("sk"), 2_000));
    // Only v2 exists in storage (v1 was deleted and recreated with a new TableId).
    storage.create_table(&v2);

    let inner = Arc::new(FencedExecutor::new(Arc::clone(&storage), Arc::clone(&v1)));
    inner.set_latest(Arc::clone(&v2));
    let pinned = Arc::new(PinnedSchemaExecutor::new(
        Arc::clone(&inner) as Arc<dyn PartitionExecutor>,
        8,
    ));

    let put_body = json!({
        "TableName": "orders",
        "Item": {
            "pk": { "S": "tenant-1" },
            "sk": { "S": "ord-1" },
            "amount": { "N": "42" }
        }
    });

    // Authz locks PK="pk" (S) against stale v1 (TableId(10)).
    let keys = extract_for_table(TargetOp::PutItem, "orders", &put_body, pinned.as_ref()).unwrap();
    assert_eq!(keys, vec!["tenant-1".to_owned()]);

    let admission = TableAdmissionController::new(16 * 1024 * 1024, 1000, 1000, 10).unwrap();
    let coord = TransactCoordinator::new(Arc::clone(&pinned) as Arc<dyn PartitionExecutor>);

    // PutItem extraction succeeds on stale v1, hits TableId(10) -> NotFound -> refreshes to v2 -> succeeds!
    dispatch_target(
        "DynamoDB_20120810.PutItem",
        &put_body,
        &UnusedBackend,
        pinned.as_ref(),
        &UnusedBackend,
        &coord,
        &admission,
    )
    .expect("PutItem must converge onto new TableId(20) when key schema is unchanged");
    assert_eq!(inner.refresh_calls.load(Ordering::SeqCst), 1);

    // Verify item landed in TableId(20) via GetItem.
    let get_body = json!({
        "TableName": "orders",
        "Key": { "pk": { "S": "tenant-1" }, "sk": { "S": "ord-1" } }
    });
    let resp = dispatch_target(
        "DynamoDB_20120810.GetItem",
        &get_body,
        &UnusedBackend,
        pinned.as_ref(),
        &UnusedBackend,
        &coord,
        &admission,
    )
    .unwrap();
    assert_eq!(resp["Item"]["amount"]["N"], "42");
}

struct FailingSchemaExecutor;

impl PartitionExecutor for FailingSchemaExecutor {
    fn resolve_schema(&self, table_name: &str) -> Result<Arc<TableSchema>, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            format!("controller unavailable for {table_name}"),
        ))
    }
    fn resolve_schema_by_id(&self, _: TableId) -> Result<Arc<TableSchema>, DynamoError> {
        unreachable!()
    }
    fn directory(&self, _: TableId) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unreachable!()
    }
    fn refresh_directory(
        &self,
        _: TableId,
    ) -> Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        unreachable!()
    }
    fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange, DynamoError> {
        unreachable!()
    }
    fn port_for_partition(
        &self,
        _: TableId,
        _: PartitionId,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        unreachable!()
    }
    fn primary_port(&self) -> Result<Arc<dyn TablePort>, DynamoError> {
        unreachable!()
    }
}

/// Finding 2: Schema-resolution failures on non-Query key-bearing operations MUST abort
/// LeadingKeys extraction instead of returning an empty key list that satisfies `*IfExists`.
#[test]
fn leading_keys_schema_resolution_failure_aborts_non_query_key_bearing_ops() {
    let executor = FailingSchemaExecutor;
    let put_body = json!({
        "TableName": "orders",
        "Item": { "pk": { "S": "tenant-1" } }
    });
    let get_body = json!({
        "TableName": "orders",
        "Key": { "pk": { "S": "tenant-1" } }
    });

    for (op, body) in [
        (TargetOp::PutItem, &put_body),
        (TargetOp::GetItem, &get_body),
        (TargetOp::UpdateItem, &get_body),
        (TargetOp::DeleteItem, &get_body),
        (TargetOp::BatchGetItem, &get_body),
        (TargetOp::BatchWriteItem, &put_body),
        (TargetOp::TransactGetItems, &get_body),
        (TargetOp::TransactWriteItems, &put_body),
    ] {
        let err = extract_for_table(op, "orders", body, &executor)
            .expect_err("schema resolution failure must abort key-bearing LeadingKeys extraction");
        assert!(
            err.to_string().contains("controller unavailable"),
            "unexpected error for {op:?}: {err}"
        );
    }

    // Non-key-bearing DDL operations (e.g. CreateTable for a not-yet-existing table) still succeed.
    let create_keys = extract_for_table(
        TargetOp::CreateTable,
        "new-table",
        &json!({ "TableName": "new-table" }),
        &executor,
    )
    .unwrap();
    assert!(create_keys.is_empty());
}

#[path = "schema_pin_r2_tests.rs"]
mod r2_tests;
