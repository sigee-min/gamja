//! Request-scoped schema pinning wrapper enforcing a single authz-to-execution schema boundary.
//!
//! Wraps a shared [`PartitionExecutor`] for the duration of a single DynamoDB request so that
//! `authorize_tables` (`leading_keys::extract_for_table`), `dispatch_target` mappers, and
//! `GatewayTx2pcResolver` all observe the exact same pinned `Arc<TableSchema>` by both
//! `table_name` and `TableId`.

use crate::{
    branch::TableBranchPort,
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
};
use contracts::table::{
    PartitionDirectorySnapshot, PartitionId, PartitionRange, StreamConsumerPort,
    TableBranchContext, TableId, TablePort, TableScanPort, TableSchema,
};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

struct PinnedEntry {
    schema: Arc<TableSchema>,
    authz_locked: bool,
}

type BranchSchemaKey = (Option<String>, Option<u64>, String);

/// Request-scoped [`PartitionExecutor`] that pins resolved table schemas per request.
pub(crate) struct PinnedSchemaExecutor {
    inner: Arc<dyn PartitionExecutor>,
    pinned: Mutex<BTreeMap<String, PinnedEntry>>,
    pinned_branch: Mutex<BTreeMap<BranchSchemaKey, Arc<TableSchema>>>,
    max_entries: usize,
}

impl PinnedSchemaExecutor {
    pub(crate) fn new(inner: Arc<dyn PartitionExecutor>, max_entries: usize) -> Self {
        Self {
            inner,
            pinned: Mutex::new(BTreeMap::new()),
            pinned_branch: Mutex::new(BTreeMap::new()),
            max_entries,
        }
    }

    fn collect_fences(&self) -> Vec<(TableId, u64)> {
        self.pinned
            .lock()
            .values()
            .map(|e| (e.schema.id, e.schema.incarnation_fingerprint()))
            .collect()
    }

    fn apply_table_fences(
        &self,
        port: Arc<dyn TablePort>,
    ) -> Result<Arc<dyn TablePort>, DynamoError> {
        let fences = self.collect_fences();
        if fences.is_empty() {
            return Ok(port);
        }
        port.with_schema_fences(&fences).ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "table port does not support required schema incarnation fencing",
            )
        })
    }

    fn apply_scan_fences(
        &self,
        port: Arc<dyn TableScanPort>,
    ) -> Result<Arc<dyn TableScanPort>, DynamoError> {
        let fences = self.collect_fences();
        if fences.is_empty() {
            return Ok(port);
        }
        port.with_schema_fences(&fences).ok_or_else(|| {
            DynamoError::new(
                DynamoErrorCode::InternalServerError,
                "table scan port does not support required schema incarnation fencing",
            )
        })
    }
}

impl PartitionExecutor for PinnedSchemaExecutor {
    fn decisions(&self) -> model::Result<&dyn contracts::table::decision::DecisionPort> {
        self.inner.decisions()
    }
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        if let Some(entry) = self.pinned.lock().get(table_name) {
            return Ok(Arc::clone(&entry.schema));
        }
        let schema = self.inner.resolve_schema(table_name)?;
        let mut pinned = self.pinned.lock();
        if let Some(entry) = pinned.get(table_name) {
            return Ok(Arc::clone(&entry.schema));
        }
        if pinned.len() < self.max_entries {
            pinned.insert(
                table_name.to_owned(),
                PinnedEntry {
                    schema: Arc::clone(&schema),
                    authz_locked: false,
                },
            );
        }
        Ok(schema)
    }

    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        {
            let pinned = self.pinned.lock();
            if let Some(entry) = pinned.values().find(|e| e.schema.id == table_id) {
                return Ok(Arc::clone(&entry.schema));
            }
        }
        self.inner.resolve_schema_by_id(table_id)
    }

    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.inner.directory(table_id)
    }

    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.inner.refresh_directory(table_id)
    }

    fn route_key(
        &self,
        table_id: TableId,
        pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError> {
        self.inner.route_key(table_id, pk_bytes)
    }

    fn port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        let port = self.inner.port_for_partition(table_id, partition_id)?;
        self.apply_table_fences(port)
    }

    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        let port = self.inner.primary_port()?;
        self.apply_table_fences(port)
    }

    fn scan_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        let port = self.inner.scan_port_for_partition(table_id, partition_id)?;
        self.apply_scan_fences(port)
    }

    fn primary_scan_port(&self) -> std::result::Result<Arc<dyn TableScanPort>, DynamoError> {
        let port = self.inner.primary_scan_port()?;
        self.apply_scan_fences(port)
    }

    fn stream_port_for_partition(
        &self,
        table_id: TableId,
        partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn StreamConsumerPort>, DynamoError> {
        self.inner.stream_port_for_partition(table_id, partition_id)
    }

    fn branch_port(&self) -> Option<&dyn TableBranchPort> {
        self.inner.branch_port()
    }

    fn resolve_branch_schema(
        &self,
        table_name: &str,
        ctx: &TableBranchContext,
    ) -> Result<Arc<TableSchema>, DynamoError> {
        let key = (ctx.branch_name.clone(), ctx.as_of_ms, table_name.to_owned());
        if let Some(schema) = self.pinned_branch.lock().get(&key).cloned() {
            return Ok(schema);
        }
        let schema = self.inner.resolve_branch_schema(table_name, ctx)?;
        let mut pinned = self.pinned_branch.lock();
        if let Some(existing) = pinned.get(&key) {
            return Ok(Arc::clone(existing));
        }
        if pinned.len() < self.max_entries {
            pinned.insert(key, Arc::clone(&schema));
        }
        Ok(schema)
    }

    fn invalidate_table(&self, table_id: TableId) {
        self.inner.invalidate_table(table_id);
    }

    fn try_refresh_schema_on_mismatch(
        &self,
        table_name: &str,
    ) -> std::result::Result<Option<Arc<TableSchema>>, DynamoError> {
        let Some(fresh) = self.inner.try_refresh_schema_on_mismatch(table_name)? else {
            return Ok(None);
        };
        let mut pinned = self.pinned.lock();
        if let Some(entry) = pinned.get_mut(table_name) {
            if entry.authz_locked {
                if fresh.key_schema.partition_key == entry.schema.key_schema.partition_key {
                    entry.schema = Arc::clone(&fresh);
                    return Ok(Some(fresh));
                }
                // Fail closed: partition key name or scalar kind changed after LeadingKeys authz.
                return Ok(None);
            }
            entry.schema = Arc::clone(&fresh);
            return Ok(Some(fresh));
        }
        if pinned.len() < self.max_entries {
            pinned.insert(
                table_name.to_owned(),
                PinnedEntry {
                    schema: Arc::clone(&fresh),
                    authz_locked: false,
                },
            );
        }
        Ok(Some(fresh))
    }

    fn lock_authz_schema(&self, table_name: &str, schema: Arc<TableSchema>) {
        let mut pinned = self.pinned.lock();
        if let Some(entry) = pinned.get_mut(table_name) {
            entry.schema = schema;
            entry.authz_locked = true;
        } else if pinned.len() < self.max_entries {
            pinned.insert(
                table_name.to_owned(),
                PinnedEntry {
                    schema,
                    authz_locked: true,
                },
            );
        }
    }
}

#[cfg(test)]
#[path = "schema_pin_tests.rs"]
mod regression_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        coordinator_2pc::TransactCoordinator,
        error::DynamoErrorCode,
        leading_keys::extract_for_table,
        mapper::{TargetOp, resolve_schema_and_extract},
        test_support::make_schema,
    };
    use contracts::table::{
        AttributeType, AttributeValue, Item, KeyAttribute, TransactWriteAction, TransactWriteReq,
    };
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(super) fn schema_with_keys(
        id: u64,
        name: &str,
        pk: &str,
        pk_kind: AttributeType,
        sk: Option<&str>,
    ) -> Arc<TableSchema> {
        let mut s = make_schema(id, name, sk.is_some(), 100, 100);
        s.key_schema.partition_key = KeyAttribute {
            name: pk.to_owned(),
            kind: pk_kind,
        };
        s.key_schema.sort_key = sk.map(|n| KeyAttribute {
            name: n.to_owned(),
            kind: AttributeType::String,
        });
        Arc::new(s)
    }

    pub(super) struct SwappableSchemaExecutor {
        cached: Mutex<BTreeMap<String, Arc<TableSchema>>>,
        by_id: Mutex<BTreeMap<TableId, Arc<TableSchema>>>,
        fresh_on_refresh: Mutex<BTreeMap<String, Arc<TableSchema>>>,
        resolve_calls: AtomicUsize,
        resolve_by_id_calls: AtomicUsize,
        pub(super) refresh_calls: AtomicUsize,
    }

    impl SwappableSchemaExecutor {
        pub(super) fn new(initial: Arc<TableSchema>, fresh: Option<Arc<TableSchema>>) -> Arc<Self> {
            let mut cached = BTreeMap::new();
            let mut by_id = BTreeMap::new();
            by_id.insert(initial.id, Arc::clone(&initial));
            cached.insert(initial.name.clone(), initial);
            let mut fresh_map = BTreeMap::new();
            if let Some(f) = fresh {
                fresh_map.insert(f.name.clone(), f);
            }
            Arc::new(Self {
                cached: Mutex::new(cached),
                by_id: Mutex::new(by_id),
                fresh_on_refresh: Mutex::new(fresh_map),
                resolve_calls: AtomicUsize::new(0),
                resolve_by_id_calls: AtomicUsize::new(0),
                refresh_calls: AtomicUsize::new(0),
            })
        }

        pub(super) fn swap_cached(&self, schema: Arc<TableSchema>) {
            self.by_id.lock().insert(schema.id, Arc::clone(&schema));
            self.cached.lock().insert(schema.name.clone(), schema);
        }
    }

    fn unused<T>() -> std::result::Result<T, DynamoError> {
        Err(DynamoError::new(
            DynamoErrorCode::InternalServerError,
            "unused in schema_pin test",
        ))
    }

    impl PartitionExecutor for SwappableSchemaExecutor {
        fn resolve_schema(
            &self,
            table_name: &str,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            self.resolve_calls.fetch_add(1, Ordering::SeqCst);
            self.cached
                .lock()
                .get(table_name)
                .cloned()
                .ok_or_else(|| DynamoError::not_found(format!("table '{table_name}' not found")))
        }

        fn resolve_schema_by_id(
            &self,
            table_id: TableId,
        ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
            self.resolve_by_id_calls.fetch_add(1, Ordering::SeqCst);
            self.by_id.lock().get(&table_id).cloned().ok_or_else(|| {
                DynamoError::not_found(format!("table id {} not found", table_id.get()))
            })
        }

        fn directory(
            &self,
            _table_id: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            unused()
        }

        fn refresh_directory(
            &self,
            _table_id: TableId,
        ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
            unused()
        }

        fn route_key(
            &self,
            _table_id: TableId,
            _pk_bytes: &[u8],
        ) -> std::result::Result<PartitionRange, DynamoError> {
            unused()
        }

        fn port_for_partition(
            &self,
            _table_id: TableId,
            _partition_id: PartitionId,
        ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            unused()
        }

        fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
            unused()
        }

        fn try_refresh_schema_on_mismatch(
            &self,
            table_name: &str,
        ) -> std::result::Result<Option<Arc<TableSchema>>, DynamoError> {
            self.refresh_calls.fetch_add(1, Ordering::SeqCst);
            let fresh = self.fresh_on_refresh.lock().get(table_name).cloned();
            if let Some(ref f) = fresh {
                self.swap_cached(Arc::clone(f));
            }
            Ok(fresh)
        }
    }

    #[test]
    fn smuggling_v1_and_v2_pk_fails_closed_after_authz_lock() {
        // V1 has pk: S + sk: S; V2 has user_id: S (different PK).
        let v1 = schema_with_keys(1, "orders", "pk", AttributeType::String, Some("sk"));
        let v2 = schema_with_keys(2, "orders", "user_id", AttributeType::String, None);

        let cases = [
            (
                TargetOp::PutItem,
                json!({
                    "TableName": "orders",
                    "Item": { "pk": { "S": "tenant-good" }, "user_id": { "S": "tenant-evil" } }
                }),
            ),
            (
                TargetOp::GetItem,
                json!({
                    "TableName": "orders",
                    "Key": { "pk": { "S": "tenant-good" }, "user_id": { "S": "tenant-evil" } }
                }),
            ),
            (
                TargetOp::UpdateItem,
                json!({
                    "TableName": "orders",
                    "Key": { "pk": { "S": "tenant-good" }, "user_id": { "S": "tenant-evil" } }
                }),
            ),
            (
                TargetOp::DeleteItem,
                json!({
                    "TableName": "orders",
                    "Key": { "pk": { "S": "tenant-good" }, "user_id": { "S": "tenant-evil" } }
                }),
            ),
        ];

        for (op, body) in cases {
            let backend = SwappableSchemaExecutor::new(Arc::clone(&v1), Some(Arc::clone(&v2)));
            let pinned =
                PinnedSchemaExecutor::new(Arc::clone(&backend) as Arc<dyn PartitionExecutor>, 1);

            // Attacker supplies V1's allowed PK ("tenant-good") + V2's disallowed PK ("tenant-evil"),
            // omitting V1's `sk` so mapper extraction hits ValidationException and triggers refresh.
            let keys = extract_for_table(op, "orders", &body, &pinned).unwrap();
            assert_eq!(keys, vec!["tenant-good".to_owned()]);

            // Mapper tries to extract under pinned V1, fails ValidationException (missing `sk`),
            // calls try_refresh_schema_on_mismatch -> underlying backend updates to V2 for future
            // requests, but PinnedSchemaExecutor MUST fail closed and return Ok(None).
            let res = resolve_schema_and_extract(&pinned, "orders", None, |schema| {
                if schema.key_schema.partition_key.name == "pk" {
                    Err(DynamoError::validation("missing sort key 'sk'"))
                } else {
                    Ok(schema.key_schema.partition_key.name.clone())
                }
            });
            assert_eq!(res.unwrap_err().code, DynamoErrorCode::ValidationException);
            assert_eq!(backend.refresh_calls.load(Ordering::SeqCst), 1);
            assert!(Arc::ptr_eq(&pinned.resolve_schema("orders").unwrap(), &v1));
            assert!(Arc::ptr_eq(&backend.resolve_schema("orders").unwrap(), &v2));
        }
    }

    #[test]
    fn legitimate_v2_pk_name_and_kind_changes_refresh_during_authz_and_pin_v2() {
        // Case A: PK name changed pk -> user_id
        let v1 = schema_with_keys(1, "orders", "pk", AttributeType::String, None);
        let v2 = schema_with_keys(2, "orders", "user_id", AttributeType::String, None);
        let backend = SwappableSchemaExecutor::new(Arc::clone(&v1), Some(Arc::clone(&v2)));
        let pinned =
            PinnedSchemaExecutor::new(Arc::clone(&backend) as Arc<dyn PartitionExecutor>, 1);

        let body = json!({
            "TableName": "orders",
            "Item": { "user_id": { "S": "tenant-good" } }
        });
        let keys = extract_for_table(TargetOp::PutItem, "orders", &body, &pinned).unwrap();
        assert_eq!(keys, vec!["tenant-good".to_owned()]);
        assert_eq!(backend.refresh_calls.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(&pinned.resolve_schema("orders").unwrap(), &v2));

        // Case B: PK scalar kind changed pk: N -> pk: S
        let v1_num = schema_with_keys(10, "metrics", "pk", AttributeType::Number, None);
        let v2_str = schema_with_keys(11, "metrics", "pk", AttributeType::String, None);
        let backend_b =
            SwappableSchemaExecutor::new(Arc::clone(&v1_num), Some(Arc::clone(&v2_str)));
        let pinned_b =
            PinnedSchemaExecutor::new(Arc::clone(&backend_b) as Arc<dyn PartitionExecutor>, 1);

        let body_b = json!({
            "TableName": "metrics",
            "Key": { "pk": { "S": "tenant-good" } }
        });
        let keys_b = extract_for_table(TargetOp::GetItem, "metrics", &body_b, &pinned_b).unwrap();
        assert_eq!(keys_b, vec!["tenant-good".to_owned()]);
        assert_eq!(backend_b.refresh_calls.load(Ordering::SeqCst), 1);
        assert!(Arc::ptr_eq(
            &pinned_b.resolve_schema("metrics").unwrap(),
            &v2_str
        ));
    }

    #[test]
    fn sk_or_table_id_change_with_identical_pk_converges_cleanly_after_authz_lock() {
        let v1 = schema_with_keys(1, "events", "pk", AttributeType::String, Some("sk_old"));
        let v2 = schema_with_keys(2, "events", "pk", AttributeType::String, Some("sk_new"));
        let backend = SwappableSchemaExecutor::new(Arc::clone(&v1), Some(Arc::clone(&v2)));
        let pinned =
            PinnedSchemaExecutor::new(Arc::clone(&backend) as Arc<dyn PartitionExecutor>, 1);

        let body = json!({
            "TableName": "events",
            "Item": { "pk": { "S": "tenant-good" }, "sk_new": { "S": "row-1" } }
        });
        let keys = extract_for_table(TargetOp::PutItem, "events", &body, &pinned).unwrap();
        assert_eq!(keys, vec!["tenant-good".to_owned()]);

        let (resolved, extracted) = resolve_schema_and_extract(&pinned, "events", None, |schema| {
            let sk = schema.key_schema.sort_key.as_ref().map(|k| k.name.as_str());
            if sk == Some("sk_new") {
                Ok("matched_v2")
            } else {
                Err(DynamoError::validation("missing sk_old"))
            }
        })
        .unwrap();
        assert_eq!(extracted, "matched_v2");
        assert!(Arc::ptr_eq(&resolved, &v2));
        assert!(Arc::ptr_eq(&pinned.resolve_schema("events").unwrap(), &v2));
        assert!(Arc::ptr_eq(
            &pinned.resolve_schema_by_id(v2.id).unwrap(),
            &v2
        ));
    }

    #[test]
    fn concurrent_invalidation_between_authz_and_dispatch_and_2pc_observes_pinned_schema() {
        let v1 = schema_with_keys(1, "accounts", "pk", AttributeType::String, None);
        let v2 = schema_with_keys(2, "accounts", "user_id", AttributeType::String, None);
        let backend = SwappableSchemaExecutor::new(Arc::clone(&v1), None);
        let pinned = Arc::new(PinnedSchemaExecutor::new(
            Arc::clone(&backend) as Arc<dyn PartitionExecutor>,
            1,
        ));

        // Authz phase pins V1.
        let body = json!({
            "TransactItems": [
                { "Put": { "TableName": "accounts", "Item": { "pk": { "S": "tenant-good" } } } }
            ]
        });
        let keys = extract_for_table(
            TargetOp::TransactWriteItems,
            "accounts",
            &body,
            pinned.as_ref(),
        )
        .unwrap();
        assert_eq!(keys, vec!["tenant-good".to_owned()]);
        assert_eq!(backend.resolve_calls.load(Ordering::SeqCst), 1);

        // Concurrent cache invalidation swaps backend to V2 between authz and dispatch.
        backend.swap_cached(Arc::clone(&v2));

        // Dispatch & 2PC both resolve by name AND by TableId from the pinned map with 0 extra lookups.
        let s_name = pinned.resolve_schema("accounts").unwrap();
        let s_id = pinned.resolve_schema_by_id(v1.id).unwrap();
        assert!(Arc::ptr_eq(&s_name, &v1));
        assert!(Arc::ptr_eq(&s_id, &v1));
        assert_eq!(backend.resolve_calls.load(Ordering::SeqCst), 1);
        assert_eq!(backend.resolve_by_id_calls.load(Ordering::SeqCst), 0);

        // Verify TransactCoordinator::execute_with_executor uses the pinned executor (resolving by TableId).
        let coord = TransactCoordinator::new(Arc::clone(&backend) as Arc<dyn PartitionExecutor>);
        let mut item = Item::new();
        item.insert("pk".to_owned(), AttributeValue::S("tenant-good".into()));
        let req = TransactWriteReq {
            client_request_token: None,
            items: vec![
                TransactWriteAction::Put {
                    table_id: v1.id,
                    item,
                    condition: None,
                }
                .into(),
            ],
        };
        // Fails at route_key (unused in mock), proving resolve_schema_by_id succeeded via pinned V1
        // with zero calls to backend.resolve_schema_by_id.
        let _ = coord.execute_with_executor(pinned.as_ref(), &req);
        assert_eq!(backend.resolve_by_id_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn unlocked_pin_allows_pk_change_refresh_when_no_leading_keys_condition() {
        let v1 = schema_with_keys(1, "docs", "pk", AttributeType::String, None);
        let v2 = schema_with_keys(2, "docs", "doc_id", AttributeType::String, None);
        let backend = SwappableSchemaExecutor::new(Arc::clone(&v1), Some(Arc::clone(&v2)));
        let pinned =
            PinnedSchemaExecutor::new(Arc::clone(&backend) as Arc<dyn PartitionExecutor>, 1);

        // No extract_for_table / lock_authz_schema -> authz_locked remains false.
        assert!(Arc::ptr_eq(&pinned.resolve_schema("docs").unwrap(), &v1));
        let refreshed = pinned
            .try_refresh_schema_on_mismatch("docs")
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&refreshed, &v2));
        assert!(Arc::ptr_eq(&pinned.resolve_schema("docs").unwrap(), &v2));
    }
}
