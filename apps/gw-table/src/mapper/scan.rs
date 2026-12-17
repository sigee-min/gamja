//! `Scan` mapper (single- and multi-partition) for DynamoDB JSON 1.0.

use super::{as_obj, opt_str, require_table_name};
use crate::{
    admission::{TableAdmissionController, read_cost_rcu},
    coordinator_2pc::PartitionExecutor,
    dynamo::{decode_attr_names, decode_attr_values, decode_key, encode_item, encode_key},
    error::{DynamoError, DynamoErrorMapper},
};
use contracts::table::{
    FilterExpr, PartitionId, PartitionRange, ScanReq, ScanResp, TableBranchContext,
};
use serde_json::Value;

pub(super) fn handle_scan(
    body: &Value,
    branch_ctx: Option<&TableBranchContext>,
    executor: &dyn PartitionExecutor,
    admission: &TableAdmissionController,
) -> Result<Value, DynamoError> {
    let obj = as_obj(body, "Scan")?;
    let table_name = require_table_name(body)?;
    let schema = match branch_ctx {
        Some(ctx) => executor.resolve_branch_schema(table_name, ctx)?,
        None => executor.resolve_schema(table_name)?,
    };
    let consistent_read = obj
        .get("ConsistentRead")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = obj.get("Limit").and_then(Value::as_u64).unwrap_or(100) as usize;
    admission.admit_read(
        schema.id,
        schema.throughput,
        read_cost_rcu(consistent_read, 4096),
    )?;

    let names = decode_attr_names(obj.get("ExpressionAttributeNames"))?;
    let values = decode_attr_values(obj.get("ExpressionAttributeValues"))?;
    let filter = obj
        .get("FilterExpression")
        .and_then(Value::as_str)
        .map(|expr| FilterExpr {
            expression: expr.to_owned(),
            expr_attr_names: names.clone(),
            expr_attr_values: values,
        });
    let exclusive_start_key = match obj.get("ExclusiveStartKey") {
        Some(v) => Some(decode_key(v, &schema.key_schema)?),
        None => None,
    };
    let req = ScanReq {
        table_id: schema.id,
        index_name: opt_str(obj, "IndexName"),
        filter,
        projection_expr: opt_str(obj, "ProjectionExpression"),
        expr_attr_names: names,
        consistent_read,
        segment: obj.get("Segment").and_then(Value::as_u64).unwrap_or(0) as u32,
        total_segments: obj
            .get("TotalSegments")
            .and_then(Value::as_u64)
            .unwrap_or(1) as u32,
        limit,
        exclusive_start_key,
    };

    let resp = if let Some(ctx) = branch_ctx {
        crate::branch::ensure_branch_port(executor.branch_port())?.scan_branch(&req, ctx)?
    } else {
        let dir = executor.directory(schema.id)?;
        if dir.partitions.len() <= 1 {
            let port = match dir.partitions.first() {
                Some(p) => executor.scan_port_for_partition(schema.id, p.id)?,
                None => executor.primary_scan_port()?,
            };
            port.scan(&req)
                .map_err(DynamoErrorMapper::from_model_error)?
        } else {
            scan_multi_partition(req, &dir.partitions, executor)?
        }
    };

    let items: Vec<Value> = resp
        .items
        .iter()
        .map(|it| encode_item(it).map(Value::Object))
        .collect::<Result<_, _>>()?;
    let mut out = serde_json::json!({
        "Items": items,
        "Count": resp.items.len(),
        "ScannedCount": resp.scanned_count,
    });
    if let Some(lek) = &resp.last_evaluated_key {
        out["LastEvaluatedKey"] = Value::Object(encode_key(lek, &schema.key_schema));
    }
    Ok(out)
}

fn find_start_partition(partitions: &[PartitionRange], pk: &[u8]) -> usize {
    let idx = partitions.partition_point(|p| p.start_key.as_slice() <= pk);
    if idx > 0 && partitions[idx - 1].contains(pk) {
        idx - 1
    } else {
        0
    }
}

fn scan_single_partition(
    req: &ScanReq,
    part_id: PartitionId,
    executor: &dyn PartitionExecutor,
) -> Result<ScanResp, DynamoError> {
    let port = executor.scan_port_for_partition(req.table_id, part_id)?;
    port.scan(req).map_err(DynamoErrorMapper::from_model_error)
}

fn scan_multi_partition(
    mut req: ScanReq,
    partitions: &[PartitionRange],
    executor: &dyn PartitionExecutor,
) -> Result<ScanResp, DynamoError> {
    let start_idx = match &req.exclusive_start_key {
        Some(k) => {
            let pk = k
                .encode_partition_key()
                .map_err(|e| DynamoError::validation(e.to_string()))?;
            find_start_partition(partitions, &pk)
        }
        None => 0,
    };
    let mut items = Vec::new();
    let mut scanned_count = 0;
    let mut last_key = None;

    for part in &partitions[start_idx..] {
        if req.limit == 0 {
            break;
        }
        let sub = scan_single_partition(&req, part.id, executor)?;
        req.exclusive_start_key = None;
        req.limit = req.limit.saturating_sub(sub.scanned_count);
        scanned_count += sub.scanned_count;
        items.extend(sub.items);
        if sub.last_evaluated_key.is_some() {
            last_key = sub.last_evaluated_key;
            break;
        }
    }

    Ok(ScanResp {
        items,
        last_evaluated_key: last_key,
        scanned_count,
    })
}

#[cfg(test)]
#[allow(clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::{
        error::DynamoErrorCode,
        test_support::{
            MapCluster, TestTablePort, encode_pk, impl_table_port, make_range, split_dir,
        },
    };
    use contracts::table::{AttributeValue, Item, KeyScalar, TableId, TableKey};
    use model::{Error, Result as ModelResult};
    use std::{
        collections::BTreeMap,
        sync::{Arc, Mutex},
    };

    type ScanLog = Arc<Mutex<Vec<(PartitionId, usize, Option<TableKey>)>>>;

    struct MockScan {
        pid: PartitionId,
        rows: Vec<(Vec<u8>, TableKey, Item)>,
        calls: ScanLog,
        fail: bool,
    }

    impl MockScan {
        fn new(pid: PartitionId, pks: &[&str], calls: &ScanLog) -> Self {
            let rows = pks
                .iter()
                .map(|pk| {
                    let key = pk_key(pk);
                    let status = if pk.ends_with('1') {
                        "active"
                    } else {
                        "inactive"
                    };
                    let item = BTreeMap::from([
                        ("pk".into(), AttributeValue::S((*pk).into())),
                        ("status".into(), AttributeValue::S(status.into())),
                    ]);
                    (key.encode_composite_key().unwrap(), key, item)
                })
                .collect();
            Self {
                pid,
                rows,
                calls: Arc::clone(calls),
                fail: false,
            }
        }
    }

    impl TestTablePort for MockScan {
        fn scan(&self, req: &ScanReq) -> ModelResult<ScanResp> {
            self.calls
                .lock()
                .unwrap()
                .push((self.pid, req.limit, req.exclusive_start_key.clone()));
            if self.fail {
                return Err(Error::from(contracts::table::TableConflict::Condition(
                    contracts::table::ConditionCheck::Put,
                )));
            }
            let start = req
                .exclusive_start_key
                .as_ref()
                .map(TableKey::encode_composite_key)
                .transpose()?;
            let mut items = Vec::new();
            let mut scanned_count = 0;
            let mut last_evaluated_key = None;
            let rows = self
                .rows
                .iter()
                .filter(|(encoded, _, _)| start.as_ref().is_none_or(|s| encoded > s))
                .take(req.limit);
            for (_, key, item) in rows {
                scanned_count += 1;
                if req
                    .filter
                    .as_ref()
                    .is_none_or(|filter| item["status"] == filter.expr_attr_values[":status"])
                {
                    items.push(item.clone());
                }
                if scanned_count == req.limit {
                    last_evaluated_key = Some(key.clone());
                }
            }
            Ok(ScanResp {
                items,
                scanned_count,
                last_evaluated_key,
            })
        }
    }
    impl_table_port!(MockScan, scan);

    fn pk_key(pk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.into()),
            sk: None,
        }
    }

    fn scan_req(limit: usize, status: Option<&str>) -> ScanReq {
        ScanReq {
            table_id: TableId(1),
            index_name: None,
            filter: status.map(|status| FilterExpr {
                expression: "status = :status".into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":status".into(),
                    AttributeValue::S(status.into()),
                )]),
            }),
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            segment: 0,
            total_segments: 1,
            limit,
            exclusive_start_key: None,
        }
    }

    #[test]
    fn scan_routes_start_key_to_its_partition() {
        let parts = split_dir(TableId(1), 1, &["d", "m", "t"]).partitions;
        for (k, exp) in [("a", 0), ("d", 1), ("m", 2), ("t", 3), ("z", 3)] {
            assert_eq!(find_start_partition(&parts, &encode_pk(k)), exp);
        }
        assert_eq!(find_start_partition(&[], &encode_pk("a")), 0);
        let gapped = vec![
            make_range(1, TableId(1), encode_pk("b"), Some(encode_pk("d")), 1),
            make_range(2, TableId(1), encode_pk("m"), None, 1),
        ];
        assert_eq!(find_start_partition(&gapped, &encode_pk("f")), 0);
        assert_eq!(find_start_partition(&gapped, &encode_pk("m")), 1);
    }

    #[test]
    fn scan_uses_one_evaluation_budget_across_partitions() {
        let parts = split_dir(TableId(1), 1, &["d", "m", "t"]).partitions;
        let calls = Arc::new(Mutex::new(vec![]));
        let ports = [&["a1", "b"][..], &["d", "e1"], &["m1", "n"], &["t1", "u"]]
            .into_iter()
            .zip(&parts)
            .map(|(pks, part)| (part.id, Arc::new(MockScan::new(part.id, pks, &calls))))
            .collect();
        let exec = MapCluster::with_ports(None, None, ports);

        for (status, expected_items) in [
            (
                None,
                [&["a1", "b", "d"][..], &["e1", "m1", "n"], &["t1", "u"]],
            ),
            (Some("active"), [&["a1"][..], &["e1", "m1"], &["t1"]]),
            (Some("missing"), [&[][..], &[], &[]]),
        ] {
            calls.lock().unwrap().clear();
            let mut req = scan_req(3, status);
            for ((count, key), pks) in [(3, Some("d")), (3, Some("n")), (2, None)]
                .into_iter()
                .zip(expected_items)
            {
                let response = scan_multi_partition(req.clone(), &parts, exec.as_ref()).unwrap();
                let item_keys: Vec<_> = response.items.iter().map(|item| &item["pk"]).collect();
                let expected: Vec<_> = pks
                    .iter()
                    .map(|pk| AttributeValue::S((*pk).into()))
                    .collect();
                assert_eq!(item_keys, expected.iter().collect::<Vec<_>>());
                assert_eq!(response.scanned_count, count);
                assert_eq!(response.last_evaluated_key, key.map(pk_key));
                req.exclusive_start_key = response.last_evaluated_key;
            }
            assert_eq!(
                *calls.lock().unwrap(),
                vec![
                    (PartitionId(1), 3, None),
                    (PartitionId(2), 1, None),
                    (PartitionId(2), 3, Some(pk_key("d"))),
                    (PartitionId(3), 2, None),
                    (PartitionId(3), 3, Some(pk_key("n"))),
                    (PartitionId(4), 3, None),
                ]
            );
        }
    }

    #[test]
    fn scan_only_surfaces_errors_from_partitions_it_needs() {
        let parts = split_dir(TableId(1), 1, &["d", "m", "t"]).partitions;
        let calls = Arc::new(Mutex::new(vec![]));
        let mut failing = MockScan::new(PartitionId(2), &[], &calls);
        failing.fail = true;
        let exec = MapCluster::with_ports(
            None,
            None,
            BTreeMap::from([
                (
                    PartitionId(1),
                    Arc::new(MockScan::new(PartitionId(1), &["a", "b"], &calls)),
                ),
                (PartitionId(2), Arc::new(failing)),
            ]),
        );
        let page =
            scan_multi_partition(scan_req(2, Some("active")), &parts, exec.as_ref()).unwrap();
        assert!(page.items.is_empty());
        assert_eq!(page.scanned_count, 2);
        assert_eq!(page.last_evaluated_key, Some(pk_key("b")));
        assert_eq!(*calls.lock().unwrap(), vec![(PartitionId(1), 2, None)]);

        assert_eq!(
            scan_multi_partition(scan_req(3, Some("active")), &parts, exec.as_ref())
                .unwrap_err()
                .code,
            DynamoErrorCode::ConditionalCheckFailedException
        );
    }

    #[test]
    fn dynamo_query_and_scan_forward_standalone_projection_expr_attr_names() {
        struct CapturePort {
            last_query: Mutex<Option<contracts::table::QueryReq>>,
            last_scan: Mutex<Option<ScanReq>>,
        }
        impl TestTablePort for CapturePort {
            fn query(
                &self,
                req: &contracts::table::QueryReq,
            ) -> ModelResult<contracts::table::QueryResp> {
                *self.last_query.lock().unwrap() = Some(req.clone());
                Ok(contracts::table::QueryResp {
                    items: vec![],
                    last_evaluated_key: None,
                    scanned_count: 0,
                })
            }
            fn scan(&self, req: &ScanReq) -> ModelResult<ScanResp> {
                *self.last_scan.lock().unwrap() = Some(req.clone());
                Ok(ScanResp {
                    items: vec![],
                    last_evaluated_key: None,
                    scanned_count: 0,
                })
            }
        }
        impl_table_port!(CapturePort, scan);

        let port = Arc::new(CapturePort {
            last_query: Mutex::new(None),
            last_scan: Mutex::new(None),
        });
        let schema = crate::test_support::make_schema(1, "docs", false, 0, 0);
        let dir = split_dir(TableId(1), 1, &[]);
        let exec = MapCluster::with_ports(
            Some(schema),
            Some(dir),
            BTreeMap::from([(PartitionId(1), Arc::clone(&port))]),
        );
        let adm = crate::test_support::test_adm();

        let q_body = serde_json::json!({
            "TableName": "docs",
            "KeyConditionExpression": "pk = :pk",
            "ProjectionExpression": "#st, #n",
            "ExpressionAttributeNames": {"#st": "status", "#n": "name"},
            "ExpressionAttributeValues": {":pk": {"S": "u1"}}
        });
        crate::mapper::item::handle_query(&q_body, None, exec.as_ref(), &adm).unwrap();
        let captured_q = port.last_query.lock().unwrap().take().unwrap();
        assert_eq!(captured_q.filter, None);
        assert_eq!(captured_q.projection_expr.as_deref(), Some("#st, #n"));
        assert_eq!(
            captured_q.expr_attr_names,
            BTreeMap::from([
                ("#st".into(), "status".into()),
                ("#n".into(), "name".into()),
            ])
        );

        let s_body = serde_json::json!({
            "TableName": "docs",
            "ProjectionExpression": "#st, #n",
            "ExpressionAttributeNames": {"#st": "status", "#n": "name"}
        });
        handle_scan(&s_body, None, exec.as_ref(), &adm).unwrap();
        let captured_s = port.last_scan.lock().unwrap().take().unwrap();
        assert_eq!(captured_s.filter, None);
        assert_eq!(captured_s.projection_expr.as_deref(), Some("#st, #n"));
        assert_eq!(
            captured_s.expr_attr_names,
            BTreeMap::from([
                ("#st".into(), "status".into()),
                ("#n".into(), "name".into()),
            ])
        );
    }
}
