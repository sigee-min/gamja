use super::{MAX_ENCODED_CURSOR_LEN, client_for_key, decode_cursor, encode_cursor};
use contracts::controller::ReplicaGroupRecord;
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use contracts::table::{
    AbortTransactReq, AttributeValue, CommitTransactReq, CompactVectorsReq, CompactVectorsResp,
    GetItemReq, GetItemResp, HybridQueryReq, HybridQueryResp, KeyScalar, MAX_PARTITION_KEY_BYTES,
    MAX_PARTITIONS_PER_TABLE, MAX_SORT_KEY_BYTES, MultiVectorQueryReq, MultiVectorQueryResp,
    PartitionDirectoryPort, PartitionDirectorySnapshot, PartitionId, PartitionRange, PollCdcReq,
    PollCdcResp, StreamConsumerPort, TableId, TableKey, TableMetricsSnapshot, TableName, TablePort,
    TableSchema, VectorQueryReq, VectorQueryResp, VectorSearchPort,
};
use model::{Error, Result};
use std::collections::BTreeMap;
use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use transport::{
    AgentEndpoint, AgentPool, MultiplexServices, ServerHandle, TableClient, TableServices,
};

struct RoutingStubPort {
    group_label: String,
    routed_range: Option<PartitionRange>,
}

impl RoutingStubPort {
    fn new(group_label: &str) -> Self {
        Self {
            group_label: group_label.to_owned(),
            routed_range: None,
        }
    }

    fn with_route(mut self, range: PartitionRange) -> Self {
        self.routed_range = Some(range);
        self
    }
}

impl contracts::test_support::TestTablePort for RoutingStubPort {
    fn unexpected_call(&self) -> model::Error {
        Error::NotFound
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp {
            item: Some(BTreeMap::from([(
                "group".into(),
                AttributeValue::S(self.group_label.clone()),
            )])),
        })
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Err(Error::NotFound)
    }
}
contracts::test_support::impl_table_port!(RoutingStubPort);

impl VectorSearchPort for RoutingStubPort {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Err(Error::NotFound)
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Err(Error::NotFound)
    }
    fn hybrid_query(&self, _: &HybridQueryReq) -> Result<HybridQueryResp> {
        Err(Error::NotFound)
    }
    fn multi_vector_query(&self, _: &MultiVectorQueryReq) -> Result<MultiVectorQueryResp> {
        Err(Error::NotFound)
    }
}

impl StreamConsumerPort for RoutingStubPort {
    fn poll_cdc(&self, _: &PollCdcReq) -> Result<PollCdcResp> {
        Err(Error::NotFound)
    }
}

impl PartitionDirectoryPort for RoutingStubPort {
    fn get_table_schema(&self, _: TableId) -> Result<TableSchema> {
        Err(Error::NotFound)
    }
    fn get_table_schema_by_name(&self, _: &TableName) -> Result<TableSchema> {
        Err(Error::NotFound)
    }
    fn get_directory(&self, _: TableId) -> Result<PartitionDirectorySnapshot> {
        Err(Error::NotFound)
    }
    fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
        self.routed_range.clone().ok_or(Error::NotFound)
    }
}

fn str_key(pk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.to_owned()),
        sk: None,
    }
}

fn encode_str_pk(pk: &str) -> Vec<u8> {
    str_key(pk)
        .encode_partition_key()
        .expect("encode string partition key")
}

fn routed_group(client: &TableClient, table_id: TableId, key: &TableKey) -> String {
    let resp = client
        .get_item(&GetItemReq {
            table_id,
            key: key.clone(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })
        .expect("stub get_item succeeds");
    match resp.item.and_then(|mut it| it.remove("group")) {
        Some(AttributeValue::S(label)) => label,
        other => panic!("unexpected stub response: {other:?}"),
    }
}

fn build_pool(
    ports: Vec<Arc<RoutingStubPort>>,
) -> Result<(AgentPool, Vec<ReplicaGroupId>, Vec<ServerHandle>)> {
    let mtls = crate::test_mtls::get();
    let mut handles = Vec::with_capacity(ports.len());
    let mut endpoints = Vec::with_capacity(ports.len());
    let mut group_ids = Vec::with_capacity(ports.len());
    let mut groups = Vec::with_capacity(ports.len());

    for (idx, port) in ports.into_iter().enumerate() {
        let srv = mtls.serve(
            MultiplexServices::default().with_table(
                TableServices::from_ports(port.clone(), port.clone(), port.clone())
                    .with_directory(port),
            ),
        )?;
        let tag = u8::try_from(idx + 1).expect("test group index fits u8");
        let gid = ReplicaGroupId([tag; 16]);
        let rid = ReplicaId([tag; 16]);
        endpoints.push(AgentEndpoint {
            node_id: format!("node-{idx}"),
            replica_id: Some(rid),
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, srv.address().port())),
            is_primary: idx == 0,
            ready: true,
        });
        groups.push(ReplicaGroupRecord {
            group_id: gid,
            leader_replica: rid,
            term: AuthorityTerm(1),
            members: vec![rid],
            erasure: None,
            last_promotion_ms: 1,
            sub_quorum_fail_closed: false,
        });
        group_ids.push(gid);
        handles.push(srv);
    }

    let pool = AgentPool::new(endpoints.clone(), mtls.pool_cfg())?;
    pool.replace_topology(1, endpoints, &groups)?;
    Ok((pool, group_ids, handles))
}

#[test]
fn client_for_key_routes_first_interior_and_final_partitions() -> Result<()> {
    let (pool, groups, _handles) = build_pool(vec![
        Arc::new(RoutingStubPort::new("g0")),
        Arc::new(RoutingStubPort::new("g1")),
        Arc::new(RoutingStubPort::new("g2")),
        Arc::new(RoutingStubPort::new("g3")),
    ])?;
    let tid = TableId(660);
    let split1 = encode_str_pk("d");
    let split2 = encode_str_pk("m");
    let split3 = encode_str_pk("t");
    let dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split1.clone()),
                group_id: groups[0],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split1,
                end_key: Some(split2.clone()),
                group_id: groups[1],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(3),
                table_id: tid,
                start_key: split2,
                end_key: Some(split3.clone()),
                group_id: groups[2],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(4),
                table_id: tid,
                start_key: split3,
                end_key: None,
                group_id: groups[3],
                epoch: 1,
            },
        ],
    };
    dir.validate()?;

    for (pk, expected) in [
        ("a", "g0"),
        ("c", "g0"),
        ("d", "g1"),
        ("k", "g1"),
        ("m", "g2"),
        ("s", "g2"),
        ("t", "g3"),
        ("z", "g3"),
    ] {
        let key = str_key(pk);
        let client = client_for_key(&pool, None, Some(&dir), tid, &key)?;
        assert_eq!(routed_group(&client, tid, &key), expected, "key={pk}");
    }
    Ok(())
}

#[test]
fn client_for_key_fails_closed_when_group_client_unavailable() -> Result<()> {
    let tid = TableId(661);
    let g1_hint = ReplicaGroupId([2; 16]);
    let routed_range = PartitionRange {
        id: PartitionId(2),
        table_id: tid,
        start_key: encode_str_pk("m"),
        end_key: None,
        group_id: g1_hint,
        epoch: 1,
    };
    let (pool, groups, _handles) = build_pool(vec![
        Arc::new(RoutingStubPort::new("g0").with_route(routed_range)),
        Arc::new(RoutingStubPort::new("g1")),
    ])?;
    let missing_group = ReplicaGroupId([99; 16]);
    let split1 = encode_str_pk("g");
    let split2 = encode_str_pk("r");

    // Fixture 1: Multi-partition directory where the target partition's group is unmapped,
    // while partition 0 is on a distinct available group (g1 != pool primary g0).
    // Path exercised: AgentPool::group_endpoint fails closed for unmapped missing_group
    // and client_for_key MUST propagate the routing error instead of routing to g1 or g0.
    assert!(matches!(
        pool.group_endpoint(missing_group),
        Err(model::Error::ResourceExhausted(_))
    ));
    let dir_unmapped_target = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![
            PartitionRange {
                id: PartitionId(1),
                table_id: tid,
                start_key: vec![],
                end_key: Some(split1.clone()),
                group_id: groups[1],
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(2),
                table_id: tid,
                start_key: split1,
                end_key: Some(split2.clone()),
                group_id: missing_group,
                epoch: 1,
            },
            PartitionRange {
                id: PartitionId(3),
                table_id: tid,
                start_key: split2,
                end_key: None,
                group_id: groups[1],
                epoch: 1,
            },
        ],
    };
    dir_unmapped_target.validate()?;

    let key_part0 = str_key("a");
    let part0_client = client_for_key(&pool, None, Some(&dir_unmapped_target), tid, &key_part0)?;
    assert_eq!(routed_group(&part0_client, tid, &key_part0), "g1");

    let key_missing = str_key("m");
    assert!(matches!(
        client_for_key(&pool, None, Some(&dir_unmapped_target), tid, &key_missing),
        Err(model::Error::ResourceExhausted(_))
    ));

    // Fixture 2: Single-partition directory placed on g1 (non-primary).
    let dir_single = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![PartitionRange {
            id: PartitionId(1),
            table_id: tid,
            start_key: vec![],
            end_key: None,
            group_id: groups[1],
            epoch: 1,
        }],
    };
    dir_single.validate()?;
    let single_client = client_for_key(&pool, None, Some(&dir_single), tid, &key_missing)?;
    assert_eq!(routed_group(&single_client, tid, &key_missing), "g1");

    // Fixture 3: Empty directory snapshot (no authoritative partition).
    let dir_empty = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions: vec![],
    };
    let default_client = client_for_key(&pool, None, Some(&dir_empty), tid, &key_missing)?;
    assert_eq!(routed_group(&default_client, tid, &key_missing), "g0");

    // Fixture 4: No directory snapshot (dir == None).
    // Path exercised: queries route_key RPC on pool primary (g0) and resolves the returned g1 hint.
    let remote_routed = client_for_key(&pool, None, None, tid, &key_missing)?;
    assert_eq!(routed_group(&remote_routed, tid, &key_missing), "g1");
    Ok(())
}

fn build_ordered_directory(
    tid: TableId,
    partition_count: usize,
    groups: &[ReplicaGroupId],
) -> Result<PartitionDirectorySnapshot> {
    let mut partitions = Vec::with_capacity(partition_count);
    for idx in 0..partition_count {
        let start_key = if idx == 0 {
            vec![]
        } else {
            encode_str_pk(&format!("k{idx:04}"))
        };
        let end_key = if idx + 1 == partition_count {
            None
        } else {
            Some(encode_str_pk(&format!("k{:04}", idx + 1)))
        };
        partitions.push(PartitionRange {
            id: PartitionId((idx + 1) as u64),
            table_id: tid,
            start_key,
            end_key,
            group_id: groups[idx % groups.len()],
            epoch: 1,
        });
    }
    let dir = PartitionDirectorySnapshot {
        table_id: tid,
        epoch: 1,
        partitions,
    };
    dir.validate()?;
    Ok(dir)
}

#[test]
fn client_for_key_routes_4096_partitions_via_binary_search() -> Result<()> {
    let (pool, groups, _handles) = build_pool(vec![
        Arc::new(RoutingStubPort::new("g0")),
        Arc::new(RoutingStubPort::new("g1")),
        Arc::new(RoutingStubPort::new("g2")),
        Arc::new(RoutingStubPort::new("g3")),
    ])?;
    let tid = TableId(662);
    let dir_small = build_ordered_directory(tid, 4, &groups)?;
    let dir_large = build_ordered_directory(tid, MAX_PARTITIONS_PER_TABLE, &groups)?;

    // Verify canonical locate() across all 4,096 valid ordered partitions.
    for idx in 0..MAX_PARTITIONS_PER_TABLE {
        let pk_bytes = encode_str_pk(&format!("k{idx:04}"));
        let located = dir_large.locate(&pk_bytes)?;
        assert_eq!(located.id, PartitionId((idx + 1) as u64));
        assert_eq!(located.group_id, groups[idx % groups.len()]);
    }

    // Verify end-to-end client_for_key routing across first, interior, and final partitions.
    for idx in [0, 1, 2, 511, 1024, 2047, 2048, 3072, 4094, 4095] {
        let key = str_key(&format!("k{idx:04}"));
        let client = client_for_key(&pool, None, Some(&dir_large), tid, &key)?;
        let expected = format!("g{}", idx % groups.len());
        assert_eq!(routed_group(&client, tid, &key), expected, "idx={idx}");
    }

    // Sub-linear complexity regression check directly on production client_for_key across valid
    // ordered directories of size 4 vs 4,096 (MAX_PARTITIONS_PER_TABLE). Looking up the final
    // partition key is worst-case for a linear scan (1,024x more partition comparisons) while
    // binary search via PartitionDirectorySnapshot::locate grows from 2 to 12 comparisons.
    let small_tail = str_key("k0003");
    let large_tail = str_key(&format!("k{:04}", MAX_PARTITIONS_PER_TABLE - 1));
    assert_eq!(
        routed_group(
            &client_for_key(&pool, None, Some(&dir_small), tid, &small_tail)?,
            tid,
            &small_tail,
        ),
        "g3"
    );
    assert_eq!(
        routed_group(
            &client_for_key(&pool, None, Some(&dir_large), tid, &large_tail)?,
            tid,
            &large_tail,
        ),
        "g3"
    );

    const TRIALS: usize = 7;
    const ITERS_PER_TRIAL: usize = 256;
    let mut small_samples = Vec::with_capacity(TRIALS);
    let mut large_samples = Vec::with_capacity(TRIALS);
    for _ in 0..TRIALS {
        let t0 = Instant::now();
        for _ in 0..ITERS_PER_TRIAL {
            let client =
                client_for_key(&pool, None, Some(&dir_small), tid, black_box(&small_tail))?;
            black_box(client);
        }
        small_samples.push(t0.elapsed());

        let t1 = Instant::now();
        for _ in 0..ITERS_PER_TRIAL {
            let client =
                client_for_key(&pool, None, Some(&dir_large), tid, black_box(&large_tail))?;
            black_box(client);
        }
        large_samples.push(t1.elapsed());
    }
    small_samples.sort_unstable();
    large_samples.sort_unstable();
    let small_median: Duration = small_samples[TRIALS / 2];
    let large_median: Duration = large_samples[TRIALS / 2];
    assert!(
        large_median <= small_median.saturating_mul(12),
        "client_for_key tail lookup regressed super-logarithmically: P=4 median={small_median:?}, P={MAX_PARTITIONS_PER_TABLE} median={large_median:?}"
    );
    Ok(())
}

#[test]
fn cursor_round_trips_maximum_json_escaped_keys() -> Result<()> {
    let pk = KeyScalar::String("\0".repeat(MAX_PARTITION_KEY_BYTES));
    let sk = KeyScalar::String("\0".repeat(MAX_SORT_KEY_BYTES));
    for sk in [None, Some(sk)] {
        let key = TableKey { pk: pk.clone(), sk };
        key.validate()?;
        let cursor = encode_cursor(&key)?;
        if key.sk.is_some() {
            assert_eq!(cursor.len(), MAX_ENCODED_CURSOR_LEN);
        }
        assert_eq!(decode_cursor(&cursor)?, key);
    }
    Ok(())
}

#[test]
fn cursor_round_trips_maximum_binary_keys() -> Result<()> {
    let key = TableKey {
        pk: KeyScalar::Binary(vec![u8::MAX; MAX_PARTITION_KEY_BYTES]),
        sk: Some(KeyScalar::Binary(vec![u8::MAX; MAX_SORT_KEY_BYTES])),
    };
    key.validate()?;
    assert_eq!(decode_cursor(&encode_cursor(&key)?)?, key);
    Ok(())
}

#[test]
fn cursor_preserves_existing_wire_format() -> Result<()> {
    let cursor = "eyJwayI6eyJTdHJpbmciOiJsZWdhY3kifSwic2siOnsiTnVtYmVyIjoiNDIifX0";
    let key = TableKey {
        pk: KeyScalar::String("legacy".into()),
        sk: Some(KeyScalar::Number("42".into())),
    };
    assert_eq!(decode_cursor(cursor)?, key);
    assert_eq!(encode_cursor(&key)?, cursor);
    Ok(())
}

#[test]
fn cursor_rejects_oversized_encodings() {
    let oversized_key = TableKey {
        pk: KeyScalar::String("\0".repeat(MAX_PARTITION_KEY_BYTES + 1)),
        sk: Some(KeyScalar::String("\0".repeat(MAX_SORT_KEY_BYTES))),
    };
    assert!(encode_cursor(&oversized_key).is_err());
    assert!(matches!(
        decode_cursor(&"A".repeat(MAX_ENCODED_CURSOR_LEN + 1)),
        Err(Error::InvalidArgument(msg)) if msg.as_ref() == "cursor exceeds max length"
    ));
}
