#![cfg(feature = "table")]
use contracts::table::{
    MAX_TRANSACT_WRITE_ITEMS, PartitionId, TableId, TransactId, codec::*, decision::*,
};
use model::{ChunkId, Error, Result};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    hint::black_box,
};

thread_local! { static BYTES: Cell<Option<usize>> = const { Cell::new(None) }; }
struct Count;
#[global_allocator]
static ALLOC: Count = Count;
// SAFETY: this isolated test allocator forwards every allocation to System unchanged.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _ = BYTES.try_with(|b| b.set(b.get().map(|n| n + layout.size())));
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}
fn measured<T>(f: impl FnOnce() -> T) -> (T, usize) {
    BYTES.set(Some(0));
    let value = black_box(f());
    (value, BYTES.take().unwrap_or(usize::MAX))
}

#[test]
fn logical_order_and_bucket_match_owned_keys_without_allocating() {
    let ids = [(0, 0), (0, 255), (128, 1), (255, 255), (255, 0)].map(|(s, t)| DecisionId {
        authority: None,
        scope: [s; 32],
        transaction: TransactId([t; 16]),
    });
    for a in ids {
        for b in ids {
            let expected = (ChunkId::from_bytes(&a.key()).0[0], a.key().cmp(&b.key()));
            assert_eq!(
                measured(|| (
                    black_box(a).bucket(),
                    black_box(&a).logical_key().cmp(&b.logical_key())
                )),
                (expected, 0)
            );
        }
    }
}

fn decided(n: usize) -> DecisionRecord {
    let reservation = Reservation {
        commit_before_ms: None,
        id: DecisionId::table(TransactId([1; 16])),
        digest: [2; 32],
        attempt: 1,
        groups: vec![],
        participants: (1..=n)
            .map(|i| Participant {
                table: TableId(1),
                partition: PartitionId(i as u64),
                action: TransactId([i as u8; 16]),
            })
            .collect(),
    };
    let mut r = DecisionRecord::reserved(reservation, 42);
    r.decision = Some(Outcome::Commit);
    r.revision = 2;
    r
}

#[test]
fn record_invariants_hold_on_both_sides() -> Result<()> {
    let mut r = decided(2);
    let p = r.reservation.participants.clone();
    let foreign = decided(3).reservation.participants[2];
    for invalid in [
        vec![foreign],
        vec![p[1], p[0]],
        vec![p[0]; 2],
        vec![p[0]; 101],
    ] {
        r.acknowledged = invalid;
        r.revision = 2 + r.acknowledged.len() as u64;
        assert!(r.encode().is_err());
        assert!(
            encode_rpc_response(&TableRpcResponse::Decision(DecisionReply::Expired(
                r.clone()
            )))
            .is_err()
        );
    }
    let mut r = decided(2);
    let mut raw = r.encode()?;
    let n = raw.len();
    raw[n - 14..n - 6].fill(0);
    assert!(matches!(
        DecisionRecord::decode(&raw),
        Err(Error::Corruption(_))
    ));
    r.revision = 0;
    assert!(r.encode().is_err());
    r.revision = 2;
    r.deadline_ms = 0;
    assert!(r.encode().is_err());
    Ok(())
}

#[test]
fn maximum_frames_round_trip_and_overflow_stops_before_growth() -> Result<()> {
    let mut r = decided(MAX_TRANSACT_WRITE_ITEMS);
    let participants = r.reservation.participants.clone();
    let request = |votes| {
        TableRpcRequest::Decision(DecisionRequest::Decide {
            reservation: r.reservation.clone(),
            revision: 1,
            outcome: Outcome::Commit,
            votes,
        })
    };
    let req = request(participants.clone());
    let mut wire = encode_rpc_request(&req)?;
    assert_eq!(decode_rpc_request(&wire)?, req);
    let count = wire.len() - participants.len() * 32 - 4;
    wire[count..count + 4].copy_from_slice(&101u32.to_be_bytes());
    assert!(matches!(
        decode_rpc_request(&wire),
        Err(Error::Corruption(_))
    ));
    let oversized = request(vec![participants[0]; 101]);
    let (err, bytes) = measured(|| encode_rpc_request(&oversized));
    assert!(err.is_err() && bytes <= 256);
    for p in participants {
        r.record_ack(p, 89)?;
    }
    let page = |n| {
        TableRpcResponse::Decision(DecisionReply::Page {
            records: vec![r.clone(); n],
            next: None,
        })
    };
    let max = page(MAX_DECISION_PAGE);
    let mut wire = encode_rpc_response(&max)?;
    assert_eq!(decode_rpc_response(&wire)?, max);
    let count =
        wire.len() - 1 - MAX_DECISION_PAGE * (r.encode()?.len() - TABLE_WIRE_MAGIC.len() - 1) - 4;
    wire[count..count + 4].copy_from_slice(&65u32.to_be_bytes());
    assert!(matches!(
        decode_rpc_response(&wire),
        Err(Error::Corruption(_))
    ));
    let oversized = page(MAX_DECISION_PAGE + 1);
    let (err, bytes) = measured(|| encode_rpc_response(&oversized));
    assert!(err.is_err() && bytes <= 256);
    Ok(())
}

#[test]
fn acknowledgment_cas_reloads_winner_and_preserves_exact_preimage() -> Result<()> {
    for n in [1, 100] {
        let mut r = decided(n);
        let mut stored = r.encode()?;
        let mut stale = DecisionEvidence::decode(stored.clone())?;
        let mut old_bytes = 0;
        let mut written = 0;
        for p in r.reservation.participants.clone().into_iter().rev() {
            let mut evidence = DecisionEvidence::decode(stored.clone())?;
            let prior_len = stored.len();
            let old = evidence.acknowledge(p, 100)?.unwrap();
            assert_eq!(old, stored);
            r.record_ack(p, 100)?;
            stored = evidence.into_parts().1;
            assert_eq!(stored, r.encode()?);
            old_bytes += prior_len + stored.len();
            written += stored.len();
        }
        let p = r.reservation.participants[0];
        assert_ne!(stale.acknowledge(p, 100)?.unwrap(), stored);
        let mut replay = DecisionEvidence::decode(stored.clone())?;
        assert!(replay.acknowledge(p, 200)?.is_none());
        assert!(
            replay
                .acknowledge(decided(101).reservation.participants[100], 200)
                .is_err()
        );
        assert_eq!(replay.into_parts(), (r, stored));
        assert!(written < old_bytes);
        println!(
            "{n} participants: {old_bytes} full encoding bytes before, {written} replacement bytes after"
        );
    }
    Ok(())
}

#[test]
fn competing_acknowledgments_retry_from_durable_winner() -> Result<()> {
    let initial = decided(3);
    let p = &initial.reservation.participants;
    let mut stored = initial.encode()?;
    let mut retries = 0;
    let mut first = DecisionEvidence::decode(stored.clone())?;
    let mut other = DecisionEvidence::decode(stored.clone())?;
    assert_eq!(first.acknowledge(p[2], 1)?, Some(stored.clone()));
    stored = first.into_parts().1;
    loop {
        let expected = other.acknowledge(p[0], 2)?.unwrap();
        if expected == stored {
            stored = other.into_parts().1;
            break;
        }
        retries += 1;
        assert_eq!(retries, 1);
        other = DecisionEvidence::decode(stored.clone())?;
    }
    let mut reopened = DecisionEvidence::decode(stored.clone())?;
    assert_eq!(retries, 1);
    assert_eq!(reopened.record().acknowledged, [p[0], p[2]]);
    assert_eq!(reopened.acknowledge(p[1], 3)?, Some(stored));
    assert!(reopened.record().settled());
    assert_eq!(reopened.record().deadline_ms, 3 + TX_TOKEN_TTL_MS);
    assert_eq!(reopened.record().encode()?, reopened.into_parts().1);
    Ok(())
}

#[test]
fn decision_codec_handles_fork_and_deadline_combinations_and_rejects_obsolete_or_invalid_controls()
-> Result<()> {
    use contracts::{
        replication::{AuthorityTerm, ReplicaGroupId},
        table::{PartitionDirectorySnapshot, PartitionRange},
    };

    let authority = DecisionAuthority {
        group: ReplicaGroupId([7; 16]),
        term: AuthorityTerm(3),
    };
    let placement = BranchPlacement {
        participant: authority,
        shard: 1,
        epoch: 2,
        revision: 4,
    };
    let fork_binding = TableForkBinding {
        created_ms: 1_700_000_000_000,
        schema: 9,
        directory: PartitionDirectorySnapshot {
            table_id: TableId(5),
            epoch: 2,
            partitions: vec![
                PartitionRange {
                    id: PartitionId(1),
                    table_id: TableId(5),
                    start_key: Vec::new(),
                    end_key: Some(vec![0x80]),
                    group_id: ReplicaGroupId([7; 16]),
                    epoch: 2,
                },
                PartitionRange {
                    id: PartitionId(2),
                    table_id: TableId(5),
                    start_key: vec![0x80],
                    end_key: None,
                    group_id: ReplicaGroupId([8; 16]),
                    epoch: 2,
                },
            ],
        },
    };
    let plain_branch = BranchReservation {
        branch: "feature-a".into(),
        revision: 1,
        incarnation: 1,
        operation: [3; 16],
        placement,
        fork: None,
        phase: BranchPhase::Creating,
    };
    let forked_branch = BranchReservation {
        fork: Some(Box::new(fork_binding)),
        ..plain_branch.clone()
    };

    for branch in [&plain_branch, &forked_branch] {
        let encoded = branch.encode()?;
        assert_eq!(BranchReservation::decode(&encoded)?, *branch);
        // Header is 6-byte magic + 1-byte FrameKind::Decision + 1-byte version (=3).
        let version_idx = TABLE_WIRE_MAGIC.len() + 1;
        assert_eq!(encoded[version_idx], 3);
        for bad_version in [0u8, 1, 2, 4, 255] {
            let mut mutated = encoded.clone();
            mutated[version_idx] = bad_version;
            assert!(matches!(
                BranchReservation::decode(&mutated),
                Err(Error::Corruption(_))
            ));
        }
        // Round-trip through DecisionRequest / DecisionReply as well.
        let mut live = branch.clone();
        live.revision = 2;
        live.phase = BranchPhase::Live;
        let req = TableRpcRequest::Decision(DecisionRequest::Branch {
            authority: Some(authority),
            request: Box::new(BranchDecision::CompareExchange {
                expected: Some(Box::new(branch.clone())),
                next: live,
            }),
        });
        assert_eq!(decode_rpc_request(&encode_rpc_request(&req)?)?, req);
        let reply = TableRpcResponse::Decision(DecisionReply::Branch(Some(branch.clone())));
        assert_eq!(decode_rpc_response(&encode_rpc_response(&reply)?)?, reply);
    }

    // Invalid option control byte on BranchReservation.fork (last byte of plain_branch is 0x00).
    let plain_encoded = plain_branch.encode()?;
    assert_eq!(*plain_encoded.last().unwrap(), 0);
    for bad_opt in [2u8, 0xff] {
        let mut mutated = plain_encoded.clone();
        *mutated.last_mut().unwrap() = bad_opt;
        assert!(matches!(
            BranchReservation::decode(&mutated),
            Err(Error::Corruption(_))
        ));
    }
    // Obsolete v1 wire encoding (version=1, no trailing opt byte) is rejected.
    let mut obsolete_v1 = plain_encoded[..plain_encoded.len() - 1].to_vec();
    obsolete_v1[TABLE_WIRE_MAGIC.len() + 1] = 1;
    assert!(matches!(
        BranchReservation::decode(&obsolete_v1),
        Err(Error::Corruption(_))
    ));
    // Obsolete v2 wire encoding (version=2, inline fork without opt byte) is rejected.
    let forked_encoded = forked_branch.encode()?;
    let fork_opt_idx = plain_encoded.len() - 1;
    assert_eq!(forked_encoded[fork_opt_idx], 1);
    let mut obsolete_v2 = forked_encoded.clone();
    obsolete_v2[TABLE_WIRE_MAGIC.len() + 1] = 2;
    obsolete_v2.remove(fork_opt_idx);
    assert!(matches!(
        BranchReservation::decode(&obsolete_v2),
        Err(Error::Corruption(_))
    ));

    // All commit_before_ms combinations + zero-attempt / obsolete / invalid wire controls.
    let attempt_offset = TABLE_WIRE_MAGIC.len() + 1 + DecisionId::ENCODED_LEN + 32;
    let opt_offset = attempt_offset + 8;
    for deadline in [
        None,
        Some(0u64),
        Some(1),
        Some(1_700_000_000_000),
        Some(u64::MAX),
    ] {
        let mut rec = decided(2);
        rec.reservation.commit_before_ms = deadline;
        let encoded = rec.encode()?;
        assert_eq!(DecisionRecord::decode(&encoded)?, rec);
        let evidence = DecisionEvidence::decode(encoded.clone())?;
        assert_eq!(evidence.record(), &rec);

        let req = TableRpcRequest::Decision(DecisionRequest::Reserve(rec.reservation.clone()));
        assert_eq!(decode_rpc_request(&encode_rpc_request(&req)?)?, req);

        // Zero attempt must fail on encode and decode.
        let mut zero_attempt = rec.clone();
        zero_attempt.reservation.attempt = 0;
        assert!(zero_attempt.encode().is_err());
        let mut zero_attempt_wire = encoded.clone();
        zero_attempt_wire[attempt_offset..attempt_offset + 8].copy_from_slice(&0u64.to_be_bytes());
        assert!(matches!(
            DecisionRecord::decode(&zero_attempt_wire),
            Err(Error::Corruption(_))
        ));

        // Invalid opt control byte for commit_before_ms must fail.
        for bad_opt in [2u8, 0xff] {
            let mut bad_wire = encoded.clone();
            bad_wire[opt_offset] = bad_opt;
            assert!(matches!(
                DecisionRecord::decode(&bad_wire),
                Err(Error::Corruption(_))
            ));
        }
    }

    // Obsolete encoding without commit_before_ms (missing opt byte after attempt) is rejected.
    let no_deadline_wire = decided(2).encode()?;
    assert_eq!(no_deadline_wire[opt_offset], 0);
    let mut obsolete_no_deadline = no_deadline_wire.clone();
    obsolete_no_deadline.remove(opt_offset);
    assert!(matches!(
        DecisionRecord::decode(&obsolete_no_deadline),
        Err(Error::Corruption(_))
    ));

    // Obsolete zero-attempt deadline marker (u64(0) || u64(before) || u64(attempt)) is rejected.
    let mut with_deadline = decided(2);
    with_deadline.reservation.commit_before_ms = Some(99_999);
    let current_wire = with_deadline.encode()?;
    let mut obsolete_zero_marker = Vec::with_capacity(current_wire.len() + 7);
    obsolete_zero_marker.extend_from_slice(&current_wire[..attempt_offset]);
    obsolete_zero_marker.extend_from_slice(&0u64.to_be_bytes());
    obsolete_zero_marker.extend_from_slice(&99_999u64.to_be_bytes());
    obsolete_zero_marker.extend_from_slice(&1u64.to_be_bytes());
    obsolete_zero_marker.extend_from_slice(&current_wire[opt_offset + 1 + 8..]);
    assert!(matches!(
        DecisionRecord::decode(&obsolete_zero_marker),
        Err(Error::Corruption(_))
    ));

    Ok(())
}

#[test]
fn bounded_binary_payload_regressions() -> Result<()> {
    use contracts::{
        replication::{AuthorityTerm, ReplicaGroupId},
        table::{
            AttributeValue, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, ConditionExpr, Item,
            MAX_ATTRIBUTE_DEPTH, PutItemReq, ReturnValues, TableId, TableRpcRequest,
            TransactWriteAction, TransactWriteReq,
            decision::{BranchDecision, InventoryHold},
            decode_attribute_value, encode_attribute_value,
        },
    };
    use std::{collections::BTreeMap, sync::Arc};

    let tid = TableId(7);

    // 1) AttributeValue::Bs elements > MAX_COLLECTION_LEN (16,384) roundtrip as raw bytes.
    let bs_val = AttributeValue::Bs(vec![vec![0xAB; 20_000], vec![0xCD; 25_000]]);
    let bs_req = TableRpcRequest::PutItem(PutItemReq {
        table_id: tid,
        item: Item::from([
            ("pk".into(), AttributeValue::S("k".into())),
            ("bs".into(), bs_val.clone()),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    });
    let bs_wire = encode_rpc_request(&bs_req)?;
    assert_eq!(decode_rpc_request(&bs_wire)?, bs_req);
    assert_eq!(
        serde_json::from_slice::<AttributeValue>(&serde_json::to_vec(&bs_val).unwrap()).unwrap(),
        bs_val
    );

    // 2) Duplicate map keys fail closed with Corruption across Item, AttributeValue::M,
    //    expr_attr_names, and expr_attr_values.
    let mutate_dup = |req: &TableRpcRequest, from: &[u8], to: &[u8]| -> Vec<u8> {
        let mut wire = encode_rpc_request(req).unwrap();
        let pos = wire
            .windows(from.len())
            .position(|w| w == from)
            .expect("marker key present on wire");
        wire[pos..pos + to.len()].copy_from_slice(to);
        wire
    };
    let dup_item = TableRpcRequest::PutItem(PutItemReq {
        table_id: tid,
        item: Item::from([
            ("k1".into(), AttributeValue::S("a".into())),
            ("k2".into(), AttributeValue::S("b".into())),
        ]),
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(matches!(
        decode_rpc_request(&mutate_dup(&dup_item, b"k2", b"k1")),
        Err(Error::Corruption(_))
    ));
    let dup_nested_m = TableRpcRequest::PutItem(PutItemReq {
        table_id: tid,
        item: Item::from([(
            "m".into(),
            AttributeValue::M(BTreeMap::from([
                ("n1".into(), AttributeValue::Bool(true)),
                ("n2".into(), AttributeValue::Bool(false)),
            ])),
        )]),
        condition: None,
        return_values: ReturnValues::None,
    });
    assert!(matches!(
        decode_rpc_request(&mutate_dup(&dup_nested_m, b"n2", b"n1")),
        Err(Error::Corruption(_))
    ));
    let dup_expr = TableRpcRequest::PutItem(PutItemReq {
        table_id: tid,
        item: Item::from([("pk".into(), AttributeValue::S("x".into()))]),
        condition: Some(ConditionExpr {
            expression: "#a = :a".into(),
            expr_attr_names: BTreeMap::from([("#a".into(), "x".into()), ("#b".into(), "y".into())]),
            expr_attr_values: BTreeMap::from([
                (":a".into(), AttributeValue::S("1".into())),
                (":b".into(), AttributeValue::S("2".into())),
            ]),
        }),
        return_values: ReturnValues::None,
    });
    assert!(matches!(
        decode_rpc_request(&mutate_dup(&dup_expr, b"#b", b"#a")),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        decode_rpc_request(&mutate_dup(&dup_expr, b":b", b":a")),
        Err(Error::Corruption(_))
    ));

    // 3) Depth accounting: depth 32 passes (including inside PutItem/BatchWrite/TransactWrite),
    //    depth 33 fails.
    let nested_list = |levels: usize| -> AttributeValue {
        let mut v = AttributeValue::Null;
        for _ in 1..levels {
            v = AttributeValue::L(vec![v]);
        }
        v
    };
    let depth_32 = nested_list(MAX_ATTRIBUTE_DEPTH);
    assert_eq!(
        decode_attribute_value(&encode_attribute_value(&depth_32)?)?,
        depth_32
    );
    let depth_33 = AttributeValue::L(vec![depth_32.clone()]);
    assert!(encode_attribute_value(&depth_33).is_err());

    let deep_item = Item::from([("d".into(), depth_32.clone())]);
    for req in [
        TableRpcRequest::PutItem(PutItemReq {
            table_id: tid,
            item: deep_item.clone(),
            condition: None,
            return_values: ReturnValues::None,
        }),
        TableRpcRequest::BatchWrite(BatchWriteReq {
            tables: vec![BatchWriteTableOps {
                table_id: tid,
                ops: vec![BatchWriteOp::Put(deep_item.clone())],
            }],
        }),
        TableRpcRequest::TransactWrite(TransactWriteReq {
            client_request_token: None,
            items: vec![Arc::new(TransactWriteAction::Put {
                table_id: tid,
                item: deep_item.clone(),
                condition: None,
            })],
        }),
    ] {
        assert_eq!(decode_rpc_request(&encode_rpc_request(&req)?)?, req);
    }
    // Hand-wrap depth 32 into depth 33 on the wire for decode_attribute_value and PutItemReq.
    let mut deep_attr_wire = encode_attribute_value(&depth_32)?;
    let mut over_attr_wire = deep_attr_wire[..TABLE_WIRE_MAGIC.len() + 1].to_vec();
    over_attr_wire.push(5); // AttributeValue::L
    over_attr_wire.extend_from_slice(&1u32.to_be_bytes());
    over_attr_wire.extend_from_slice(&deep_attr_wire[TABLE_WIRE_MAGIC.len() + 1..]);
    assert!(decode_attribute_value(&over_attr_wire).is_err());

    // Inject one extra AttributeValue::L wrapper inside a PutItemReq wire frame.
    let put_32 = TableRpcRequest::PutItem(PutItemReq {
        table_id: tid,
        item: Item::from([("pk".into(), depth_32)]),
        condition: None,
        return_values: ReturnValues::None,
    });
    deep_attr_wire = encode_rpc_request(&put_32)?;
    let pk_pos = deep_attr_wire
        .windows(2)
        .position(|w| w == b"pk")
        .expect("pk marker");
    let attr_start = pk_pos + 2;
    let mut put_33_wire = deep_attr_wire[..attr_start].to_vec();
    put_33_wire.push(5); // extra AttributeValue::L
    put_33_wire.extend_from_slice(&1u32.to_be_bytes());
    put_33_wire.extend_from_slice(&deep_attr_wire[attr_start..]);
    assert!(decode_rpc_request(&put_33_wire).is_err());

    // 4) DecisionId and BranchDecision preserve human-readable JSON representation.
    let id = DecisionId::table(TransactId([0x42; 16]));
    let id_json = serde_json::to_value(id).unwrap();
    let id_obj = id_json
        .as_object()
        .expect("DecisionId JSON must be an object");
    assert!(id_obj.contains_key("authority"));
    assert!(id_obj.contains_key("scope"));
    assert!(id_obj.contains_key("transaction"));
    assert_eq!(serde_json::from_value::<DecisionId>(id_json).unwrap(), id);

    let branch = BranchReservation {
        branch: "feature/json-check".into(),
        revision: 1,
        incarnation: 1,
        operation: [0x11; 16],
        placement: BranchPlacement {
            participant: DecisionAuthority {
                group: ReplicaGroupId([0x22; 16]),
                term: AuthorityTerm(3),
            },
            shard: 1,
            epoch: 2,
            revision: 3,
        },
        phase: BranchPhase::Live,
        fork: None,
    };
    let probe = BranchDecision::Probe {
        hold: Box::new(InventoryHold::Branch(branch)),
        epoch: 4,
        revision: 5,
    };
    let probe_json = serde_json::to_value(&probe).unwrap();
    assert!(
        probe_json.get("Probe").is_some(),
        "BranchDecision::Probe JSON must preserve canonical variant name: {probe_json}"
    );
    assert_eq!(
        serde_json::from_value::<BranchDecision>(probe_json).unwrap(),
        probe
    );

    Ok(())
}

#[test]
fn schema_ownership_dlq_prealloc_and_skip_field_contracts() -> Result<()> {
    use contracts::{
        Ulid,
        auto_rag::{
            AutoRagDlqEntry, AutoRagEventKind, AutoRagObjectEvent, AutoRagPolicy, AutoRagStats,
            BucketAutoIndexJobRecord, GenerationRetirement, MAX_AUTO_RAG_OBJECT_BYTES,
            MAX_AUTO_RAG_SOURCE_CHUNKS, PendingGeneration, PolicyBinding, PolicyOwner,
            RetiringGeneration, SourceOwner,
            codec::{
                AUTO_RAG_DLQ_RECORD_MAGIC, decode_bucket_job, decode_dlq_record, decode_policy,
                decode_stats, encode_bucket_job, encode_policy, encode_stats,
            },
        },
        binary_serde::{LenWidth, WireConfig, decode_exact, encode_into},
        table::{
            AttributeType, DistanceMetric, KeyAttribute, KeySchema, PlatformService,
            ProvisionedThroughput, QuantizationKind, StreamGeneration, StreamSpecification,
            StreamViewType, TableId, TableOwnership, TableRpcRequest, TableSchema,
            TableSchemaUpdate, VectorIndexSpec, decode_rpc_request, decode_table_schema,
            encode_rpc_request, encode_table_schema,
        },
    };
    use model::binary::{Endian, seal_versioned_frame};
    use serde::{Deserialize, Serialize};

    // 1) TableOwnership tag, required namespace, 63-byte cap, two-way validation,
    //    DistanceMetric tags, PlatformService tags, and TableSchemaUpdate round-trip.
    let ns_63 = "a".repeat(63);
    let schema = TableSchema {
        id: TableId(42),
        name: "user-vectors".into(),
        ownership: TableOwnership::user(ns_63.clone()),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![VectorIndexSpec {
            name: "vec_idx".into(),
            vector_attr: "emb".into(),
            dimension: 8,
            metric: DistanceMetric::L2,
            quantization: QuantizationKind::Float32,
            nlist: 4,
        }],
        sparse_indexes: vec![],
        payload_indexes: vec![],
        multi_vector_indexes: vec![],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 9,
        schema_version: 2,
        stream_specification: Some(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::NewImage),
            label_ms: 1_700_000_000_001,
        }),
    };
    let wire = encode_table_schema(&schema)?;
    assert_eq!(decode_table_schema(&wire)?, schema);
    assert_eq!(
        serde_json::from_slice::<TableOwnership>(&serde_json::to_vec(&schema.ownership).unwrap())
            .unwrap(),
        schema.ownership
    );
    assert_eq!(
        serde_json::to_string(&DistanceMetric::L2).unwrap(),
        "\"L2\""
    );
    assert_eq!(
        serde_json::to_string(&PlatformService::System).unwrap(),
        "\"system\""
    );

    // Invalid / >63-byte namespace rejected on encode.
    let mut bad_schema = schema.clone();
    bad_schema.ownership = TableOwnership::user("a".repeat(64));
    assert!(encode_table_schema(&bad_schema).is_err());

    // Forged >63-byte namespace length (64 bytes and u32::MAX) rejected on decode before alloc.
    let ns_pos = wire
        .windows(ns_63.len())
        .position(|w| w == ns_63.as_bytes())
        .expect("namespace bytes in schema frame");
    let mut forged_64 = wire[..ns_pos - 4].to_vec();
    forged_64.extend_from_slice(&64u32.to_be_bytes());
    forged_64.extend_from_slice(&[b'a'; 64]);
    forged_64.extend_from_slice(&wire[ns_pos + 63..]);
    let err_64 = decode_table_schema(&forged_64).unwrap_err();
    assert!(
        matches!(err_64, Error::Corruption(_)) && err_64.to_string().contains("exceeds bound 63"),
        "64-byte namespace must be rejected before allocation by 63-byte cap: {err_64}"
    );
    let mut forged_huge = wire.clone();
    forged_huge[ns_pos - 4..ns_pos].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(
        decode_table_schema(&forged_huge),
        Err(Error::Corruption(_))
    ));
    let mut forged_invalid_chars = wire.clone();
    forged_invalid_chars[ns_pos] = b'A';
    assert!(decode_table_schema(&forged_invalid_chars).is_err());

    // PlatformService::System (out-of-order tag 12) and TableSchemaUpdate round-trip.
    let plat = TableSchema {
        id: TableId(43),
        name: "_gamja.system.meta".into(),
        ownership: TableOwnership::PlatformManaged {
            service: PlatformService::System,
        },
        vector_indexes: vec![],
        stream_specification: None,
        schema_version: 0,
        ..schema.clone()
    };
    assert_eq!(decode_table_schema(&encode_table_schema(&plat)?)?, plat);
    let upd_req = TableRpcRequest::UpdateTableSchema {
        table_id: TableId(42),
        expected_schema_version: 2,
        update: TableSchemaUpdate::SetStreamSpecification(StreamSpecification {
            enabled: true,
            view_type: Some(StreamViewType::KeysOnly),
            label_ms: 1_700_000_000_002,
        }),
    };
    assert_eq!(decode_rpc_request(&encode_rpc_request(&upd_req)?)?, upd_req);

    // 2) DLQ decode_dlq_record enforces chunk count and chunk byte bounds before allocation.
    let cfg = WireConfig {
        endian: Endian::Big,
        str_len: LenWidth::U16,
        seq_len: LenWidth::U32,
        max_str_bytes: 64 * 1024,
        max_bytes: MAX_AUTO_RAG_OBJECT_BYTES as usize,
        max_seq_len: MAX_AUTO_RAG_SOURCE_CHUNKS,
        max_depth: 16,
        reject_non_finite_floats: false,
        label: "test",
    };
    let dlq_entry = AutoRagDlqEntry {
        entry_id: "e1".into(),
        policy_id: "p1".into(),
        event_type: "put".into(),
        bucket: "b".into(),
        object_key: "k".into(),
        retry_count: 1,
        error: "err".into(),
        failed_at_ms: 1,
    };
    let dlq_event_prefix = AutoRagObjectEvent {
        event_id: "ev1".into(),
        kind: AutoRagEventKind::Put,
        bucket: "b".into(),
        object_key: "k".into(),
        etag: None,
        content_type: None,
        timestamp_ms: 1,
        payload: None,
        source_chunks: None,
    };
    let mut base_payload = Vec::new();
    encode_into(&mut base_payload, &(&dlq_entry, &dlq_event_prefix), cfg)?;
    // Replace trailing source_chunks None (0u8) with Some (1u8) + oversized chunk count.
    assert_eq!(base_payload.pop(), Some(0));
    let seal_dlq = |tail: &[u8]| -> Vec<u8> {
        let mut body = base_payload.clone();
        body.push(1);
        body.extend_from_slice(tail);
        seal_versioned_frame(AUTO_RAG_DLQ_RECORD_MAGIC, 1, Endian::Big, body.len(), |w| {
            w.write_bytes(&body);
            Ok(())
        })
        .unwrap()
    };
    let over_count = seal_dlq(&((MAX_AUTO_RAG_SOURCE_CHUNKS as u32) + 1).to_be_bytes());
    assert!(matches!(
        decode_dlq_record(&over_count),
        Err(Error::Corruption(_))
    ));
    let mut over_chunk_bytes = Vec::new();
    over_chunk_bytes.extend_from_slice(&1u32.to_be_bytes());
    over_chunk_bytes.extend_from_slice(&((MAX_AUTO_RAG_OBJECT_BYTES as u32) + 1).to_be_bytes());
    let over_chunk = seal_dlq(&over_chunk_bytes);
    assert!(matches!(
        decode_dlq_record(&over_chunk),
        Err(Error::Corruption(_))
    ));

    // Bounded aggregate byte check stops before reading/allocating subsequent chunks.
    struct SmallBounded;
    impl<'de> Deserialize<'de> for SmallBounded {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            contracts::binary_serde::vec_raw_bytes::deserialize_bounded(d, 2, 16).map(|_| Self)
        }
    }
    let mut over_agg = Vec::new();
    over_agg.extend_from_slice(&2u32.to_be_bytes());
    over_agg.extend_from_slice(&8u32.to_be_bytes());
    over_agg.extend_from_slice(&[1u8; 8]);
    over_agg.extend_from_slice(&9u32.to_be_bytes());
    over_agg.extend_from_slice(&[2u8; 9]);
    assert!(matches!(
        decode_exact::<SmallBounded>(over_agg.as_slice(), cfg),
        Err(Error::Corruption(_))
    ));
    let mut over_items = Vec::new();
    over_items.extend_from_slice(&3u32.to_be_bytes());
    over_items.extend_from_slice(&[0u8; 12]);
    assert!(matches!(
        decode_exact::<SmallBounded>(over_items.as_slice(), cfg),
        Err(Error::Corruption(_))
    ));

    // 3) Positional Option fields using skip_none_in_human_readable emit the 0u8 None tag on
    //    binary wire while omitting None in JSON; BinarySerializer::skip_field rejects any other
    //    skip_serializing_if universally.
    let stream_gen = StreamGeneration {
        label_ms: 1000,
        view_type: StreamViewType::NewImage,
        enabled: true,
        activation_seq: 1,
        closure_seq: None,
    };
    let mut gen_buf = Vec::new();
    encode_into(&mut gen_buf, &stream_gen, cfg)?;
    assert_eq!(gen_buf.last(), Some(&0u8));
    assert_eq!(
        decode_exact::<StreamGeneration>(gen_buf.as_slice(), cfg)?,
        stream_gen
    );
    let gen_json = serde_json::to_value(&stream_gen).unwrap();
    assert!(
        gen_json.get("closure_seq").is_none(),
        "JSON must omit None closure_seq: {gen_json}"
    );

    let stats_none = AutoRagStats {
        policy_id: "pol-1".into(),
        indexed_objects: 10,
        indexed_chunks: 40,
        skipped_unchanged_chunks: 3,
        deleted_objects: 1,
        failed_events: 0,
        dlq_count: 0,
        last_sync_ms: 1_700_000_000_000,
        last_error: None,
    };
    let stats_none_wire = encode_stats(&stats_none)?;
    assert_eq!(decode_stats(&stats_none_wire)?, stats_none);
    // Sealed frame ends with 1-byte None tag (0u8) before the 32-byte BLAKE3 seal.
    assert_eq!(stats_none_wire[stats_none_wire.len() - 33], 0);
    let stats_none_json = serde_json::to_value(&stats_none).unwrap();
    assert!(
        stats_none_json.get("last_error").is_none(),
        "JSON must omit None last_error: {stats_none_json}"
    );

    let stats_some = AutoRagStats {
        last_error: Some("boom".into()),
        ..stats_none
    };
    let stats_some_wire = encode_stats(&stats_some)?;
    assert_eq!(decode_stats(&stats_some_wire)?, stats_some);
    // Sealed frame ends with Some tag (1u8) + u32 BE len (4) + "boom" before the 32-byte seal.
    let some_tail = &stats_some_wire[stats_some_wire.len() - 32 - 9..stats_some_wire.len() - 32];
    assert_eq!(some_tail, &[1, 0, 0, 0, 4, b'b', b'o', b'o', b'm']);
    let stats_some_json = serde_json::to_value(&stats_some).unwrap();
    assert_eq!(stats_some_json["last_error"], "boom");

    #[derive(Serialize)]
    struct NonOptionSkip {
        #[serde(skip_serializing_if = "Vec::is_empty")]
        items: Vec<u8>,
    }
    let mut bad_buf = Vec::new();
    assert!(matches!(
        encode_into(&mut bad_buf, &NonOptionSkip { items: vec![] }, cfg),
        Err(Error::InvalidArgument(_))
    ));

    #[derive(Serialize)]
    struct UnregisteredOptionSkip {
        #[serde(skip_serializing_if = "Option::is_none")]
        opt: Option<u64>,
    }
    bad_buf.clear();
    assert!(matches!(
        encode_into(&mut bad_buf, &UnregisteredOptionSkip { opt: None }, cfg),
        Err(Error::InvalidArgument(_))
    ));

    // 4) Named-field JobHead and PolicyWire preserve exact binary wire layout and round-trip.
    let job = BucketAutoIndexJobRecord {
        bucket: "docs".into(),
        policy_id: "pol-1".into(),
        target_table: "rag_tbl".into(),
        active_generation: 2,
        active_table_id: TableId(11),
        owned: true,
        activated_at: 1_700_000_000_010,
        active_provider_fingerprint: "fp-a".into(),
        backfill_cursor_after_key: Some("k/1".into()),
        backfill_done: false,
        backfill_indexed: 5,
        backfill_pending: 2,
        backfill_failed: 1,
        pending_generation: Some(PendingGeneration {
            generation: 3,
            table_id: TableId(12),
            provider_fingerprint: "fp-b".into(),
            cursor_after_key: Some("k/2".into()),
            indexed: 1,
            pending: 4,
            failed: 0,
        }),
        retiring_generations: vec![RetiringGeneration {
            generation: 1,
            table_id: TableId(10),
            activated_at: Some(1_700_000_000_000),
            state: GenerationRetirement::Retiring,
            owned: true,
            swapped_at_ms: 1_700_000_000_005,
            drain_until_ms: 1_700_000_060_005,
        }],
        last_reconciled_ms: Some(1_700_000_000_020),
        updated_at_ms: 1_700_000_000_030,
    };
    let job_wire = encode_bucket_job(&job)?;
    assert_eq!(decode_bucket_job(&job_wire)?, job);
    // Exact wire-order check: owned (1) + activated_at (u64 BE) precede the 11-byte retiring tail
    // (Some(activated_at) = 9 B, owned = 1 B, Retiring = 1 B) and 32-byte BLAKE3 seal.
    let job_payload = &job_wire[10..job_wire.len() - 32];
    let tail_start = job_payload.len() - 11;
    assert_eq!(job_payload[tail_start - 9], 1);
    assert_eq!(
        &job_payload[tail_start - 8..tail_start],
        &1_700_000_000_010u64.to_be_bytes()
    );
    assert_eq!(job_payload[tail_start], 1);
    assert_eq!(
        &job_payload[tail_start + 1..tail_start + 9],
        &1_700_000_000_000u64.to_be_bytes()
    );
    assert_eq!(&job_payload[tail_start + 9..tail_start + 11], &[1, 1]);

    let policy = AutoRagPolicy {
        policy_id: "pol-1".into(),
        source_bucket: "docs".into(),
        prefix_filter: "p/".into(),
        target_table: "rag_tbl".into(),
        vector_index_name: Some("vec".into()),
        sparse_index_name: None,
        chunk_tokens: 256,
        chunk_overlap: 32,
        sparse_bm25: true,
        provider_dims: Some(384),
        provider_id: Some("prov-1".into()),
        include_prefixes: vec!["a/".into()],
        include_suffixes: vec![".md".into()],
        max_object_bytes: 1_048_576,
        enabled: true,
        created_at_ms: 1_700_000_000_001,
        updated_at_ms: 1_700_000_000_002,
        source_owner: Some(SourceOwner {
            account_id: "acct-1".into(),
            dataset: 1,
            revision: 2,
            owner_generation: 3,
        }),
        binding: Some(PolicyBinding {
            owner: PolicyOwner::User("alice".into()),
            incarnation: Ulid::parse_strict("01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap(),
            revision: 7,
        }),
    };
    let policy_wire = encode_policy(&policy)?;
    assert_eq!(decode_policy(&policy_wire)?, policy);
    // Exact wire-order check: policy tail ends with binding_revision (7u64 BE) after incarnation.
    let policy_payload = &policy_wire[10..policy_wire.len() - 32];
    assert_eq!(
        &policy_payload[policy_payload.len() - 8..],
        &7u64.to_be_bytes()
    );
    assert_eq!(
        &policy_payload[policy_payload.len() - 8 - 26..policy_payload.len() - 8],
        b"01ARZ3NDEKTSV4RRFFQ69G5FAV"
    );

    Ok(())
}
