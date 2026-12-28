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

fn assert_corrupt<T>(r: Result<T>) {
    assert!(matches!(r, Err(Error::Corruption(_))));
}

fn assert_json_rt<
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
>(
    val: &T,
) -> Result<serde_json::Value> {
    let json =
        serde_json::to_value(val).map_err(|e| Error::InvalidArgument(e.to_string().into()))?;
    let back: T = serde_json::from_value(json.clone())
        .map_err(|e| Error::InvalidArgument(e.to_string().into()))?;
    assert_eq!(&back, val);
    Ok(json)
}

#[test]
fn bounded_binary_payload_regressions() -> Result<()> {
    use contracts::{
        replication::{AuthorityTerm, ReplicaGroupId},
        table::{
            AttributeValue as Av, BatchWriteOp, BatchWriteReq, BatchWriteTableOps, ConditionExpr,
            Item, MAX_ATTRIBUTE_DEPTH, PutItemReq, ReturnValues, TableRpcRequest,
            TransactWriteAction, TransactWriteReq,
            decision::{BranchDecision, InventoryHold},
            decode_attribute_value, encode_attribute_value,
        },
    };
    use std::{collections::BTreeMap, sync::Arc};

    let tid = TableId(7);
    let put = |item, condition| {
        TableRpcRequest::PutItem(PutItemReq {
            table_id: tid,
            item,
            condition,
            return_values: ReturnValues::None,
        })
    };

    // 1) AttributeValue::Bs elements > MAX_COLLECTION_LEN (16,384) roundtrip as raw bytes & JSON.
    let bs_val = Av::Bs(vec![vec![0xAB; 20_000], vec![0xCD; 25_000]]);
    let bs_req = put(
        Item::from([
            ("pk".into(), Av::S("k".into())),
            ("bs".into(), bs_val.clone()),
        ]),
        None,
    );
    assert_eq!(decode_rpc_request(&encode_rpc_request(&bs_req)?)?, bs_req);
    assert_json_rt(&bs_val)?;

    // 2) Duplicate map keys fail closed with Corruption across Item, M, expr_attr_names/values.
    let dup_expr = put(
        Item::from([("pk".into(), Av::S("x".into()))]),
        Some(ConditionExpr {
            expression: "#a = :a".into(),
            expr_attr_names: BTreeMap::from([("#a".into(), "x".into()), ("#b".into(), "y".into())]),
            expr_attr_values: BTreeMap::from([
                (":a".into(), Av::S("1".into())),
                (":b".into(), Av::S("2".into())),
            ]),
        }),
    );
    for (req, from, to) in [
        (
            put(
                Item::from([
                    ("k1".into(), Av::S("a".into())),
                    ("k2".into(), Av::S("b".into())),
                ]),
                None,
            ),
            b"k2".as_slice(),
            b"k1".as_slice(),
        ),
        (
            put(
                Item::from([(
                    "m".into(),
                    Av::M(BTreeMap::from([
                        ("n1".into(), Av::Bool(true)),
                        ("n2".into(), Av::Bool(false)),
                    ])),
                )]),
                None,
            ),
            b"n2",
            b"n1",
        ),
        (dup_expr.clone(), b"#b", b"#a"),
        (dup_expr, b":b", b":a"),
    ] {
        let mut wire = encode_rpc_request(&req)?;
        let pos = wire
            .windows(from.len())
            .position(|w| w == from)
            .expect("marker key");
        wire[pos..pos + to.len()].copy_from_slice(to);
        assert_corrupt(decode_rpc_request(&wire));
    }

    // 3) Depth accounting: depth 32 passes (PutItem/BatchWrite/TransactWrite), depth 33 fails.
    let depth_32 = (1..MAX_ATTRIBUTE_DEPTH).fold(Av::Null, |v, _| Av::L(vec![v]));
    assert_eq!(
        decode_attribute_value(&encode_attribute_value(&depth_32)?)?,
        depth_32
    );
    assert!(encode_attribute_value(&Av::L(vec![depth_32.clone()])).is_err());

    let deep_item = Item::from([("pk".into(), depth_32.clone())]);
    let put_32 = put(deep_item.clone(), None);
    for req in [
        put_32.clone(),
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
                item: deep_item,
                condition: None,
            })],
        }),
    ] {
        assert_eq!(decode_rpc_request(&encode_rpc_request(&req)?)?, req);
    }
    let wrap_list_at = |wire: &[u8], pos: usize| -> Vec<u8> {
        [&wire[..pos], &[5], &1u32.to_be_bytes(), &wire[pos..]].concat()
    };
    let attr_wire = encode_attribute_value(&depth_32)?;
    assert!(decode_attribute_value(&wrap_list_at(&attr_wire, TABLE_WIRE_MAGIC.len() + 1)).is_err());
    let put_wire = encode_rpc_request(&put_32)?;
    let pk_pos = put_wire
        .windows(2)
        .position(|w| w == b"pk")
        .expect("pk marker");
    assert!(decode_rpc_request(&wrap_list_at(&put_wire, pk_pos + 2)).is_err());

    // 4) DecisionId and BranchDecision preserve human-readable JSON representation.
    let id_json = assert_json_rt(&DecisionId::table(TransactId([0x42; 16])))?;
    let id_obj = id_json
        .as_object()
        .expect("DecisionId JSON must be an object");
    assert!(
        ["authority", "scope", "transaction"]
            .iter()
            .all(|k| id_obj.contains_key(*k))
    );
    let probe = BranchDecision::Probe {
        hold: Box::new(InventoryHold::Branch(BranchReservation {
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
        })),
        epoch: 4,
        revision: 5,
    };
    assert!(assert_json_rt(&probe)?.get("Probe").is_some());
    use {TableRpcRequest as O, TableRpcRequestRef as R, contracts::table as t, t::kv_branch::*};
    let b: Binding = serde_json::from_str(r#"{"selector":{"owner":"o","namespace":"n","region":"r","cluster":"c","stack":"s"},"incarnation":"i1"}"#).unwrap();
    let g: t::GetItemReq = serde_json::from_str(r#"{"table_id":7,"key":{"pk":{"String":"p"},"sk":{"String":"s"}},"consistent_read":true,"projection_expr":null,"expr_attr_names":{}}"#).unwrap();
    let bg: t::BatchGetReq = serde_json::from_str(r#"{"page_bytes":null,"tables":[{"table_id":7,"keys":[{"pk":{"String":"p"},"sk":{"String":"s"}}],"consistent_read":true,"projection_expr":null,"expr_attr_names":{}}]}"#).unwrap();
    let q: t::QueryReq = serde_json::from_str(r#"{"table_id":7,"index_name":null,"key_condition":{"expression":"pk = :pk","expr_attr_names":{},"expr_attr_values":{":pk":{"S":"p"}}},"filter":null,"projection_expr":null,"expr_attr_names":{},"consistent_read":true,"scan_index_forward":true,"limit":10,"exclusive_start_key":null}"#).unwrap();
    let put = |table_id, v| TransactWriteAction::Put {
        table_id,
        item: [("pk".into(), Av::S("p".into())), ("v".into(), Av::B(v))].into(),
        condition: None,
    };
    let u = TransactWriteReq::untokenized;
    let tx = u(vec![put(tid, vec![0, 255, 127])]);
    let (rb, lim) = (|| Operation::Read(b.clone()), t::MAX_WIRE_FRAME_BYTES);
    let txr = Some(R::TransactWrite(&tx));
    let txo = Some(O::TransactWrite(tx.clone()));
    let (g_body, g_owned) = (Some(R::GetItem(&g)), Some(O::GetItem(g.clone())));
    let json = |op: &Operation| serde_json::to_vec(op).unwrap();
    let mk = |read: bool, u: &str, n: usize| {
        let mut x = b.clone();
        x.selector.owner.clear();
        let wrap = |x: Binding| {
            if read {
                Operation::Read(x)
            } else {
                Operation::Bind(x.selector)
            }
        };
        let (rem, ulen) = (
            n - json(&wrap(x.clone())).len(),
            serde_json::to_string(u).unwrap().len() - 2,
        );
        x.selector.owner = format!("{}{}", u.repeat(rem / ulen), "x".repeat(rem % ulen));
        let op = wrap(x);
        assert_eq!(json(&op).len(), n);
        op
    };
    for (op, body, owned) in [
        (Operation::Bind(b.selector.clone()), None, None),
        (rb(), None, None),
        (rb(), g_body, g_owned.clone()),
        (rb(), Some(R::BatchGet(&bg)), Some(O::BatchGet(bg.clone()))),
        (rb(), Some(R::Query(&q)), Some(O::Query(q.clone()))),
        (Operation::Transact(b.clone()), txr, txo),
        (mk(false, "x", 8192), None, None),
        (mk(false, "\n", 8192), None, None),
        (mk(true, "é", 8192), g_body, g_owned),
    ] {
        let f = op.encode(body)?;
        let (dop, dbody) = Operation::decode(&f)?;
        assert_eq!(dbody, owned);
        let tail = owned.as_ref().map(encode_rpc_request).transpose()?;
        assert!(f.ends_with(tail.as_deref().unwrap_or(b"\n")));
        assert!(!matches!(dop, Operation::Read(_)) || Read::from_body(dbody).is_ok());
    }
    assert!(mk(true, "é", 8192).encode(g_body)?.len() > 8192);
    let mut a = vec![put(tid, vec![7; 335_000]); 25];
    let pad = lim - encode_rpc_request(&O::TransactWrite(u(a.clone())))?.len();
    a[24] = put(tid, vec![7; 335_000 + pad]);
    let exact = u(a.clone());
    a[24] = put(tid, vec![7; 335_000 + pad + 1]);
    let (over, bad, mut out) = (u(a), u(vec![put(TableId(0), vec![1])]), b"hdr:".to_vec());
    for (req, ok) in [(&bad, false), (&exact, true), (&over, false)] {
        let (res, alloc) = measured(|| R::TransactWrite(req).validate(false));
        assert!(res.is_ok() == ok && alloc <= if ok { 0 } else { 256 });
        let enc = R::TransactWrite(req).encode_into(&[], false, &mut out);
        assert!(enc.is_ok() == ok && out.len() == if ok { 4 + lim } else { 4 });
        out.truncate(4);
    }
    for (op, body) in [
        (mk(false, "x", 8193), None),
        (mk(false, "\n", 8193), None),
        (mk(true, "é", 8193), g_body),
    ] {
        assert!(matches!(op.encode(body), Err(Error::InvalidArgument(_))));
        let mut raw = [PREFIX, &json(&op), b"\n"].concat();
        if let Some(body) = body {
            body.encode_into(&[], false, &mut raw)?;
        }
        assert!(matches!(Operation::decode(&raw), Err(Error::Unauthorized)));
    }
    let bad_err = R::TransactWrite(&bad)
        .encode_into(&[], false, &mut Vec::new())
        .unwrap_err();
    let hdr_err = mk(true, "é", 8193)
        .encode(Some(R::TransactWrite(&bad)))
        .unwrap_err();
    assert!(
        matches!(hdr_err, Error::InvalidArgument(_)) && hdr_err.to_string() != bad_err.to_string()
    );
    let mut sel = b.selector;
    sel.owner = "x".repeat(t::MAX_PLATFORM_WIRE_FRAME_BYTES);
    assert!(Operation::Bind(sel).encode(None).is_err());
    Ok(())
}

#[test]
fn table_generation_requires_settlement() -> Result<()> {
    use contracts::write_identity::LogicalDecisionId;
    let mut r = decided(1);
    let mut next = r.reservation.clone();
    let id = LogicalDecisionId::new("table", 1, next.id.key())?;
    next.attempt = 2;
    next.participants[0].action = next.id.action(2, 0);
    r.decision = Some(Outcome::Abort);
    assert!(id.advance_table(&r, &next, 42).is_err());
    r.acknowledged = r.reservation.participants.clone();
    r.revision += 1;
    let fresh = id.advance_table(&r, &next, 42)?;
    assert_ne!(id, fresh);
    assert!(fresh.advance_table(&r, &next, 42).is_err());
    next.digest[0] ^= 1;
    assert!(id.advance_table(&r, &next, 42).is_err());
    Ok(())
}
