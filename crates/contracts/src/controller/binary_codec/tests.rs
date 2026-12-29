use super::*;
use crate::{
    agent::{MaintenanceKind, NodeState},
    controller::{
        AgentRecord, HeartbeatBatchRequest, HeartbeatItem, MAX_CTRL_AGENTS_PER_FRAME,
        MAX_CTRL_FRAME_BYTES, MAX_HEARTBEAT_BATCH, MAX_LIVENESS_NODES, NodeDescriptor,
        SnapshotResyncCursor, TopologyDelta, maintenance_kinds_to_mask,
    },
    replication::{ReconcileReport, ReplicaGroupId, ReplicaId, ReplicaRole},
};
use model::{
    Error,
    binary::{BinaryWriter, Magic, seal_versioned_frame},
};
use std::collections::BTreeMap;

fn replica_id(n: u8) -> ReplicaId {
    let mut bytes = [0u8; 16];
    bytes[15] = n.max(1);
    ReplicaId(bytes)
}

fn sample_descriptor(n: u8) -> NodeDescriptor {
    let mut labels = BTreeMap::new();
    labels.insert("env".into(), "prod".into());
    labels.insert("rack-slot".into(), format!("u{n}"));
    NodeDescriptor {
        group_id: Some(ReplicaGroupId([n.saturating_add(1); 16])),
        node_id: format!("agent-{n}"),
        pool_id: format!("pool-{n}"),
        rack: format!("rack-{}", n % 4),
        rpc_addr: format!("10.0.0.{n}:7000"),
        metrics_addr: Some(format!("10.0.0.{n}:9100")),
        zone: Some("us-east-1a".into()),
        media_class: Some("nvme".into()),
        tier_role: Some("hot".into()),
        labels,
        primary_affinity: Some(100),
        version: "0.2.0".into(),
        disks: Vec::new(),
    }
}

fn sample_heartbeat_item(n: u8, include_descriptor: bool) -> HeartbeatItem {
    let desc = sample_descriptor(n);
    let descriptor_hash = desc.descriptor_hash().expect("descriptor hash");
    HeartbeatItem {
        replica_id: replica_id(n),
        descriptor_hash,
        descriptor: include_descriptor.then_some(desc),
        node_state: if n.is_multiple_of(3) {
            NodeState::Degraded
        } else {
            NodeState::Active
        },
        role: if n.is_multiple_of(2) {
            ReplicaRole::Primary
        } else {
            ReplicaRole::Follower
        },
        last_term: 10 + u64::from(n),
        durable_order: 5_000 + u64::from(n),
        in_flight_maintenance: maintenance_kinds_to_mask(&[
            MaintenanceKind::Scrub,
            MaintenanceKind::AutoSealer,
        ]),
        capacity_bytes: 16 * 1024 * 1024 * 1024,
        committed_bytes: 4 * 1024 * 1024 * 1024,
        memory_used_bytes: 512 * 1024 * 1024,
        memory_budget_bytes: 2 * 1024 * 1024 * 1024,
        activity_transactions: 12 + u32::from(n),
        activity_read_views: 5 + u32::from(n),
        activity_write_waiters: 1,
        activity_journal_waiters: 2,
        s3_fifo_hits_total: 100 + u64::from(n),
        quorum: n
            .is_multiple_of(2)
            .then(|| crate::controller::HeartbeatQuorum {
                election: None,
                fenced: false,
                draining: false,
                peers: vec![crate::replication::PeerStatus {
                    replica: replica_id(n + 1),
                    node: "peer".into(),
                    reachable: true,
                    durable_order: 5,
                }],
            }),
        reconcile_report: match n % 3 {
            0 => None,
            1 => Some(ReconcileReport::default()),
            _ => Some(ReconcileReport {
                stripes_scanned: 65,
                stripes_healthy: 64,
                stripes_degraded: u64::from(n % 2),
                ..ReconcileReport::default()
            }),
        },
    }
}

#[test]
fn wrong_magic_and_oversized_counts_fail_closed() {
    let hb_bytes = encode_heartbeat_batch_request(&HeartbeatBatchRequest {
        entries: vec![sample_heartbeat_item(1, false)],
    })
    .unwrap();
    assert!(matches!(
        decode_heartbeat_batch_reply(&hb_bytes),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        decode_watch_topology_delta_request(&hb_bytes),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        decode_liveness_delta_request(&hb_bytes),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed frame claiming MAX_HEARTBEAT_BATCH + 1 entries.
    let oversized_hb = seal_versioned_frame(
        Magic::CtrlHeartbeatBatchReq.as_bytes(),
        super::HEARTBEAT_REQUEST_VERSION,
        WIRE_ENDIAN,
        16,
        |w: &mut BinaryWriter| {
            w.write_u32((MAX_HEARTBEAT_BATCH + 1) as u32, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_heartbeat_batch_request(&oversized_hb),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed frame claiming 0 heartbeat entries.
    let empty_hb = seal_versioned_frame(
        Magic::CtrlHeartbeatBatchReq.as_bytes(),
        super::HEARTBEAT_REQUEST_VERSION,
        WIRE_ENDIAN,
        16,
        |w: &mut BinaryWriter| {
            w.write_u32(0, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_heartbeat_batch_request(&empty_hb),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed liveness request exceeding MAX_LIVENESS_NODES.
    let oversized_liveness = seal_versioned_frame(
        Magic::CtrlLivenessDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        32,
        |w: &mut BinaryWriter| {
            w.write_u64(1_700_000_000_000, WIRE_ENDIAN);
            w.write_u32((MAX_LIVENESS_NODES + 1) as u32, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_liveness_delta_request(&oversized_liveness),
        Err(Error::Corruption(_))
    ));

    // Forge a valid BLAKE3-sealed watch delta request exceeding MAX_CTRL_AGENTS_PER_FRAME.
    let oversized_watch_req = seal_versioned_frame(
        Magic::CtrlWatchDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        32,
        |w: &mut BinaryWriter| {
            w.write_u64(1, WIRE_ENDIAN);
            w.write_u64(1_000, WIRE_ENDIAN);
            w.write_u8(1);
            w.write_u32((MAX_CTRL_AGENTS_PER_FRAME + 1) as u32, WIRE_ENDIAN);
            Ok(())
        },
    )
    .unwrap();
    assert!(matches!(
        decode_watch_topology_delta_request(&oversized_watch_req),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn descriptor_hash_mismatch_rejected() {
    let mut item = sample_heartbeat_item(1, true);
    item.descriptor_hash ^= 1;
    assert!(matches!(item.validate(), Err(Error::InvalidArgument(_))));
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn codec_fixture_bytes_and_boundaries() {
    use crate::binary_serde::{
        WireInput, decode_exact, decode_prefix, encode_into, encode_sealed, encoded_len,
        skip_none_in_human_readable,
    };

    let hb = HeartbeatBatchRequest {
        entries: vec![
            sample_heartbeat_item(2, true),
            sample_heartbeat_item(3, false),
        ],
    };
    let hb_bytes = encode_heartbeat_batch_request(&hb).unwrap();
    let watch_req = WatchTopologyDeltaRequest {
        since_revision: 42,
        wait_timeout_ms: 1_500,
        max_delta_entries: Some(16),
        snapshot_cursor: None,
    };
    let watch_bytes = encode_watch_topology_delta_request(&watch_req).unwrap();

    // Prefix consumption + trailing bytes + exact length sizing.
    let pair = (String::from("alpha"), 0x0102_0304_u32);
    let mut framed = Vec::new();
    encode_into(&mut framed, &pair, CTRL_WIRE_CONFIG).unwrap();
    assert_eq!(framed.len(), encoded_len(&pair, CTRL_WIRE_CONFIG).unwrap());
    let mut with_tail = framed.clone();
    with_tail.extend_from_slice(&[0xde, 0xad]);
    let mut cursor = WireInput::from_slice(&with_tail);
    let decoded_pair: (String, u32) = decode_prefix(&mut cursor, CTRL_WIRE_CONFIG).unwrap();
    assert_eq!(decoded_pair, pair);
    assert_eq!(cursor.remaining_slice(), Some(&[0xde, 0xad][..]));
    assert!(matches!(
        decode_exact::<(String, u32)>(with_tail.as_slice(), CTRL_WIRE_CONFIG),
        Err(Error::Corruption(_))
    ));

    // Sealed frame + invalid length rejection.
    let sealed = encode_sealed(b"TSTFRAME", 1, 32, &pair, CTRL_WIRE_CONFIG).unwrap();
    let opened: (String, u32) =
        crate::binary_serde::decode_sealed(&sealed, b"TSTFRAME", 1, CTRL_WIRE_CONFIG).unwrap();
    assert_eq!(opened, pair);
    let mut bad_len = vec![0xff, 0xff];
    bad_len.extend_from_slice(b"abc");
    assert!(matches!(
        decode_exact::<String>(bad_len.as_slice(), CTRL_WIRE_CONFIG),
        Err(Error::Corruption(_))
    ));

    // Encode guard across nested calls and error exits.
    struct GuardProbe {
        nested: bool,
        fail: bool,
    }
    impl serde::Serialize for GuardProbe {
        fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
            let none: Option<u8> = None;
            assert!(!skip_none_in_human_readable(&none));
            if self.nested {
                let mut inner = Vec::new();
                encode_into(
                    &mut inner,
                    &GuardProbe {
                        nested: false,
                        fail: true,
                    },
                    CTRL_WIRE_CONFIG,
                )
                .unwrap_err();
                assert!(!skip_none_in_human_readable(&none));
            }
            if self.fail {
                return Err(serde::ser::Error::custom("boom"));
            }
            s.serialize_u8(7)
        }
    }
    let none: Option<u8> = None;
    assert!(skip_none_in_human_readable(&none));
    let mut probe_buf = Vec::new();
    encode_into(
        &mut probe_buf,
        &GuardProbe {
            nested: true,
            fail: false,
        },
        CTRL_WIRE_CONFIG,
    )
    .unwrap();
    assert!(skip_none_in_human_readable(&none));
    assert!(
        encode_into(
            &mut probe_buf,
            &GuardProbe {
                nested: false,
                fail: true,
            },
            CTRL_WIRE_CONFIG,
        )
        .is_err()
    );
    assert!(skip_none_in_human_readable(&none));

    assert_eq!(hb_bytes.len(), 488);
    assert_eq!(
        hex_of(&hb_bytes),
        "474a43484251020002000000000000000000000000000000000000021853f1362e826c7c0107006167656e742d320600706f6f6c2d3206007261636b2d320d0031302e302e302e323a37303030010d0031302e302e302e323a39313030010a0075732d656173742d31610104006e766d65010300686f7402000300656e76040070726f6409007261636b2d736c6f7402007532016401030303030303030303030303030303030500302e322e300000000000000c000000000000008a130000000000000500000000040000000000000001000000000000200000000000000080000000000e000000070000000100000002000000660000000000000001000000010000000000000000000000000000000304007065657201050000000000000001410000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003417e323b3d5426960005010d000000000000008b130000000000000500000000040000000000000001000000000000200000000000000080000000000f00000008000000010000000200000067000000000000000000d0b1e3d64ae28fc99dcad5df519b88845593c6db95c57d025680dea1bea4d670"
    );
    assert_eq!(watch_bytes.len(), 62);
    assert_eq!(
        hex_of(&watch_bytes),
        "474a4357445101002a00000000000000dc05000000000000011000000000cf203d82d2e1fbe411cc3c0174773347652c9875359dc2cf0d1daa21060f5071"
    );
    assert_eq!(framed.len(), 11);
    assert_eq!(hex_of(&framed), "0500616c70686104030201");
    assert_eq!(sealed.len(), 53);
    assert_eq!(
        hex_of(&sealed),
        "5453544652414d4501000500616c70686104030201511b1da5c0c9d7a8b9d4b9f37050177c0e0acc6729ddaa0bed9f80c230c91b24"
    );

    // Full-resync pagination: empty, multi-page mixed, first-page delta, and fail-closed errors.
    let mut r: WatchTopologyDeltaReply = serde_json::from_str(r#"{"revision":7,"epoch":3,"leader_id":"00000000000000000000000000000001","leader_addr":"","full_snapshot":{"epoch":3,"revision":7,"min_term":2}}"#).unwrap();
    r.leader_id = ReplicaId([0; 16]);
    let (ef, en) = encode_full_resync_page(&r, None).unwrap();
    let ed = decode_watch_topology_delta_reply(&ef).unwrap();
    assert!(en.is_none() && FullResyncAssembler::new().push_reply(ed).unwrap() == r.full_snapshot);
    let raw = |rev: u64, ep: u64, s_rev: u64, s_ep: u64| {
        let mut b = [0u8; 54];
        b[0] = WATCH_REPLY_FLAG_HAS_SNAPSHOT;
        for (i, v) in [rev, ep, s_ep, s_rev, 2].into_iter().enumerate() {
            b[1 + i * 8..9 + i * 8].copy_from_slice(&v.to_le_bytes());
        }
        seal_versioned_frame(
            Magic::CtrlWatchDeltaRep.as_bytes(),
            WATCH_REPLY_VERSION,
            WIRE_ENDIAN,
            54,
            |w| {
                w.write_bytes(&b);
                Ok(())
            },
        )
        .unwrap()
    };
    assert_eq!(raw(7, 3, 7, 3), ef);
    for (sr, se) in [(8, 3), (7, 99)] {
        let mut bad_r = r.clone();
        let s = bad_r.full_snapshot.as_mut().unwrap();
        (s.revision, s.epoch) = (sr, se);
        for res in [
            encode_watch_topology_delta_reply(&bad_r),
            encode_full_resync_page(&bad_r, None).map(|(f, _)| f),
        ] {
            assert!(matches!(res, Err(Error::InvalidArgument(_))));
        }
        assert!(matches!(
            decode_watch_topology_delta_reply(&raw(7, 3, sr, se)),
            Err(Error::Corruption(_))
        ));
    }
    let mut bad = ef;
    *bad.last_mut().unwrap() ^= 1;
    assert!(decode_watch_topology_delta_reply(&bad).is_err());
    let mut base: AgentRecord = serde_json::from_str(r#"{"replica_id":"00000000000000000000000000000001","pool_id":"p","node_id":"n","rack":"r","rpc_addr":"10.0.0.1:7000","role":"follower","node_state":"active","last_heartbeat_ms":1,"labels":{}}"#).unwrap();
    base.labels = (0..64)
        .map(|i| (format!("k{i:099}"), "v".repeat(250)))
        .collect();
    assert!(encoded_len(&base, CTRL_WIRE_CONFIG).unwrap() * 100_000 >= 268 * MAX_CTRL_FRAME_BYTES);
    let mut r: WatchTopologyDeltaReply = serde_json::from_str(r#"{"revision":7,"epoch":3,"leader_id":"00000000000000000000000000000001","leader_addr":"10.0.0.1:7443","active_features":["f1"],"full_snapshot":{"epoch":3,"revision":7,"min_term":2,"decision_group":"09090909090909090909090909090909","replica_groups":[{"group_id":"09090909090909090909090909090909","leader_replica":"00000000000000000000000000000001","term":2,"members":["00000000000000000000000000000001"],"last_promotion_ms":1,"sub_quorum_fail_closed":false}],"unavailable_replicas":["00000000000000000000000000000002"]}}"#).unwrap();
    let d = TopologyDelta::default().with_computed_hash().unwrap();
    r.delta = Some(d.clone());
    r.full_snapshot.as_mut().unwrap().agents = (1..=400u16)
        .map(|i| {
            let mut a = base.clone();
            a.replica_id.0[14..].copy_from_slice(&i.to_be_bytes());
            a.node_id = format!("n{i}");
            a
        })
        .collect();
    let (mut cur, mut pages, mut asm) = (None, 0, FullResyncAssembler::new());
    let out = loop {
        let (frame, next) = encode_full_resync_page(&r, cur).unwrap();
        let dec = decode_watch_topology_delta_reply(&frame).unwrap();
        assert!(
            frame.len() <= MAX_CTRL_FRAME_BYTES
                && dec.delta.as_ref() == (pages == 0).then_some(&d)
                && dec.active_features == r.active_features
                && dec.leader_id == replica_id(1)
                && dec.next_snapshot_cursor == next
        );
        if pages == 0 {
            let mut stall = asm.clone();
            stall.push_reply(dec.clone()).unwrap();
            assert!(stall.push_reply(dec.clone()).is_err());
        }
        let done = asm.push_reply(dec).unwrap();
        pages += 1;
        cur = next;
        if cur.is_none() {
            break done;
        }
    };
    assert!(pages >= 2 && out == r.full_snapshot);
    for (r0, a0) in [(9, 0), (7, 401)] {
        assert!(
            encode_full_resync_page(
                &r,
                Some(SnapshotResyncCursor {
                    snapshot_revision: r0,
                    agent_offset: a0,
                    ..Default::default()
                })
            )
            .is_err()
        );
    }
    let m = crate::controller::MAX_FULL_RESYNC_RECORDS;
    let (mut asm, mut fin) = (FullResyncAssembler::new(), None);
    let g0 = r.full_snapshot.as_ref().unwrap().replica_groups[0].clone();
    base.labels.clear();
    for (re, rv, e, v, n, g, u, nx, ok) in [
        (3, 7, 3, 7, 0, 0, 0, 0, false),
        (3, 7, 3, 7, m, m, m, m, false),
        (99, 7, 3, 7, 1, 0, 0, 1, false),
        (3, 8, 3, 7, 1, 0, 0, 1, false),
        (3, 7, 3, 7, 1, 0, 0, 1, true),
        (99, 7, 3, 7, 1, 0, 0, 2, false),
        (3, 8, 3, 7, 1, 0, 0, 2, false),
        (3, 7, 3, 7, 1, 0, 0, 2, true),
        (99, 7, 3, 7, 1, 0, 0, m + 1, false),
        (3, 8, 3, 7, 1, 0, 0, m + 1, false),
        (3, 7, 4, 7, 1, 0, 0, m + 1, false),
        (3, 7, 3, 8, 1, 0, 0, m + 1, false),
        (3, 7, 3, 7, 0, 0, m + 1, m + 1, false),
        (3, 7, 3, 7, 1, 0, 0, m + 1, true),
    ] {
        let mut p = r.clone();
        (p.epoch, p.revision) = (re, rv);
        p.next_snapshot_cursor = (nx <= m).then(|| serde_json::from_str(&format!(r#"{{"snapshot_revision":7,"agent_offset":{nx},"group_offset":{g},"unavailable_offset":{u}}}"#)).unwrap());
        let s = p.full_snapshot.as_mut().unwrap();
        (s.epoch, s.revision, s.agents) = (e, v, vec![base.clone(); n]);
        (s.replica_groups, s.unavailable_replicas) = (vec![g0.clone(); g], vec![replica_id(1); u]);
        let res = asm.push_reply(p);
        assert!(res.is_ok() == ok && (ok || matches!(res, Err(Error::Corruption(_)))));
        assert!(ok || fin.is_none());
        fin = res.unwrap_or(fin);
    }
    let fin = fin.unwrap();
    assert!((fin.epoch, fin.revision, fin.agents.len()) == (3, 7, 3));

    #[cfg(feature = "table")]
    {
        use crate::auto_rag::{
            AutoRagDocMeta, BucketAutoIndexCreationIntent, BucketAutoIndexJobRecord,
            codec::{
                decode_bucket_creation_intent, decode_bucket_job, decode_doc_meta,
                encode_bucket_creation_intent, encode_bucket_job, encode_doc_meta,
            },
        };
        let intent = BucketAutoIndexCreationIntent {
            target_table: "idx_docs".into(),
            incarnation: 7,
            provider_fingerprint: "fp-v1".into(),
        };
        let intent_bytes = encode_bucket_creation_intent(&intent).unwrap();
        assert_eq!(intent_bytes.len(), 67);
        assert_eq!(
            hex_of(&intent_bytes),
            "474a524147433031000100086964785f646f63730000000000000007000566702d76315a0ad34e6d741d278aa27763eb638dd01bfa7b1e205ccec80f64745154b55e0a"
        );
        assert_eq!(
            decode_bucket_creation_intent(&intent_bytes).unwrap(),
            intent
        );

        let doc = AutoRagDocMeta {
            etag: Some("etag-1".into()),
            indexed_at_ms: 1_700_000_000_123,
        };
        let doc_bytes = encode_doc_meta(&doc).unwrap();
        assert_eq!(doc_bytes.len(), 59);
        assert_eq!(
            hex_of(&doc_bytes),
            "474a5241474d30310001010006657461672d310000018bcfe5687b52247db0308cb3989a7531583573fc4157dc798720bc377e44cd1b325ae9f73c"
        );
        assert_eq!(decode_doc_meta(&doc_bytes).unwrap(), doc);

        let job = BucketAutoIndexJobRecord {
            bucket: "docs".into(),
            policy_id: "pol-1".into(),
            target_table: "idx_docs".into(),
            active_generation: 2,
            active_table_id: crate::table::TableId(42),
            owned: true,
            activated_at: 100,
            active_provider_fingerprint: "fp-v1".into(),
            backfill_cursor_after_key: Some("a/b".into()),
            backfill_done: false,
            backfill_indexed: 5,
            backfill_pending: 2,
            backfill_failed: 0,
            pending_generation: None,
            retiring_generations: Vec::new(),
            last_reconciled_ms: Some(200),
            updated_at_ms: 300,
        };
        let job_bytes = encode_bucket_job(&job).unwrap();
        assert_eq!(job_bytes.len(), 150);
        assert_eq!(
            hex_of(&job_bytes),
            "474a5241474a303100010004646f63730005706f6c2d3100086964785f646f63730000000000000002000000000000002a000566702d7631010003612f620000000000000000050000000000000002000000000000000000000000000100000000000000c8000000000000012c0100000000000000649086f41240727b69d45a5c721a0bf2a791effd5f84233ffa83cb9bbdf66276af"
        );
        assert_eq!(decode_bucket_job(&job_bytes).unwrap(), job);
    }
}
