use super::*;
use crate::{
    agent::{MaintenanceKind, NodeState},
    controller::{
        HeartbeatBatchRequest, HeartbeatItem, MAX_CTRL_AGENTS_PER_FRAME, MAX_HEARTBEAT_BATCH,
        MAX_LIVENESS_NODES, NodeDescriptor, maintenance_kinds_to_mask,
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
