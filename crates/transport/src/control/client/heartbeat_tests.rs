//! Regression: steady-state heartbeats elide `NodeDescriptor` and transparently re-supply it on
//! descriptor change or when a restarted controller replies with `missing_descriptors`.

use super::ControllerClient;
use crate::{
    ControllerHandler, ControllerHttpResponse, MultiplexServices, ServerConfig,
    start_controller_tls, tests::mtls_pair,
};
use contracts::{
    agent::AgentStatus,
    controller::{
        HeartbeatBatchReply, HeartbeatRequest,
        binary_codec::{decode_heartbeat_batch_request, encode_heartbeat_batch_reply},
    },
    replication::ReplicaId,
};
use model::Result;
use parking_lot::Mutex;
use pki::PeerRole;
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

/// Minimal descriptor-hash-tracking controller double: it remembers the last accepted hash and
/// lists the replica in `missing_descriptors` for an unknown hash sent without a descriptor.
#[derive(Default)]
struct MockDescriptorController {
    known_hash: Option<u64>,
    attached: Vec<bool>,
}

fn sample_request(replica: ReplicaId, zone: Option<&str>) -> HeartbeatRequest {
    let status: AgentStatus = serde_json::from_str(&format!(
        r#"{{"replica_id":"{rep}","pool_id":"{rep}","node_id":"agent-1","rack":"rack-a","node_state":"active","role":"primary","group_id":"{rep}","last_term":1,"last_order":10,"committed_order":10,"applied_order":10,"generation":42,"uptime_secs":120,"version":"0.1.0-test","rpc_addr":"127.0.0.1:7000","disk":{{"capacity_bytes":0,"committed_bytes":0,"reusable_bytes":0,"unallocated_bytes":0,"append_only":false,"oldest_pinned_snapshot_age_secs":0,"pending_free_segments":0,"gc_runs_total":0,"gc_reclaimed_bytes_total":0,"gc_adaptive_threshold_percent":0}},"memory":{{"budget_bytes":0,"used_bytes":0,"peak_bytes":0,"cache_bytes":0,"rss_bytes":0,"s3_fifo_small_entries":0,"s3_fifo_main_entries":0,"s3_fifo_ghost_entries":0,"s3_fifo_hits_total":0,"s3_fifo_misses_total":0,"s3_fifo_promotions_total":0,"elastic_reclaims_total":0,"elastic_reclaimed_bytes_total":0,"memory_denials_total":0}},"activity":{{"transactions":0,"journal_appends":0,"journal_waiters":0,"read_views":0,"write_waiters":0,"draining":false}}}}"#,
        rep = replica.to_hex()
    ))
    .unwrap();
    HeartbeatRequest {
        status,
        in_flight_maintenance: vec![],
        zone: zone.map(str::to_owned),
        media_class: None,
        tier_role: None,
        labels: Default::default(),
        primary_affinity: None,
    }
}

#[test]
fn heartbeat_elides_descriptor_and_recovers_from_missing_descriptors_after_restart() -> Result<()> {
    let replica = ReplicaId([7; 16]);
    let state = Arc::new(Mutex::new(MockDescriptorController::default()));
    let mock = Arc::clone(&state);
    let handler: Arc<ControllerHandler> = Arc::new(move |req| {
        assert_eq!(req.path, "/v1/ctrl/heartbeat");
        let batch = decode_heartbeat_batch_request(&req.body).unwrap();
        let entry = &batch.entries[0];
        let mut ctrl = mock.lock();
        ctrl.attached.push(entry.descriptor.is_some());
        let mut reply = HeartbeatBatchReply {
            revision: 1,
            epoch: 1,
            ..HeartbeatBatchReply::default()
        };
        if entry.descriptor.is_some() {
            ctrl.known_hash = Some(entry.descriptor_hash);
        } else if ctrl.known_hash != Some(entry.descriptor_hash) {
            reply.missing_descriptors.push(entry.replica_id);
        }
        let body = encode_heartbeat_batch_reply(&reply).unwrap();
        Box::pin(async move { ControllerHttpResponse::binary(200, body) })
    });
    let tls = mtls_pair("hb-descriptor", PeerRole::Controller, PeerRole::Agent)?;
    let srv = start_controller_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        MultiplexServices::default().with_controller_api(handler),
        &tls.srv_cert,
        &tls.srv_key,
        &tls.ca_pem,
    )?;
    let client = ControllerClient::connect_mtls(
        vec![format!("https://{}", srv.address())],
        &tls.ca_pem,
        &tls.cli_cert,
        &tls.cli_key,
    )?;
    let steady = sample_request(replica, None);

    // Registration attaches the descriptor; steady-state ticks elide it.
    client.heartbeat(&steady)?;
    client.heartbeat(&steady)?;
    client.heartbeat(&steady)?;
    assert_eq!(state.lock().attached, [true, false, false]);

    // Controller restart / leader failover forgets descriptors: the elided tick is answered with
    // `missing_descriptors`, and the same call transparently re-supplies the descriptor.
    state.lock().known_hash = None;
    client.heartbeat(&steady)?;
    client.heartbeat(&steady)?;
    assert_eq!(state.lock().attached[3..], [false, true, false]);

    // A descriptor change re-attaches once, then steady state elides again.
    let changed = sample_request(replica, Some("az-2"));
    client.heartbeat(&changed)?;
    client.heartbeat(&changed)?;
    assert_eq!(state.lock().attached[6..], [true, false]);
    srv.shutdown()
}
