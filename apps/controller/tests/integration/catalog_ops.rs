use super::common::{
    ApiCaller, EnrolledMockAgent, MockAgentAdmin, build_single_node_cluster, mk_admin, peer,
    replica_id,
};
use contracts::{
    controller::PeerRole,
    events::EventSeverity,
    security_shield::{RANSOMWARE_EVENT, RansomwareAlertPayload, ShieldPolicy, ShieldStatusReply},
};
use gamja_controller::{ControllerNode, store::ControllerCommand, svc::shield::ShieldService};
use model::{Error, Result};
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use std::{collections::BTreeMap, sync::Arc};
use transport::{ShieldRpcExtension, ShieldRpcHandler, ShieldRpcReq, ShieldRpcResp};

#[derive(Default)]
struct MockWormShieldState {
    locks: Mutex<BTreeMap<String, u64>>,
    restores: Mutex<Vec<String>>,
}

impl ShieldRpcHandler for MockWormShieldState {
    fn handle(&self, req: ShieldRpcReq) -> Result<ShieldRpcResp> {
        match req {
            ShieldRpcReq::WormSeal(seal) => {
                seal.validate()?;
                let lock_id = seal.lock_id.unwrap_or_else(|| {
                    format!(
                        "worm-{}-{}",
                        seal.target.base_generation, seal.target.snapshot_id
                    )
                });
                let retain_until_ms = seal.retain_until_ms.unwrap_or(u64::MAX);
                let mut guard = self.locks.lock();
                if guard.contains_key(&lock_id) {
                    return Err(Error::Conflict("worm lock exists".into()));
                }
                guard.insert(lock_id, retain_until_ms);
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::WormRestore(restore) => {
                restore.validate()?;
                if !self.locks.lock().contains_key(&restore.lock_id) {
                    return Err(Error::NotFound);
                }
                self.restores.lock().push(restore.lock_id);
                Ok(ShieldRpcResp::Unit)
            }
            ShieldRpcReq::WormDelete { lock_id } => {
                let mut guard = self.locks.lock();
                let Some(&retain_until_ms) = guard.get(&lock_id) else {
                    return Err(Error::NotFound);
                };
                if model::time::now_ms() < retain_until_ms {
                    return Err(Error::Unauthorized);
                }
                guard.remove(&lock_id);
                Ok(ShieldRpcResp::Unit)
            }
            _ => Err(Error::InvalidArgument("unsupported test shield op".into())),
        }
    }
}

fn de<T: DeserializeOwned>(raw: &str) -> T {
    serde_json::from_str(raw).unwrap()
}

#[test]
fn shield_lifecycle_reopen_rbac_and_purged_ops_routes_404() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, init) = build_single_node_cluster(dir.path(), "catalog-ops-cluster")?;
    let seeds = vec![cfg.advertise_addr.clone()];
    let mut node = ControllerNode::start(cfg.clone())?;
    let (agent, admin) = (
        peer(PeerRole::Agent, "agent-1"),
        peer(PeerRole::Console, "console-1"),
    );

    // 0. Purged zombie /v1/ctrl/ops/{branches,projections,autorag}/* routes return 404,
    //    and Shield WORM seal fails closed (503) with ZERO online storage agents.
    let api1 = ApiCaller::new(&node);
    api1.run_cases(
        &admin,
        r#"
/v1/ctrl/ops/branches/list | 404 | -
/v1/ctrl/ops/projections/list | 404 | -
/v1/ctrl/ops/autorag/list | 404 | -
/v1/ctrl/ops/shield/worm/seal | 503 | {"lock_id":"worm-no-agent","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}
"#,
    );

    // Enroll a live mTLS storage agent hosting Shield extension RPC.
    let admin_client = mk_admin(seeds.clone(), &init)?;
    let shield_state = Arc::new(MockWormShieldState::default());
    let shield_ext = ShieldRpcExtension::new(shield_state.clone());
    let mut mock_agent = EnrolledMockAgent::start_with_extensions(
        &admin_client,
        &seeds,
        MockAgentAdmin::new(replica_id(2), "agent-ssot-1", "127.0.0.1:0"),
        &[&shield_ext],
    )?;
    mock_agent.heartbeat()?;

    // 1. Ransomware Shield: Agent RBAC, policy, alert, WORM immutability, quarantine & restore.
    let pol_raw = r#"{"enabled":true,"compression_ratio_floor":0.94,"min_burst_ops":16,"min_burst_bytes":524288,"window_secs":45,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":7200,"exempt_principals":["svc:velero"],"exempt_buckets":["cold-backups"]}"#;
    let upd_pol: ShieldPolicy = de(pol_raw);
    api1.run_cases(
        &agent,
        r#"
/v1/ctrl/ops/shield/policy | 403 | {"enabled":true}
/v1/ctrl/ops/shield/status | 200 | -
"#,
    );
    let evt = de::<RansomwareAlertPayload>(r#"{"principal_id":"user:mallory","bucket":"finance","burst_ops":40,"burst_bytes":2097152,"observed_ratio_pct":99,"window_secs":30,"pre_infection_generation":42,"sample_keys":["ledger.csv.locked"],"detected_at_ms":1700000000000,"overwrite_ops":20,"delete_ops":0,"extension_mutated_ops":20,"ransom_note_detected":false}"#).to_cloud_event("evt-rw-1", "gamja-gw-s3/node-1")?;
    assert!(evt.event_type == RANSOMWARE_EVENT && evt.severity == EventSeverity::Critical);
    node.consensus()
        .propose(ControllerCommand::RecordOutboxEvent {
            event: Box::new(evt),
            created_at_ms: 1_700_000_000_000,
        })
        .unwrap()
        .into_result()?;
    api1.run_cases(&admin, &format!(r#"
/v1/ctrl/ops/shield/policy | 400 | {pol_raw}
/v1/ctrl/ops/shield/policy | 200 | {{"expected_policy_revision":0,"policy":{pol_raw}}}
/v1/ctrl/ops/shield/policy | 409 | {{"expected_policy_revision":0,"policy":{pol_raw}}}
/v1/ctrl/ops/shield/worm/seal | 200 | {{"lock_id":"worm-active-42","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}} | {{"lock_id":"worm-active-42"}}
/v1/ctrl/ops/shield/worm/seal | 409 | {{"lock_id":"worm-active-42","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}}
/v1/ctrl/ops/shield/worm/delete | 403 | {{"lock_id":"worm-active-42"}}
/v1/ctrl/ops/shield/worm/seal | 200 | {{"lock_id":"worm-expired-1","scope":"bucket:scratch","snapshot_id":"old","base_generation":10,"retain_secs":10,"sealed_at_ms":1000,"retain_until_ms":2000,"principal_id":"user:eve","reason":"old"}}
/v1/ctrl/ops/shield/quarantine | 200 | {{"principal_id":"user:mallory","reason":"burst","incident_id":"inc-1","worm_lock_id":"worm-active-42"}} | {{"principal_id":"user:mallory"}}
/v1/ctrl/ops/shield/worm/restore | 200 | {{"lock_id":"worm-active-42","target_scope":"bucket:finance","target_generation":42}} | {{"restored":true}}
"#));
    assert_eq!(shield_state.restores.lock().as_slice(), ["worm-active-42"]);

    // 2. Restart controller -> verify Shield catalog survives via Raft!
    drop(api1);
    node.shutdown()?;
    node = ControllerNode::start(cfg)?;
    let (api, sh2) = (
        ApiCaller::new(&node),
        ShieldService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin),
    );
    let st = sh2.status()?;
    assert!(
        st.policy == upd_pol
            && st.suspected_alerts_total == 1
            && st.active_worm_locks.len() == 2
            && st.quarantined_principals.len() == 1
    );

    // 3. Post-restart WORM expiry deletion & unquarantine.
    api.run_cases(
        &admin,
        r#"
/v1/ctrl/ops/shield/worm/delete | 403 | {"lock_id":"worm-active-42"}
/v1/ctrl/ops/shield/worm/delete | 200 | {"lock_id":"worm-expired-1"}
/v1/ctrl/ops/shield/unquarantine | 200 | {"principal_id":"user:mallory"} | {"unquarantined":true}
"#,
    );
    let fin: ShieldStatusReply =
        serde_json::from_slice(&api.call(&admin, "/v1/ctrl/ops/shield/status", vec![]).body)
            .unwrap();
    assert!(
        fin.active_worm_locks.len() == 1
            && fin.quarantined_principals.is_empty()
            && fin.suspected_alerts_total == 1
    );

    assert_eq!(fin.policy_revision, st.policy_revision);
    let saved = sh2.update_policy(contracts::security_shield::ShieldPolicyUpdate {
        expected_policy_revision: st.policy_revision,
        policy: fin.policy,
    })?;
    assert!(saved.policy_revision > st.policy_revision);

    // 4. Fail-closed: stopping the storage agent makes WORM restore fail closed.
    mock_agent.stop_server();
    let resp = api.post(
        &admin,
        "/v1/ctrl/ops/shield/worm/restore",
        r#"{"lock_id":"worm-active-42","target_scope":"bucket:finance","target_generation":42}"#,
    );
    assert_ne!(
        resp.status, 200,
        "worm/restore must fail closed when agent stops"
    );
    drop(api);
    node.shutdown()
}
