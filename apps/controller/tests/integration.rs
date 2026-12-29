#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
mod integration {
    mod common;
    mod failover;
    mod fault_skew;
    mod ops_audit;
    mod pki_quorum;
    mod scale_10k;
    mod table_split;

    use common::{
        EnrolledMockAgent, MockAgentAdmin, SingleNode, ThreeNode, de, mk_admin, replica_id,
    };
    use contracts::{
        controller::{JoinTokenSpec, PeerRole},
        events::EventSeverity,
        security_shield::{
            RANSOMWARE_EVENT, RansomwareAlertPayload, ShieldPolicy, ShieldPolicyUpdate,
            ShieldStatusReply,
        },
    };
    use gamja_controller::{store::ControllerCommand, svc::shield::ShieldService};
    use model::{Error, Result};
    use parking_lot::Mutex;
    use std::{
        collections::BTreeMap,
        sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        },
        thread,
        time::{Duration, Instant},
    };
    use transport::{ShieldRpcExtension, ShieldRpcHandler, ShieldRpcReq, ShieldRpcResp};

    #[test]
    fn single_nodes_hold_advertised_listeners_until_shutdown() -> Result<()> {
        let start = |id| {
            SingleNode::start_with(id, |cfg| {
                assert_eq!(cfg.advertise_addr, format!("https://{}", cfg.bind));
                assert_eq!(
                    std::net::TcpListener::bind(cfg.bind).unwrap_err().kind(),
                    std::io::ErrorKind::AddrInUse
                );
            })
        };
        let a = start("listener-a")?;
        let b = start("listener-b")?;
        assert_ne!(a.cfg.bind, b.cfg.bind);
        for node in [a, b] {
            common::topology(&node.admin)?;
            let addr = node.cfg.bind;
            node.shutdown()?;
            assert!(std::net::TcpStream::connect(addr).is_err());
        }
        Ok(())
    }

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
                    let id = seal.lock_id.unwrap_or_else(|| {
                        format!(
                            "worm-{}-{}",
                            seal.target.base_generation, seal.target.snapshot_id
                        )
                    });
                    let mut g = self.locks.lock();
                    if g.contains_key(&id) {
                        return Err(Error::Conflict("worm lock exists".into()));
                    }
                    g.insert(id, seal.retain_until_ms.unwrap_or(u64::MAX));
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
                    let mut g = self.locks.lock();
                    let Some(&until) = g.get(&lock_id) else {
                        return Err(Error::NotFound);
                    };
                    if model::time::now_ms() < until {
                        return Err(Error::Unauthorized);
                    }
                    g.remove(&lock_id);
                    Ok(ShieldRpcResp::Unit)
                }
                _ => Err(Error::InvalidArgument("unsupported test shield op".into())),
            }
        }
    }

    #[test]
    fn shield_lifecycle_reopen_rbac_and_purged_ops_routes_404() -> Result<()> {
        for raw in [
            r#"{"cmd":"noop","extra":1}"#,
            r#"{"extra":1,"cmd":"noop"}"#,
            r#"{"cmd":"batch","commands":[{"cmd":"noop","extra":1}]}"#,
            r#"{"cmd":"deduplicated","request_id":"r1","command":{"cmd":"noop","extra":1}}"#,
            r#"{"cmd":"pin_hook_batch","first":7,"extra":1}"#,
        ] {
            let err = serde_json::from_str::<ControllerCommand>(raw).unwrap_err();
            assert!(err.to_string().contains("unknown field"), "{raw}: {err}");
        }
        for raw in [
            r#"{"cmd":"noop"}"#,
            r#"{"cmd":"pin_hook_batch","first":7}"#,
            r#"{"cmd":"set_outbox_dispatch_cursor","seq":42}"#,
            r#"{"cmd":"batch","commands":[{"cmd":"noop"},{"cmd":"pin_hook_batch","first":7}]}"#,
            r#"{"cmd":"deduplicated","request_id":"r1","command":{"cmd":"noop"}}"#,
        ] {
            let cmd: ControllerCommand = de(raw);
            assert_eq!(serde_json::to_string(&cmd).unwrap(), raw);
        }
        let mut c = SingleNode::start("catalog-ops-cluster")?;
        let api1 = c.api();
        let (agent, admin) = (
            api1.peer(PeerRole::Agent, "agent-1"),
            api1.peer(PeerRole::Console, "console-1"),
        );
        api1.run_cases(
            &admin,
            r#"
/v1/ctrl/ops/branches/list | 404 | -
/v1/ctrl/ops/projections/list | 404 | -
/v1/ctrl/ops/autorag/list | 404 | -
/v1/ctrl/ops/shield/worm/seal | 503 | {"lock_id":"worm-no-agent","scope":"bucket:finance","snapshot_id":"pre-42","base_generation":42,"retain_secs":86400,"principal_id":"user:mallory","reason":"rw","sealed_by":"native"}
"#,
        );

        let shield_state = Arc::new(MockWormShieldState::default());
        let shield_ext = ShieldRpcExtension::new(shield_state.clone());
        let mut mock_agent = EnrolledMockAgent::start_with_extensions(
            &c.admin,
            &c.seeds,
            MockAgentAdmin::new(replica_id(2), "agent-ssot-1", "127.0.0.1:0"),
            &[&shield_ext],
        )?;
        mock_agent.heartbeat()?;

        let pol_raw = r#"{"enabled":true,"compression_ratio_floor":0.94,"min_burst_ops":16,"min_burst_bytes":524288,"window_secs":45,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":7200,"exempt_principals":["svc:velero"],"exempt_buckets":["cold-backups"]}"#;
        let upd_pol: ShieldPolicy = de(pol_raw);
        api1.run_cases(
            &agent,
            "/v1/ctrl/ops/shield/policy | 403 | {\"enabled\":true}\n/v1/ctrl/ops/shield/status | 200 | -",
        );
        let evt = de::<RansomwareAlertPayload>(r#"{"principal_id":"user:mallory","bucket":"finance","burst_ops":40,"burst_bytes":2097152,"observed_ratio_pct":99,"window_secs":30,"pre_infection_generation":42,"sample_keys":["ledger.csv.locked"],"detected_at_ms":1700000000000,"overwrite_ops":20,"delete_ops":0,"extension_mutated_ops":20,"ransom_note_detected":false}"#).to_cloud_event("evt-rw-1", "gamja-gw-s3/node-1")?;
        assert!(evt.event_type == RANSOMWARE_EVENT && evt.severity == EventSeverity::Critical);
        c.propose_ok(ControllerCommand::RecordOutboxEvent {
            event: Box::new(evt),
            created_at_ms: 1_700_000_000_000,
        })?;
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

        drop(api1);
        c.restart()?;
        let (api, sh2) = (
            c.api(),
            ShieldService::new(c.node().consensus(), "cli-admin", PeerRole::CliAdmin),
        );
        let st = sh2.status()?;
        assert!(
            st.policy == upd_pol
                && st.suspected_alerts_total == 1
                && st.active_worm_locks.len() == 2
                && st.quarantined_principals.len() == 1
        );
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
                && fin.policy_revision == st.policy_revision
        );
        assert!(
            sh2.update_policy(ShieldPolicyUpdate {
                expected_policy_revision: st.policy_revision,
                policy: fin.policy,
            })?
            .policy_revision
                > st.policy_revision
        );

        mock_agent.stop_server();
        assert_ne!(
            api.post(
                &admin,
                "/v1/ctrl/ops/shield/worm/restore",
                r#"{"lock_id":"worm-active-42","target_scope":"bucket:finance","target_generation":42}"#,
            )
            .status,
            200
        );
        drop(api);
        c.shutdown()
    }

    #[test]
    fn concurrent_linearizable_reads_through_real_transport_preserve_raft_progress() {
        struct StopOnDrop<'a>(&'a AtomicBool);
        impl Drop for StopOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Relaxed);
            }
        }
        let c = ThreeNode::start("read-index-iso").unwrap();
        let (ldr, flw) = (c.leader, (c.leader + 1) % 3);
        let initial_term = c.nodes[ldr]
            .as_ref()
            .unwrap()
            .store()
            .raft_meta()
            .current_term;
        let initial_applied = c.nodes[flw]
            .as_ref()
            .unwrap()
            .store()
            .raft_meta()
            .applied_order;
        let leader_cli = mk_admin(vec![c.seeds[ldr].clone()], &c.init).unwrap();
        let follower_cli = mk_admin(vec![c.seeds[flw].clone()], &c.init).unwrap();
        let (stop, ok_reads) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicUsize::new(0)),
        );

        thread::scope(|scope| {
            let stop_guard = StopOnDrop(&stop);
            let readers: Vec<_> = (0..24)
                .map(|i| {
                    let cli = if i % 2 == 0 {
                        follower_cli.clone()
                    } else {
                        leader_cli.clone()
                    };
                    let (stop, ok) = (Arc::clone(&stop), Arc::clone(&ok_reads));
                    scope.spawn(move || {
                        while !stop.load(Ordering::Relaxed) {
                            let res = if i % 2 == 0 {
                                cli.cluster_snapshot().map(|_| ())
                            } else {
                                cli.list_events().map(|_| ())
                            };
                            match res {
                                Ok(()) => {
                                    ok.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(Error::ResourceExhausted(_)) => {}
                                Err(other) => {
                                    panic!("unexpected linearizable read error: {other:?}")
                                }
                            }
                        }
                    })
                })
                .collect();
            for n in 0..8 {
                leader_cli
                    .issue_join_token(&JoinTokenSpec {
                        role: PeerRole::Agent,
                        node_hint: Some(format!("iso-agent-{n}")),
                        ttl_secs: 3600,
                        max_uses: 1,
                    })
                    .expect("leader write must progress under concurrent reads");
            }
            let leader_applied = c.nodes[ldr]
                .as_ref()
                .unwrap()
                .store()
                .raft_meta()
                .applied_order;
            let dl = Instant::now() + Duration::from_secs(5);
            while Instant::now() < dl
                && c.nodes[flw]
                    .as_ref()
                    .unwrap()
                    .store()
                    .raft_meta()
                    .applied_order
                    < leader_applied
            {
                thread::sleep(Duration::from_millis(20));
            }
            drop(stop_guard);
            for r in readers {
                r.join().unwrap();
            }
        });

        let (ln, fn_) = (
            c.nodes[ldr].as_ref().unwrap(),
            c.nodes[flw].as_ref().unwrap(),
        );
        assert!(
            ok_reads.load(Ordering::Relaxed) > 0
                && ln.is_leader()
                && ln.store().raft_meta().current_term == initial_term
                && fn_.has_active_quorum()
                && fn_.store().raft_meta().applied_order >= ln.store().raft_meta().applied_order
                && fn_.store().raft_meta().applied_order > initial_applied
                && follower_cli.cluster_snapshot().unwrap().revision
                    >= ln.store().raft_meta().revision
        );
        c.shutdown().unwrap();
    }
}
