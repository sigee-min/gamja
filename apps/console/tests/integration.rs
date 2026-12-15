#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/access_denials.rs"]
mod access_denials;
mod common;
#[path = "integration/console_http_handlers.rs"]
mod console_http_handlers;
#[path = "integration/sse_edge.rs"]
mod sse_edge;
#[path = "integration/sse_h2.rs"]
mod sse_h2;
#[path = "integration/ts_wire_contract.rs"]
mod ts_wire_contract;

use common::{
    DirectHarness, MockOidcMode, MockTableService, Session, TlsClusterHarness, assert_subset,
    http_get_raw, j, principal_hook_tag, route_url, rs256, start_mock_oidc_idp,
    start_mock_webhook_server,
};
use contracts::{
    ObjectService,
    controller::{AuditListReply, verify_audit_chain},
    events::HookDlqEntry,
    files::FilesNamespaceReadPort,
    security_shield::{ShieldPolicy, ShieldStatusReply},
    table::{
        AttributeValue, Item, PutItemReq, ReturnValues, TableTelemetrySummary,
        platform_specs::console_owners_spec,
    },
};
use model::{DatasetId, Result};
use pki::now_secs;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, atomic::Ordering},
};

const VOL_A_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VOL_B_ID: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const WORKLOAD_ROLE_ARN: &str = "arn:aws:iam::000000000000:role/k8s-irsa-worker";
const TENANT_RW_ROLE_ARN: &str = "arn:gamja:iam::root:role/tenant-rw";
const TENANT_RO_VOL_ROLE_ARN: &str = "arn:gamja:iam::root:role/tenant-ro-vol";

fn trust_oidc_tags_policy() -> String {
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["sts:AssumeRoleWithWebIdentity", "sts:TagSession"]
        }]
    })
    .to_string()
}

fn tenant_template_policy(volume_actions: serde_json::Value) -> String {
    serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "s3:ListAllMyBuckets",
                    "system:Status",
                    "storage:Status",
                    "webdav:List",
                    "tables-console:List",
                    "volumes:List",
                    "cluster:HooksManage",
                    "sts:AssumeRole"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": "s3:*",
                "Resource": [
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}",
                    "arn:aws:s3:::bucket-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": "webdav:*",
                "Resource": [
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:webdav:::share/share-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": "registry:*",
                "Resource": [
                    "arn:gamja:registry:::repository/team-${aws:PrincipalTag/tenant_suffix}",
                    "arn:gamja:registry:::repository/team-${aws:PrincipalTag/tenant_suffix}/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": ["tables-console:*", "dynamodb:*", "gamjavector:*"],
                "Resource": "arn:aws:dynamodb:*:*:table/team_${aws:PrincipalTag/tenant_suffix}_*"
            },
            {
                "Effect": "Allow",
                "Action": volume_actions,
                "Resource": "arn:gamja:volumes::${aws:PrincipalTag/tenant_id}:volume/*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "branch:*",
                    "storage:ProjectionList",
                    "storage:ProjectionManage",
                    "storage:AutoRagList",
                    "storage:AutoRagManage"
                ],
                "Resource": [
                    "arn:gamja:branch:*:*:stack/*",
                    "arn:gamja:storage:::projection/*",
                    "arn:gamja:storage:::autorag/*"
                ]
            }
        ]
    })
    .to_string()
}

fn sign_tenant_jwt(iss: &str, sub: &str, tenant_id: &str, tenant_suffix: &str) -> String {
    let now = now_secs();
    let claims = serde_json::json!({
        "iss": iss,
        "sub": sub,
        "aud": "gamja-sts",
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 3600,
        "https://aws.amazon.com/tags": {
            "principal_tags": {
                "tenant_id": tenant_id,
                "tenant_suffix": tenant_suffix
            },
            "transitive_tag_keys": ["tenant_id", "tenant_suffix"]
        }
    });
    rs256::sign_jwt(&claims.to_string(), "rsa-test-1")
}

async fn check_anon(origin: &str, cases: &[(&str, u16)]) {
    let anon = Session::anon();
    for &(p, c) in cases {
        assert_eq!(
            anon.send(transport::http_client::HttpRequest::get(route_url(
                origin, p
            )))
            .await
            .unwrap()
            .status,
            c,
            "{p}"
        );
    }
}

fn sample_table_telemetry() -> TableTelemetrySummary {
    TableTelemetrySummary {
        items_total: 250,
        total_bytes: 65_536,
        cdc_events_pending: 3,
        vector_queries_total: 18,
        vector_recall_ratio: 0.96,
        vector_nprobe: 8,
        vector_oversample: 4,
        vector_segments: 2,
        vector_segment_bytes: 16_384,
        vector_compacted_delta_total: 90,
        vector_hot_extent_bytes: 24_576,
        vector_cold_lrc_range_bytes_total: 4_096,
        vector_cold_lrc_segment_bytes: 131_072,
        vector_cold_cache_hits_total: 14,
        vector_cold_cache_misses_total: 3,
        vector_spfresh_splits_total: 6,
        vector_spfresh_merges_total: 2,
        vector_rabitq4_fastscan_queries_total: 15,
        tables: vec![
            serde_json::from_str(
                r#"{"table_id":7,"item_count":250,"total_bytes":65536,"read_ops_total":40,"write_ops_total":12,"vector_queries_total":18,"cdc_events_pending":3,"captured_at_ms":1700000123000}"#,
            )
            .unwrap(),
        ],
        ..Default::default()
    }
}

struct TenantClusterFixture {
    h: TlsClusterHarness,
    hurl: String,
    iss: String,
    wh_srv: tokio::task::JoinHandle<()>,
    idp_h: tokio::task::JoinHandle<()>,
    adm: Session,
    a: Session,
    b: Session,
}

async fn start_tenant_idp() -> (String, tokio::task::JoinHandle<()>) {
    let mode = MockOidcMode {
        sub: "tenant-a".into(),
        gamja_role: "team-a".into(),
        nonce: None,
    };
    start_mock_oidc_idp(mode).await
}

impl TenantClusterFixture {
    async fn start() -> Result<Self> {
        let (wh_addr, wh_srv) = start_mock_webhook_server(Arc::new(Mutex::new(Vec::new()))).await;
        let hurl = format!("http://{wh_addr}/hook");
        let h = TlsClusterHarness::start("console-pw-w25-123", Some(hurl.clone()), true).await?;
        let (iss, idp_h) = start_tenant_idp().await;

        let adm = Session::login_local(&h.origin, "console-pw-w25-123").await;
        let trust = trust_oidc_tags_policy();
        let mut rw = j(&tenant_template_policy(serde_json::json!("volumes:*")));
        rw["Statement"].as_array_mut().unwrap().push(serde_json::json!({
            "Effect":"Allow","Action":"iam:PassRole","Resource":"arn:gamja:iam::tenant-a:role/embed",
            "Condition":{"StringEquals":{"iam:PassedToService":"bedrock.amazonaws.com"}}
        }));
        let rw_pol = rw.to_string();
        let ro_pol = tenant_template_policy(serde_json::json!("volumes:Get"));
        let worker_pol = serde_json::json!({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": ["s3:*", "dynamodb:*"], "Resource": "*"}]
        })
        .to_string();
        adm.run_cases(&format!(
            r#"
PUT /console/api/admin/auth/config | 200 | {{"replace_issuers":[{{"name":"k8s-prod","issuer_url":"{iss}","audiences":["gamja-sts"],"allowed_algorithms":["RS256"],"enabled":true}}]}} | {{"revision":0}}
PUT /console/api/admin/auth/config | 400 | {{"settings":{{"expected_revision":0,"change":{{"scim":{{"enabled":true}}}}}},"replace_issuers":[]}}
GET /console/api/admin/auth/config | 200 | - | {{"revision":0,"scim":{{"enabled":false}},"workload_oidc_issuers":[{{"name":"k8s-prod"}}]}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":0,"change":{{"oidc":{{"enabled":true,"preset":"custom","issuer_url":"{iss}","client_id":"console-client","client_secret":"s"}}}}}}}} | {{"workload_oidc_issuers":[{{"name":"k8s-prod"}}]}}
GET /console/api/admin/auth/config | 200 | - | {{"workload_oidc_issuers":[{{"issuer_url":"{iss}"}}]}}
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
"#,
            serde_json::json!({
                "namespace": "root",
                "name": "tenant-rw",
                "trust_policy_json": trust,
                "inline_policy_json": rw_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
            serde_json::json!({
                "namespace": "root",
                "name": "tenant-ro-vol",
                "trust_policy_json": trust,
                "inline_policy_json": ro_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
            serde_json::json!({
                "namespace": "root",
                "name": "k8s-irsa-worker",
                "trust_policy_json": trust,
                "inline_policy_json": worker_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
        ))
        .await;

        let jwt_a = sign_tenant_jwt(&iss, "tenant-a", "tenant-a", "a");
        let jwt_b = sign_tenant_jwt(&iss, "tenant-b", "tenant-b", "b");
        let a = Session::login_web_identity_role(&h, TENANT_RW_ROLE_ARN, &jwt_a, "tenant-a").await;
        let b =
            Session::login_web_identity_role(&h, TENANT_RO_VOL_ROLE_ARN, &jwt_b, "tenant-b").await;
        for (id, own) in [(VOL_A_ID, &a.principal), (VOL_B_ID, &b.principal)] {
            h.branch_state
                .seed_block_volume(contracts::block::BlockVolumeInfo {
                    volume_id: id.to_owned(),
                    shard: contracts::routing::ShardId(1),
                    owner_epoch: contracts::routing::OwnerEpoch(1),
                    capacity_bytes: 10_737_418_240,
                    status: contracts::block::BlockVolumeStatus::Attached,
                    attachment_generation: 1,
                });
            let tbl_id = contracts::table::PlatformTableEnsurePort::ensure_platform_tables(
                h.platform_tables.as_ref(),
                &contracts::table::EnsurePlatformTablesRequest {
                    tables: vec![console_owners_spec()],
                },
            )?
            .tables[0]
                .table_id;
            let meta_bytes = format!(
                r#"{{"namespace":"{own}","tier":"nvme","storage_class":"gamja-nvme","owner":"{own}"}}"#
            )
            .into_bytes();
            let mut item = Item::new();
            item.insert("resource_kind".into(), AttributeValue::S("volume".into()));
            item.insert("resource_id".into(), AttributeValue::S(id.to_owned()));
            item.insert("val".into(), AttributeValue::B(meta_bytes));
            contracts::table::TablePort::put_item(
                h.platform_tables.as_ref(),
                &PutItemReq {
                    table_id: tbl_id,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                },
            )?;
        }
        for (eid, hid, p) in [
            ("dlq-a", "hook-a", &a.principal),
            ("dlq-b", "hook-b", &b.principal),
        ] {
            h.dlq.lock().unwrap().push(
                serde_json::from_str::<HookDlqEntry>(&format!(
                    r#"{{"entry_id":"{eid}","hook_id":"u.{}.{hid}","event":{{"specversion":"1.0","id":"{eid}","source":"gamja/s3","type":"object.created","time_ms":1700000001000,"subject":"bucket-a/hello.txt","severity":"info","data":{{}}}},"attempts":2,"last_error":"502","last_http_status":502,"failed_at_ms":1700000001500}}"#,
                    principal_hook_tag(p)
                ))
                .unwrap(),
            );
        }

        Ok(Self {
            h,
            hurl,
            iss,
            wh_srv,
            idp_h,
            adm,
            a,
            b,
        })
    }

    async fn shutdown(self) -> Result<()> {
        self.wh_srv.abort();
        self.idp_h.abort();
        self.h.shutdown().await
    }
}

// All pairs stay live until every HTTP and metrics listener has been checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn console_concurrent_ephemeral_listeners_are_distinct_and_connectable() -> Result<()> {
    const PAIRS: usize = 8;
    let metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
    let harnesses = futures_util::future::try_join_all(
        (0..PAIRS)
            .map(|_| DirectHarness::start("pw-listeners-123", metrics_bind, None, None, None)),
    )
    .await?;
    let mut addrs = BTreeSet::new();
    for h in &harnesses {
        let admin = h.node.admin.http_addr();
        let user = h.node.user.http_addr();
        let metrics = h.node.metrics_addr().unwrap();
        for addr in [admin, user, metrics] {
            assert!(addr.ip().is_loopback() && addr.port() != 0, "{addr}");
            assert!(addrs.insert(addr), "duplicate live listener {addr}");
        }
        assert_eq!(h.origin, format!("https://{admin}"));
        assert_eq!(
            route_url(&h.origin, "/console/api/user/endpoints"),
            format!("https://{user}/console/api/user/endpoints")
        );
        check_anon(
            &h.origin,
            &[
                ("/console/api/cluster/snapshot", 401),
                ("/console/api/user/endpoints", 401),
            ],
        )
        .await;
        assert_eq!(http_get_raw(metrics, "/readyz")?.0, 200);
    }
    assert_eq!(addrs.len(), PAIRS * 3);
    for h in harnesses {
        h.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn console_direct_health_anon_guards_and_telemetry_snapshot() -> Result<()> {
    let tsvc = MockTableService::seeded_docs_vec();
    let h = DirectHarness::start(
        "pw-direct-123",
        Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        Some(sample_table_telemetry()),
        Some(tsvc),
        None,
    )
    .await?;
    let maddr = h.node.metrics_addr().unwrap();
    assert!(http_get_raw(maddr, "/livez")?.0 == 200 && http_get_raw(maddr, "/readyz")?.0 == 200);
    check_anon(
        &h.origin,
        &[
            ("/console/assets/console.js", 200),
            ("/console/assets/console.css", 200),
            ("/console/api/cluster/snapshot", 401),
            ("/console/api/autopilot/status", 401),
            ("/console/api/hooks", 401),
            ("/console/api/ops/telemetry", 401),
            ("/console/api/ops/erasure", 401),
        ],
    )
    .await;

    let adm = Session::login_local(&h.origin, "pw-direct-123").await;
    let (snap, cl) = (
        adm.get_j("/console/api/snapshot").await,
        adm.get_j("/console/api/cluster/snapshot").await,
    );
    assert!(
        snap["source"] == "agent"
            && snap["devices"].as_array().unwrap().len() == 1
            && snap["notices"]
                .as_array()
                .unwrap()
                .iter()
                .any(|n| n["title"] == "Snapshot pin TTL exceeded")
            && (cl["table_telemetry"]["vector_recall_ratio"]
                .as_f64()
                .unwrap()
                - 0.96)
                .abs()
                < 1e-6
    );
    assert_subset(
        &cl,
        &j(
            r#"{"mode":"direct","agents":[{"node_id":"agent-mock-1","snapshot_pin_ttl_secs":1800,"disk":{"gc_adaptive_threshold_percent":85,"pending_free_segments":4},"replication":{"auto_seal":{"sealed_segments_total":5},"orphan_gc":{"pending_deletes":2},"last_reconcile":{"brake_triggered":{"reason":"cluster_unhealthy_ratio_exceeded"}}}}],"replica_groups":[{"term":4,"sub_quorum_fail_closed":true}],"tables":[{"name":"docs-vec","sparse_indexes":[{"metric":"BM25"}],"multi_vector_indexes":[{"compression":"RaBitQ4"}]}],"table_telemetry":{"vector_segments":2,"vector_compacted_delta_total":90,"vector_cold_lrc_segment_bytes":131072,"vector_spfresh_splits_total":6,"vector_rabitq4_fastscan_queries_total":15}}"#,
        ),
    );
    adm.run_cases(
        r#"
GET /console/api/user/catalog | 200 | - | {"buckets":["photos"]}
GET /console/api/ops/erasure | 200 | - | {"policy":"auto"}
GET /console/api/ops/telemetry?window=5m | 200 | - | {"window":"five_min"}
"#,
    )
    .await;
    h.shutdown().await
}

#[tokio::test]
async fn console_direct_csrf_origin_guards_and_audited_admin_ops() -> Result<()> {
    let tsvc = MockTableService::seeded_docs_vec();
    let h = DirectHarness::start("pw-direct-123", None, None, Some(tsvc.clone()), None).await?;
    let adm = Session::login_local(&h.origin, "pw-direct-123").await;

    let gc = r#"{"action":"gc_trigger","target_node_id":"agent-mock-1","mark_timeout_ms":5000,"dry_run":false}"#;
    let pb = format!(r#"{{"op":{gc}}}"#);
    for (p, o, c, b) in [
        (
            "/console/api/admin/ops/preview",
            None,
            Some(adm.csrf.as_str()),
            pb.as_str(),
        ),
        (
            "/console/api/admin/ops/preview",
            Some(h.origin.as_str()),
            Some("bad"),
            pb.as_str(),
        ),
        (
            "/console/api/autopilot/ask",
            None,
            Some(adm.csrf.as_str()),
            r#"{"question":"q"}"#,
        ),
        (
            "/console/api/autopilot/ask",
            Some(h.origin.as_str()),
            Some("bad"),
            r#"{"question":"q"}"#,
        ),
        (
            "/console/api/tables/docs-vec/hybrid-search",
            Some(h.origin.as_str()),
            None,
            r#"{"sparse_index":"bm25_body","text_query":"nvme"}"#,
        ),
    ] {
        assert_eq!(adm.post_raw(p, o, c, b).await, 401);
    }

    let prev = adm.post_j("/console/api/admin/ops/preview", &pb).await;
    assert_subset(
        &prev,
        &j(r#"{"expected_confirmation":"agent-mock-1","ttl_seconds":60}"#),
    );
    let tok = prev["confirmation_token"].as_str().unwrap();
    adm.run_cases(&format!(
        r#"
POST /console/api/admin/ops | 400 | {{"op":{gc},"confirmation_token":"{tok}","confirm_target":"wrong"}}
POST /console/api/admin/ops | 401 | {{"op":{gc},"confirmation_token":"v1.9999999999.bad.sig","confirm_target":"agent-mock-1"}}
"#
    ))
    .await;

    let ghex = "44".repeat(16);
    for op in [
        gc.to_owned(),
        r#"{"action":"repl_reconcile","target_node_id":"agent-mock-1"}"#.into(),
        r#"{"action":"node_cordon","target_node_id":"agent-mock-1","reason":"maint"}"#.into(),
        r#"{"action":"node_uncordon","target_node_id":"agent-mock-1","reason":"done"}"#.into(),
        format!(
            r#"{{"action":"repl_step_down","target_node_id":"agent-mock-1","group":"{ghex}","expected_term":4}}"#
        ),
        format!(
            r#"{{"action":"repl_promote","target_node_id":"agent-mock-1","group":"{ghex}","new_term":5,"min_required_order":120}}"#
        ),
        r#"{"action":"table_compact_vectors","table":"docs-vec","index_name":"emb_idx"}"#.into(),
    ] {
        assert_eq!(adm.exec_op(&op).await["ok"], true);
    }

    let audit: AuditListReply = adm
        .get("/console/api/admin/audit?after_seq=0&limit=32")
        .await
        .json()
        .unwrap();
    verify_audit_chain(&audit.entries, Some([0; 32]))?;
    assert!(
        h.agent.gc_runs.load(Ordering::Relaxed) == 1
            && h.agent.reconcile_calls.load(Ordering::Relaxed) == 1
            && h.agent.step_down_calls.load(Ordering::Relaxed) == 1
            && h.agent.promote_calls.load(Ordering::Relaxed) == 1
            && tsvc.state.lock().unwrap().compactions.len() == 1
            && audit.head_seq == 7
            && audit.entries[0].action == "gc_trigger"
    );
    h.shutdown().await
}

#[tokio::test]
async fn console_direct_table_search_hooks_sse_and_unconfigured_autopilot() -> Result<()> {
    let tsvc = MockTableService::seeded_docs_vec();
    let h = DirectHarness::start("pw-direct-123", None, None, Some(tsvc), None).await?;
    let adm = Session::login_local(&h.origin, "pw-direct-123").await;
    let hits = Arc::new(Mutex::new(Vec::new()));
    let (haddr, hsrv) = start_mock_webhook_server(hits.clone()).await;

    adm.run_cases(&format!(
        r#"
POST /console/api/tables/docs-vec/hybrid-search | 200 | {{"dense_index":"emb_idx","dense_vector":[0.1,0.2,0.3],"sparse_index":"bm25_body","text_query":"nvme","payload_filter":{{"Eq":{{"attribute":"tenant","value":"acme"}}}},"top_k":5,"explain":true}} | {{"items":[{{"dense_rank":1}}],"plan":{{"execution_path":"PayloadPreFilterExact"}}}}
POST /console/api/tables/docs-vec/multivec-search | 200 | {{"index_name":"mv_colbert","query_vectors":[[0.5,0.5],[0.1,0.9]],"top_k":5,"explain":true}} | {{"plan":{{"execution_path":"MultiVectorMaxSim"}}}}
GET /console/api/autopilot/status | 200 | - | {{"enabled":false,"configured":false,"standalone":true,"mode":"disabled"}}
GET /console/api/autopilot/prescriptions | 200 | - | {{"configured":false}}
POST /console/api/autopilot/decide | 503 | {{}}
POST /console/api/autopilot/ask | 503 | {{"question":"why?"}}
POST /console/api/autopilot/tickets | 503 | {{"cluster":"p","zone":"a","subject":"n1","event_type":"io.gamja.disk.io_slow","severity":"warning","summary":"s"}}
POST /console/api/autopilot/approvals/card-1/approve | 503 | {{}}
POST /console/api/autopilot/approvals/card-1/reject | 503 | {{"reason":"no"}}
POST /console/api/autopilot/mode | 503 | {{"mode":"auto_approve"}}
POST /console/api/hooks | 503 | {{"id":"slack-test","name":"Slack","preset":"slack","url":"http://{haddr}/hook","secret":"whsec_super_secret_4321","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}}}}
POST /console/api/hooks/test | 503 | {{"hook_id":"slack-test"}}
POST /console/api/hooks/slack-test/delete | 503 | {{}}
POST /console/api/hooks/test | 200 | {{"hook":{{"id":"slack-test","name":"Slack","preset":"slack","url":"http://{haddr}/hook","secret":"whsec_super_secret_4321","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":[],"min_severity":"info","subjects":[]}}}}}} | {{"ok":true}}
"#
    ))
    .await;

    let sse_resp = adm.get("/console/api/events/stream?once=1").await;
    let sse = sse_resp.text().unwrap();
    assert!(
        hits.lock().unwrap()[0]
            .0
            .as_deref()
            .is_some_and(|s| s.starts_with("sha256="))
            && (sse.contains("cloudevent") || sse.contains(": connected"))
    );
    hsrv.abort();
    h.shutdown().await
}

#[tokio::test]
async fn console_direct_mode_fails_closed_503_on_control_plane_without_controller() -> Result<()> {
    let h = DirectHarness::start("pw-direct-503", None, None, None, None).await?;
    let adm = Session::login_local(&h.origin, "pw-direct-503").await;
    adm.run_cases(
        r#"
GET /console/api/ops/telemetry?window=5m | 200 | - | {"window":"five_min"}
GET /console/api/ops/doctor | 200
GET /console/api/ops/preflight | 200
GET /console/api/ops/erasure | 200 | - | {"policy":"auto"}
GET /console/api/admin/shield/status | 503
POST /console/api/admin/shield/policy | 503 | {"expected_policy_revision":0,"policy":{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":24,"min_burst_bytes":524288,"window_secs":20,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":3600,"exempt_principals":[],"exempt_buckets":[]}}
POST /console/api/admin/shield/worm/seal | 503 | {"lock_id":"worm-1","scope":"bucket:docs","snapshot_id":"snap-1","base_generation":1,"retain_secs":3600,"principal_id":"alice","reason":"test"}
POST /console/api/admin/shield/worm/restore | 503 | {"lock_id":"worm-1","reason":"verify"}
POST /console/api/admin/shield/quarantine | 503 | {"principal_id":"alice","reason":"burst"}
POST /console/api/admin/shield/unquarantine | 503 | {"principal_id":"alice"}
GET /console/api/admin/auth/config | 503
PUT /console/api/admin/auth/config | 503 | {"settings":{"expected_revision":0,"change":{"scim":{"enabled":false}}}}
POST /console/api/admin/auth/scim/rotate | 503 | {}
GET /console/api/ops/quotas | 503
POST /console/api/ops/quotas | 503 | {"tenant_id":"bucket-a","soft_bytes":1000,"hard_bytes":2000,"max_iops":100,"max_bandwidth_bps":1000,"warn_at_pct":80}
GET /console/api/ops/ilm | 503
POST /console/api/ops/ilm | 503 | {"policy_id":"ilm-1","dataset":"bucket-a","rules":[{"id":"r1","prefix":"logs/","action":{"action":"expire","after_days":7},"enabled":true}],"updated_at_ms":1}
GET /console/api/ops/backups/schedules | 503
POST /console/api/ops/backups/schedules | 503 | {"schedule_id":"sched-1","dataset":"bucket-a","interval_secs":3600,"keep_last":7,"max_age_secs":604800,"enabled":true}
GET /console/api/events/outbox | 503
GET /console/api/hooks | 503
POST /console/api/hooks | 503 | {"id":"h1","name":"H1","preset":"webhook","url":"http://127.0.0.1:9999/hook","enabled":true,"dedup_window_secs":0,"filter":{"event_types":[],"min_severity":"info","subjects":[]}}
POST /console/api/hooks/h1/delete | 503 | {}
GET /console/api/hooks/dlq | 503
POST /console/api/hooks/dlq/entry-1/replay | 503 | {}
"#,
    )
    .await;
    h.shutdown().await
}

#[tokio::test]
async fn console_live_autopilot_proxy_admin_audit_telemetry_bands_and_outage() -> Result<()> {
    let cap = Arc::new(Mutex::new(Vec::new()));
    let mut h =
        DirectHarness::start("console-pw-auth-123", None, None, None, Some(cap.clone())).await?;
    let adm = Session::login_local(&h.origin, "console-pw-auth-123").await;

    adm.run_cases(
        r#"
GET /console/api/autopilot/status | 200 | - | {"fast_model":"qwen2.5-7b"}
GET /console/api/autopilot/prescriptions | 200 | - | {"total":1}
POST /console/api/autopilot/decide | 200 | {"subject":"rg-1","kind":"quorum"} | {"prescription":{"prescription_id":"rx-000002"}}
POST /console/api/autopilot/tickets | 200 | {"cluster":"p","zone":"a","subject":"n1","event_type":"io.gamja.disk.io_slow","severity":"critical","summary":"p99"} | {"pending_count":1}
POST /console/api/autopilot/ask | 200 | {"question":"slow?"} | {"answer":"Standalone gamja-autopilot diagnosed NVMe queue depth."}
POST /console/api/autopilot/approvals/card-000001/approve | 200 | {} | {"card":{"decided_by":"admin"}}
POST /console/api/autopilot/approvals/card-000002/reject | 200 | {"reason":"false"} | {"card":{"status":"rejected"}}
POST /console/api/autopilot/mode | 200 | {"mode":"advisory"} | {"tier2_approval_mode":"advisory"}
POST /console/api/autopilot/approvals/bad$id/approve | 400 | {}
"#,
    )
    .await;
    assert!(
        cap.lock().unwrap().len() == 8
            && cap.lock().unwrap().iter().all(|(_, _, a, _)| a.is_none())
    );

    for p in [
        "/console/api/cluster/snapshot",
        "/console/api/ops/telemetry",
    ] {
        let b = adm.get_j(p).await;
        assert!(
            b["latency_histogram"].as_array().unwrap().len() == 64
                && [
                    "read_write_series",
                    "qos_pipe",
                    "micro_stores",
                    "capacity_waterfall",
                    "elastic_memory",
                    "workload_mix"
                ]
                .iter()
                .all(|k| !b[k].is_null())
        );
    }

    if let Some(ap_h) = h.ap_handle.take() {
        ap_h.abort();
        let _ = ap_h.await;
    }
    adm.run_cases("GET /console/api/autopilot/status | 503")
        .await;
    h.shutdown().await
}

#[tokio::test]
async fn console_external_auth_oidc_saml_scim_and_role_authz() -> Result<()> {
    let cap = Arc::new(Mutex::new(Vec::new()));
    let mode = MockOidcMode {
        sub: "viewer-user".into(),
        gamja_role: "viewer".into(),
        nonce: None,
    };
    let (iss, idp_h) = start_mock_oidc_idp(mode).await;
    let h = TlsClusterHarness::start_with_autopilot("console-pw-auth-123", None, false, Some(cap))
        .await?;
    let adm = Session::login_local(&h.origin, "console-pw-auth-123").await;
    let saml = format!(
        r#"<EntityDescriptor xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://idp.example.com/saml\"><IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"http://127.0.0.1:9443/sso\"/></IDPSSODescriptor></EntityDescriptor>"#,
        rs256::SAML_CERT_B64
    );

    assert_eq!(
        adm.req(
            transport::http_client::Method::PUT,
            "/console/api/admin/auth/config",
            Some(&h.origin),
            None,
            Some("{}")
        )
        .await
        .status,
        401
    );
    let trust = trust_oidc_tags_policy();
    let viewer_pol = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListAllMyBuckets"], "Resource": "*"}]
    })
    .to_string();
    let admin_pol = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
    })
    .to_string();
    adm.run_cases(&format!(
        r#"
GET /auth/rbac | 404
GET /auth/directory | 404
POST /auth/mapping | 404 | {{}}
GET /console/api/admin/auth/config | 200 | - | {{"oidc":{{"enabled":false}},"scim":{{"scim_endpoint":"{}/scim/v2"}}}}
POST /console/api/admin/auth/oidc/test | 400 | {{"issuer_url":"ftp://bad"}}
POST /console/api/admin/auth/oidc/test | 200 | {{"issuer_url":"{iss}"}} | {{"jwks_uri":"{iss}/jwks"}}
PUT /console/api/admin/auth/config | 200 | {{"replace_issuers":[{{"name":"k8s-prod","issuer_url":"{iss}","audiences":["gamja-sts"],"allowed_algorithms":["RS256"],"enabled":true}}]}} | {{"revision":0}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":0,"change":{{"oidc":{{"enabled":true,"preset":"okta","issuer_url":"{iss}","client_id":"console-client","client_secret":"oidc-secret-9876"}}}}}}}} | {{"revision":1}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":1,"change":{{"saml":{{"enabled":true,"idp_metadata_xml":"{saml}","sp_entity_id":"urn:gamja:c1"}}}}}}}} | {{"revision":2}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":2,"change":{{"scim":{{"enabled":true}}}}}}}} | {{"oidc":{{"client_secret_masked":"****9876"}}}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":3,"change":{{"oidc":{{"enabled":true,"preset":"okta","issuer_url":"{iss}","client_id":"console-client","client_secret":null}}}}}}}} | {{"revision":4}}
PUT /console/api/admin/auth/config | 200 | {{"settings":{{"expected_revision":4,"change":{{"saml":{{"enabled":true,"idp_metadata_xml":"{saml}","sp_entity_id":"urn:gamja:c2"}}}}}}}} | {{"oidc":{{"client_secret_masked":"****9876"}},"saml":{{"sp_entity_id":"urn:gamja:c2"}}}}
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
"#,
        h.origin,
        serde_json::json!({
            "namespace": "root",
            "name": "viewer",
            "trust_policy_json": trust,
            "inline_policy_json": viewer_pol,
            "max_session_secs": 3600,
            "enabled": true
        }),
        serde_json::json!({
            "namespace": "root",
            "name": "cluster-admin",
            "trust_policy_json": trust,
            "inline_policy_json": admin_pol,
            "allow_console_admin": true,
            "max_session_secs": 3600,
            "enabled": true
        }),
    ))
    .await;

    let scim_tok = adm
        .post_j("/console/api/admin/auth/scim/rotate", "{}")
        .await["token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(scim_tok.starts_with("scim_"));
    for (tok, c) in [("bad", 401), (scim_tok.as_str(), 200)] {
        assert_eq!(
            adm.client
                .send(
                    transport::http_client::HttpRequest::get(format!("{}/scim/v2/Users", h.origin))
                        .header("Authorization", &format!("Bearer {tok}"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status,
            c
        );
    }

    // Public Console PUT boundary must reject caller-supplied SCIM bearer tokens or bootstrap_secrets
    // and leave the rotated SCIM token intact.
    let attacker_tok = "scim_attacker_supplied_token_0123456789";
    adm.run_cases(&format!(
        r#"
PUT /console/api/admin/auth/config | 400 | {{"settings":{{"expected_revision":6,"change":{{"scim":{{"enabled":true,"static_bearer_token":"{attacker_tok}"}}}}}}}}
PUT /console/api/admin/auth/config | 400 | {{"settings":{{"expected_revision":6,"change":{{"scim":{{"enabled":true}}}},"bootstrap_secrets":{{"scim_static_bearer_token":"{attacker_tok}"}}}}}}
"#
    ))
    .await;
    for (tok, c) in [(attacker_tok, 401), (scim_tok.as_str(), 200)] {
        assert_eq!(
            adm.client
                .send(
                    transport::http_client::HttpRequest::get(format!("{}/scim/v2/Users", h.origin))
                        .header("Authorization", &format!("Bearer {tok}"))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status,
            c
        );
    }

    let viewer_jwt = sign_tenant_jwt(&iss, "viewer-user", "viewer", "v");
    let viewer = Session::login_web_identity_role(
        &h,
        "arn:gamja:iam::root:role/viewer",
        &viewer_jwt,
        "viewer-user",
    )
    .await;
    viewer
        .run_cases(
            r#"
GET /console/api/autopilot/status | 403
GET /console/api/autopilot/prescriptions | 403
POST /console/api/autopilot/decide | 403 | {}
POST /console/api/autopilot/tickets | 403 | {"subject":"n1","event_type":"t","summary":"s"}
POST /console/api/autopilot/ask | 403 | {"question":"s"}
POST /console/api/autopilot/approvals/c1/approve | 403 | {}
POST /console/api/autopilot/approvals/c1/reject | 403 | {"reason":"no"}
POST /console/api/autopilot/mode | 403 | {"mode":"manual_only"}
GET /console/api/admin/auth/config | 403
PUT /console/api/admin/auth/config | 403 | {}
POST /console/api/admin/auth/oidc/test | 403 | {"issuer_url":"http://x"}
POST /console/api/admin/auth/scim/rotate | 403
GET /console/api/user/tables | 403
"#,
        )
        .await;

    let oadm_jwt = sign_tenant_jwt(&iss, "oidc-sre-admin", "root", "adm");
    let oadm = Session::login_web_identity_role(
        &h,
        "arn:gamja:iam::root:role/cluster-admin",
        &oadm_jwt,
        "oidc-sre-admin",
    )
    .await;
    oadm.run_cases("GET /console/api/autopilot/status | 200\nPOST /console/api/autopilot/mode | 200 | {\"mode\":\"advisory\"} | {\"tier2_approval_mode\":\"advisory\"}\nGET /console/api/snapshot | 200").await;

    idp_h.abort();
    h.shutdown().await
}

#[tokio::test]
async fn console_replays_max_length_hook_dlq_ids_on_both_routes() -> Result<()> {
    use contracts::{events::MAX_HOOK_DLQ_ENTRY_ID_BYTES, validation::MAX_IDENTIFIER_BYTES};

    let fx = TenantClusterFixture::start().await?;
    let seed = |entry_id: &str| {
        let mut dlq = fx.h.dlq.lock().unwrap();
        let entry = dlq.iter_mut().find(|e| e.entry_id == entry_id).unwrap();
        // Keep the tenant prefix on user hooks and exercise both decimal widths.
        entry
            .hook_id
            .push_str(&"h".repeat(MAX_IDENTIFIER_BYTES - entry.hook_id.len()));
        entry.entry_id = format!("outbox-{}-{}-{}", u64::MAX, u64::MAX, entry.hook_id);
        assert_eq!(entry.entry_id.len(), MAX_HOOK_DLQ_ENTRY_ID_BYTES);
        entry.entry_id.clone()
    };
    let admin_id = seed("dlq-admin");
    let user_id = seed("dlq-a");
    fx.b.run_cases(&format!(
        "POST /console/api/user/webhooks/dlq/{user_id}/replay | 403 | {{}}"
    ))
    .await;
    for (session, base, id) in [
        (&fx.adm, "/console/api/hooks", admin_id),
        (&fx.a, "/console/api/user/webhooks", user_id),
    ] {
        let list = session.get(&format!("{base}/dlq")).await;
        assert_eq!(list.status.as_u16(), 200);
        assert!(
            j(list.text().unwrap())["entries"]
                .as_array()
                .unwrap()
                .iter()
                .any(|e| e["entry_id"] == id)
        );
        session
            .run_cases(&format!(
                r#"
POST {base}/dlq/{id}x/replay | 400 | {{}}
POST {base}/dlq/bad!id/replay | 400 | {{}}
POST {base}/{id}/delete | 400 | {{}}
POST {base}/dlq/{id}/replay | 200 | {{}} | {{"status":"delivered","delivery_id":"deliv-{id}"}}
"#,
            ))
            .await;
    }
    fx.shutdown().await
}

#[tokio::test]
async fn console_user_space_anon_csrf_origin_and_webhook_dlq_isolation() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    check_anon(
        &fx.h.origin,
        &[
            ("/console/api/user/endpoints", 401),
            ("/console/api/user/tables", 401),
            ("/console/api/user/volumes", 401),
            ("/console/api/user/webhooks", 401),
            ("/console/api/admin/branches", 401),
            ("/console/api/admin/projections", 401),
            ("/console/api/admin/autorag", 401),
        ],
    )
    .await;
    for (p, body) in [
        (
            "/console/api/user/sts/credentials",
            r#"{"duration_secs":900}"#,
        ),
        (
            "/console/api/user/branches",
            r#"{"branch_id":"exp/x","scope":{"kind":"bucket","target":"bucket-a"}}"#,
        ),
        (
            "/console/api/user/projections/create",
            r#"{"projection_id":"p1","export_path":"/s3/a","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}"#,
        ),
        (
            "/console/api/user/autorag/create",
            r#"{"policy_id":"r1","source_bucket":"bucket-a","target_table":"team_a_rag"}"#,
        ),
    ] {
        assert!(
            matches!(
                fx.adm
                    .post_raw(p, Some(&fx.h.origin), Some("bad"), body)
                    .await,
                401 | 403
            ) && matches!(
                fx.adm
                    .post_raw(p, Some("https://evil.example"), Some(&fx.adm.csrf), body)
                    .await,
                401 | 403
            )
        );
    }

    let mk_h = |id: &str, et: &str, subjects_json: &str| {
        format!(
            r#"{{"id":"{id}","name":"{id}","preset":"webhook","url":"{}","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["{et}"],"min_severity":"info","subjects":{subjects_json}}}}}"#,
            fx.hurl
        )
    };
    let spoof_scope = format!(
        r#"{{"id":"spoof","name":"spoof","preset":"webhook","url":"{}","enabled":true,"dedup_window_secs":0,"filter":{{"event_types":["object.created"],"min_severity":"info","subjects":["bucket-a/*"],"tenant_scope":"{}"}}}}"#,
        fx.hurl, fx.b.principal
    );
    fx.b.run_cases(&format!(
        "POST /console/api/user/webhooks | 200 | {} | {{\"id\":\"hook-b\",\"filter\":{{\"subjects\":[\"bucket-b/*\"],\"tenant_scope\":\"{}\"}}}}",
        mk_h("hook-b", "object.*", "[]"),
        fx.b.principal
    ))
    .await;
    fx.a.run_cases(&format!(
        r#"
POST /console/api/user/webhooks | 403 | {}
POST /console/api/user/webhooks | 403 | {}
POST /console/api/user/webhooks | 403 | {}
POST /console/api/user/webhooks | 403 | {}
POST /console/api/user/webhooks | 403 | {}
POST /console/api/user/webhooks | 403 | {}
POST /console/api/user/webhooks | 403 | {}
POST /console/api/user/webhooks | 200 | {} | {{"id":"hook-a","filter":{{"subjects":["bucket-a/*"],"tenant_scope":"{}"}}}}
POST /console/api/user/webhooks | 200 | {} | {{"id":"hook-a-prefix","filter":{{"subjects":["bucket-a/logs/*"],"tenant_scope":"{}"}}}}
POST /console/api/user/webhooks/hook-a-prefix/delete | 200 | {{}}
GET /console/api/user/webhooks | 200 | - | {{"hooks":[{{"id":"hook-a","filter":{{"subjects":["bucket-a/*"]}}}}]}}
GET /console/api/user/webhooks/dlq | 200 | - | {{"entries":[{{"entry_id":"dlq-a"}}]}}
GET /console/api/admin/branches | 401|403
GET /console/api/admin/projections | 401|403
GET /console/api/admin/autorag | 401|403
GET /console/api/admin/shield/status | 401|403
POST /console/api/user/webhooks/test | 200 | {{"hook_id":"hook-a"}}
POST /console/api/user/webhooks/hook-b/delete | 403|404 | {{}}
POST /console/api/user/webhooks/dlq/dlq-b/replay | 403 | {{}}
POST /console/api/user/webhooks/dlq/dlq-a/replay | 200 | {{}} | {{"status":"delivered"}}
POST /console/api/user/webhooks/hook-a/delete | 200 | {{}}
"#,
        mk_h("bad", "cluster.degraded", "[]"),
        mk_h("u.0000000000000000.x", "object.created", "[]"),
        mk_h("cross-b", "object.created", r#"["bucket-b/*"]"#),
        mk_h("wild-star", "object.created", r#"["*"]"#),
        mk_h("wild-prefix", "object.created", r#"["bucket-*"]"#),
        spoof_scope,
        mk_h("no-tables", "table.item.put", "[]"),
        mk_h("hook-a", "object.*", "[]"),
        fx.a.principal,
        mk_h("hook-a-prefix", "object.created", r#"["bucket-a/logs/*"]"#),
        fx.a.principal,
    ))
    .await;
    fx.shutdown().await
}

#[tokio::test]
async fn console_user_space_sts_credentials_presign_and_authority_revoke() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    fx.a.run_cases(
        r#"
POST /console/api/user/sts/credentials | 400 | {"duration_secs":60,"scope":"all"}
POST /console/api/user/objects/presign | 400 | {"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":10}
"#,
    )
    .await;

    let s3_sts = fx
        .adm
        .post_j(
            "/console/api/user/sts/credentials",
            r#"{"duration_secs":3600,"scope":"s3","role_session_name":"ci"}"#,
        )
        .await;
    let s3_ak = s3_sts["access_key_id"].as_str().unwrap().to_owned();
    let s3_sk = s3_sts["secret_access_key"].as_str().unwrap().to_owned();
    let s3_tok = s3_sts["session_token"].as_str().unwrap().to_owned();
    let ddb_sts = fx
        .adm
        .post_j(
            "/console/api/user/sts/credentials",
            r#"{"duration_secs":1800,"scope":"dynamodb","role_session_name":"ci-ddb"}"#,
        )
        .await;
    let ddb_ak = ddb_sts["access_key_id"].as_str().unwrap().to_owned();

    let authority = fx.h.node.authority().unwrap();
    let s3_sess = authority
        .signing_session(&s3_ak)
        .await?
        .expect("Console S3 STS key must validate in Authority::signing_session");
    let ddb_sess = authority
        .signing_session(&ddb_ak)
        .await?
        .expect("Console DynamoDB STS key must validate in Authority::signing_session");
    let bearer_a_ak = fx.a.access_key_id.clone().unwrap();
    let bearer_a_sess = authority
        .signing_session(&bearer_a_ak)
        .await?
        .expect("WebIdentity RoleSession key must validate in Authority::signing_session");
    assert!(
        s3_ak.starts_with("ASIA")
            && s3_sess.credential.secret_key.expose_secret() == s3_sk
            && s3_sess.credential.session_token.as_deref() == Some(s3_tok.as_str())
            && s3_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-a/hello.txt")?
            && bearer_a_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-a/hello.txt")?
            && !bearer_a_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-b/hello.txt")?
            && !bearer_a_sess.allows(
                "dynamodb:GetItem",
                "arn:aws:dynamodb:us-east-1:0:table/team_b_docs"
            )?
            && bearer_a_sess.allows(
                "dynamodb:GetItem",
                "arn:aws:dynamodb:us-east-1:0:table/team_a_docs"
            )?
            && !ddb_sess.allows("s3:GetObject", "arn:aws:s3:::bucket-a/hello.txt")?
            && fx
                .a
                .post_j(
                    "/console/api/user/objects/presign",
                    r#"{"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#
                )
                .await["url"]
                .as_str()
                .unwrap()
                .contains("X-Amz-Signature=")
    );

    fx.adm
        .run_cases(&format!(
            r#"POST /auth/revoke | 204 | {{"access_key_id":"{s3_ak}"}}"#
        ))
        .await;
    assert!(authority.signing_session(&s3_ak).await?.is_none());
    fx.adm
        .run_cases(
            r#"POST /console/api/user/sts/credentials | 200 | {"duration_secs":900,"scope":"s3"}"#,
        )
        .await;
    fx.shutdown().await
}

#[tokio::test]
async fn console_user_space_objects_files_registry_tables_and_volumes_isolation() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    // The console peer role is read-only on the `registry` state namespace
    // (transport::server::rbac), so a permitted user's repository create is
    // denied by the storage backend. That denial is reported as 403, never
    // masked as an unavailable (503) registry.
    fx.a.run_cases(&format!(
        r#"
GET /console/api/user/endpoints | 200 | - | {{"s3":"https://s3.wave25.test"}}
GET /console/api/user/objects/summary?bucket=bucket-a | 200 | - | {{"soft_bytes":1000000}}
GET /console/api/user/objects/summary?bucket=bucket-b | 403
POST /console/api/user/objects/copy | 200 | {{"source_bucket":"bucket-a","source_key":"hello.txt","dest_bucket":"bucket-a","dest_key":"hello-copy.txt"}}
POST /console/api/user/files/rename | 400 | {{"share":"share-a","path":"notes/v1.txt","target":"../escape.txt"}}
POST /console/api/user/files/rename | 200 | {{"share":"share-a","path":"notes/v1.txt","target":"notes/v2.txt"}}
POST /console/api/user/registry/repositories | 403 | {{"repository":"team-a/app"}}
POST /console/api/user/registry/repositories | 403 | {{"repository":"team-b/app"}}
POST /console/api/user/tables | 200 | {{"name":"team_a_docs","partition_key":{{"name":"pk","kind":"S"}},"sort_key":{{"name":"sk","kind":"S"}},"vector_indexes":[{{"name":"emb_idx","vector_attr":"emb","dimension":4,"metric":"cosine","quantization":"f32"}}],"multi_vector_indexes":[{{"name":"mv_idx","attribute":"mv","dimensions":4,"metric":"cosine"}}]}}
POST /console/api/user/tables/team_a_docs/items/put | 200 | {{"item":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}},"title":{{"S":"hello"}},"old":{{"BOOL":true}},"exact":{{"N":"9007199254740993.125"}},"blobs":{{"BS":["AQ=="]}},"emb":{{"V":[0.1,0.2,0.3,0.4]}}}}}}
POST /console/api/user/tables/team_a_docs/items/query | 200 | {{"mode":"get","pk":"doc-1","sk":"v1"}} | {{"count":1}}
POST /console/api/user/tables/team_a_docs/items/update | 200 | {{"key":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}}}},"set":{{"title":{{"S":"u"}}}},"remove":["old"]}} | {{"attributes":{{"title":{{"S":"u"}},"exact":{{"N":"9007199254740993.125"}},"blobs":{{"BS":["AQ=="]}}}}}}
POST /console/api/user/tables/team_a_docs/hybrid-search | 200 | {{"dense_index":"emb_idx","dense_vector":[0.1,0.2,0.3,0.4],"top_k":5}}
POST /console/api/user/tables/team_a_docs/multivec-search | 200 | {{"index_name":"mv_idx","query_vectors":[[0.1,0.2,0.3,0.4]],"top_k":5}}
GET /console/api/user/volumes | 200 | - | {{"volumes":[{{"id":"{VOL_A_ID}","mount_state":"attached"}}]}}
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 403
"#
    ))
    .await;

    // Read-only owner (`team-b` only has `volumes:get` on VOL_B_ID) can view volumes/snapshots
    // but MUST be denied snapshot creation and restore (RBAC bypass regression guard).
    fx.b.run_cases(&format!(
        r#"
GET /console/api/user/volumes | 200 | - | {{"volumes":[{{"id":"{VOL_B_ID}"}}]}}
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 200
POST /console/api/user/volumes/{VOL_B_ID}/snapshots | 403 | {{"name":"ro-denied"}}
POST /console/api/user/volumes/{VOL_B_ID}/snapshots/snap-1/restore | 403 | {{}}
"#
    ))
    .await;

    assert!(
        fx.h.objects
            .head_object(DatasetId(11), "hello-copy.txt")
            .is_ok()
            && fx.h.files.lookup(2, "v2.txt").is_ok()
            && fx.a.get_j("/console/api/user/tables").await["tables"]
                .as_array()
                .unwrap()
                .len()
                == 1
            && fx.b.get_j("/console/api/user/tables").await["tables"]
                .as_array()
                .unwrap()
                .is_empty()
    );
    fx.b.run_cases(
        r#"POST /console/api/user/tables/team_a_docs/items/query | 403 | {"mode":"scan","limit":10}"#,
    )
    .await;
    let sid =
        fx.a.post_j(
            &format!("/console/api/user/volumes/{VOL_A_ID}/snapshots"),
            r#"{"name":"snap-1"}"#,
        )
        .await["snap_id"]
            .as_str()
            .unwrap()
            .to_owned();
    // Live restore while volume is still Attached MUST fail closed with 409 Conflict!
    fx.a.run_cases(&format!(
        r#"
POST /console/api/user/tables/team_a_docs/items/delete | 200 | {{"key":{{"pk":{{"S":"doc-1"}},"sk":{{"S":"v1"}}}}}}
POST /console/api/user/tables/team_a_docs/delete | 200 | {{}}
POST /console/api/user/volumes/{VOL_A_ID}/snapshots/{sid}/restore | 409 | {{}}
"#
    ))
    .await;
    // After detaching VOL_A_ID on the storage backend, snapshot restore succeeds cleanly.
    fx.h.branch_state
        .set_block_volume_status(VOL_A_ID, contracts::block::BlockVolumeStatus::Detached);
    fx.a.run_cases(&format!(
        r#"
POST /console/api/user/volumes/{VOL_A_ID}/snapshots/{sid}/restore | 200 | {{}} | {{"ok":true,"restored_sectors":1}}
"#
    ))
    .await;
    fx.shutdown().await
}

#[tokio::test]
async fn stack_branch_intake_denial_leaves_agent_members_untouched() -> Result<()> {
    use contracts::{
        branch::AsOfPoint,
        branch_rpc::{BranchRpcReq, BranchRpcResp},
        branch_stack::{CreateStackReq, MemberService, MemberSpec, stack_arn},
        iam_actions::{branch, s3},
    };

    let fx = TenantClusterFixture::start().await?;
    let req = CreateStackReq {
        name: "iam-stack".into(),
        as_of: AsOfPoint::Latest,
        members: vec![
            MemberSpec::new(MemberService::S3, "bucket-a"),
            MemberSpec::new(MemberService::S3, "bucket-b"),
        ],
    };
    let body = serde_json::to_string(&req).unwrap();
    let path = "/console/api/user/stack-branches";

    let full = (0..16)
        .map(|i| format!("k{i}=v"))
        .collect::<Vec<_>>()
        .join("&");
    for suffix in [
        format!("?{full}&cursor=next"),
        format!("?{full}&prefix=restricted"),
        "?cursor=a&%63ursor=b".into(),
        "?limit=1&limit=2".into(),
        "/get?name=a&name=b".into(),
    ] {
        let response = fx.a.get(&format!("{path}{suffix}")).await;
        assert_eq!(response.status, 400, "{suffix}");
        assert_eq!(fx.h.branch_state.stack_calls.load(Ordering::SeqCst), 0);
    }

    for (role, can_create, can_read_second, status, call_count) in [
        ("stack-no-create", false, true, 403, 0),
        ("stack-no-second-read", true, false, 403, 0),
        ("stack-full", true, true, 200, 1),
    ] {
        let mut grants = vec![serde_json::json!({
            "Effect": "Allow", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::bucket-a/*"
        })];
        if can_create {
            grants.push(serde_json::json!({
                "Effect":"Allow","Action":branch::LIST_BRANCHES,"Resource":stack_arn("", "root", "*")
            }));
            grants.push(serde_json::json!({
                "Effect": "Allow", "Action": branch::CREATE_BRANCH,
                "Resource": stack_arn("", "root", &req.name)
            }));
        }
        if can_read_second {
            grants.push(serde_json::json!({
                "Effect": "Allow", "Action": s3::GET_OBJECT, "Resource": "arn:gamja:s3:::bucket-b/*"
            }));
        }
        let policy = serde_json::json!({ "Version": "2012-10-17", "Statement": grants });
        fx.adm
            .run_cases(&format!(
                "POST /auth/v1/authz/roles | 200 | {}",
                serde_json::json!({
                    "namespace": "root",
                    "name": role,
                    "trust_policy_json": trust_oidc_tags_policy(),
                    "inline_policy_json": policy.to_string(),
                    "max_session_secs": 3600,
                    "enabled": true
                })
            ))
            .await;
        let jwt = sign_tenant_jwt(&fx.iss, role, "root", "a");
        let session = Session::login_web_identity_role(
            &fx.h,
            &format!("arn:gamja:iam::root:role/{role}"),
            &jwt,
            role,
        )
        .await;

        let response = session.post(path, &body).await;
        assert_eq!(
            response.status,
            status,
            "{role}: {}",
            response.text().unwrap()
        );
        assert_eq!(
            fx.h.branch_state.stack_calls.load(Ordering::SeqCst),
            call_count
        );
        let BranchRpcResp::Branches(members) =
            fx.h.branch_state
                .handle_branch(BranchRpcReq::ListBranches { scope: None })?
        else {
            panic!("expected member branches from mock agent");
        };
        assert_eq!(members.len(), call_count as usize * req.members.len());
        if can_create && can_read_second {
            let created: contracts::branch_stack::StackRef = response.json().unwrap();
            assert_eq!(created.owner_principal, role);
            assert_eq!(
                created
                    .members
                    .iter()
                    .map(|m| m.resource.as_str())
                    .collect::<Vec<_>>(),
                ["bucket-a", "bucket-b"]
            );
            use contracts::branch_stack::{Page, StackBranchError, StackRef};
            // Script an empty regional page followed by the matching stack.
            // The agent tests exercise the actual binary GSI continuation.
            const TOKEN: &str = "01HZKBM6KB0JKQJQRTW5YE1B8E";
            let expected = created.clone();
            *fx.h.branch_state.stack_list.lock().unwrap() = Some(Box::new(move |ctx, req| {
                assert_eq!(ctx.account, expected.account);
                assert_eq!(ctx.region, expected.region);
                assert_eq!(req.page.limit, Some(1));
                match (req.prefix.as_deref(), req.page.cursor.as_deref()) {
                    (Some("iam-"), None) => Ok(Page {
                        items: vec![],
                        next_cursor: Some(TOKEN.into()),
                    }),
                    (Some("iam-"), Some(TOKEN)) => Ok(Page {
                        items: vec![expected.clone()],
                        next_cursor: None,
                    }),
                    _ => Err(StackBranchError::InvalidArgument(
                        "invalid stack cursor".into(),
                    )),
                }
            }));
            let url = format!("{path}?limit=1&prefix=iam-");
            let first = session.get(&url).await;
            assert_eq!(first.status, 200, "{:?}", first.text());
            let page: Page<StackRef> = first.json().unwrap();
            assert!(page.items.is_empty());
            let token = page.next_cursor.unwrap();
            assert_eq!(token, TOKEN);
            for invalid in [
                format!("{url}&cursor=bad"),
                format!("{path}?limit=1&prefix=other&cursor={token}"),
            ] {
                assert_eq!(session.get(&invalid).await.status, 400);
            }
            let last = session.get(&format!("{url}&cursor={token}")).await;
            assert_eq!(last.status, 200);
            let page: Page<StackRef> = last.json().unwrap();
            assert_eq!(page.items, [created]);
            assert!(page.next_cursor.is_none());
        }
    }
    fx.shutdown().await
}

#[tokio::test]
async fn console_user_space_branches_projections_and_autorag_isolation() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    let store = fx.h.node.authority().unwrap().authz_store();
    store.record_bucket_owner("bucket-a", "tenant-a", "3:1")?;
    store.record_bucket_owner("bucket-b", "tenant-b", "4:1")?;
    fx.a.run_cases(
        r#"
POST /console/api/user/branches | 403 | {"branch_id":"tenant-a/x","scope":{"kind":"bucket","target":"bucket-b"}}
POST /console/api/user/branches | 200 | {"branch_id":"tenant-a/a-bucket","scope":{"kind":"bucket","target":"bucket-a"}} | {"status":"active"}
POST /console/api/user/projections/create | 403 | {"projection_id":"px","export_path":"/s3/b","source":{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}
POST /console/api/user/projections/create | 403 | {"projection_id":"px","export_path":"/oci/b","source":{"kind":"oci_repository_tag","repository":"team-b/app","reference":"latest"}}
POST /console/api/user/projections/create | 403 | {"projection_id":"px","export_path":"/s3/s","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":""},"rbac":{"owner_principal":"user-b","allowed_principals":[],"allow_read_roles":[],"allow_write_roles":[],"read_only_for_non_owners":true}}
POST /console/api/user/projections/create | 200 | {"projection_id":"proj-a-s3","export_path":"/s3/bucket-a","source":{"kind":"s3_bucket","bucket":"bucket-a","prefix":"ml/"},"mode":{"kind":"read_only"}} | {"copied_bytes":0}
POST /console/api/user/branches | 200 | {"branch_id":"tenant-a/oci-a","scope":{"kind":"namespace","target":"tenant-a"}} | {"status":"active"}
POST /console/api/user/projections/create | 200 | {"projection_id":"proj-a-oci","export_path":"/oci/a","source":{"kind":"oci_repository_tag","repository":"team-a/app","reference":"latest"},"mode":{"kind":"cow_branch_overlay","branch_id":"tenant-a/oci-a"}}
POST /console/api/user/autorag/create | 403 | {"policy_id":"rx","source_bucket":"bucket-b","target_table":"team_a_rag"}
POST /console/api/user/autorag/create | 403 | {"policy_id":"rx","source_bucket":"bucket-a","target_table":"team_b_rag"}
"#,
    )
    .await;

    let sec = "arn:gamja:iam::tenant-a:role/embed";
    let rag_resp = fx
        .a
        .post(
            "/console/api/user/autorag/create",
            &format!(
                r#"{{"policy_id":"rag-a","source_bucket":"bucket-a","prefix_filter":"docs/","target_table":"team_a_rag","chunk_tokens":512,"chunk_overlap":64,"sparse_bm25":true,"dense_embed":{{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","credentials":{{"secret_arn":"arn:gamja:secretsmanager:us-east-1:tenant-a:secret:embed","role_arn":"{sec}"}},"dimensions":1536}}}}"#
            ),
        )
        .await;
    let rag_txt = rag_resp.text().unwrap();
    let rag_list = fx.a.get("/console/api/user/autorag").await;
    // The role is supplied and checked again even when the reference is unchanged.
    let rag_updated = fx
        .a
        .post(
            "/console/api/user/autorag/upsert",
            r#"{"policy_id":"rag-a","source_bucket":"bucket-a","prefix_filter":"docs/","target_table":"team_a_rag","chunk_tokens":256,"chunk_overlap":32,"sparse_bm25":true,"dense_embed":{"endpoint_url":"https://api.example.com/v1/embeddings","model":"text-embedding-3-small","credentials":{"secret_arn":"arn:gamja:secretsmanager:us-east-1:tenant-a:secret:embed","role_arn":"arn:gamja:iam::tenant-a:role/embed"},"dimensions":1536}}"#,
        )
        .await;
    let rag_updated_txt = rag_updated.text().unwrap();
    assert!(
        !rag_txt.contains(sec)
            && rag_txt.contains(":secret:embed")
            && !rag_updated_txt.contains(sec)
            && rag_updated_txt.contains(":secret:embed")
            && !rag_list.text().unwrap().contains(sec)
            && fx.b.get_j("/console/api/user/branches").await["branches"]
                .as_array()
                .unwrap()
                .is_empty()
            && fx.b.get_j("/console/api/user/projections").await["projections"]
                .as_array()
                .unwrap()
                .is_empty()
            && fx.b.get_j("/console/api/user/autorag").await["policies"]
                .as_array()
                .unwrap()
                .is_empty()
            && fx
                .b
                .req_with_headers(
                    transport::http_client::Method::GET,
                    "/console/api/user/tables",
                    &[(contracts::headers::BRANCH, "tenant-a/a-bucket")],
                    None,
                )
                .await
                .status
                == 403
    );
    fx.b.run_cases(
        r#"
POST /console/api/user/branches/diff | 403 | {"source_branch":"tenant-a/a-bucket","target_branch":"main"}
POST /console/api/user/branches/delete | 403 | {"branch_id":"tenant-a/a-bucket"}
POST /console/api/user/projections/proj-a-s3/delete | 403 | {}
GET /console/api/user/autorag/rag-a | 403
POST /console/api/user/autorag/rag-a/dlq/replay | 403 | {}
POST /console/api/user/autorag/rag-a/delete | 403 | {}
"#,
    )
    .await;

    fx.adm
        .run_cases(
            r#"
POST /console/api/admin/branches | 200 | {"branch_id":"admin/r1","scope":{"kind":"namespace","target":"global"}}
POST /console/api/admin/branches/merge | 200 | {"source_branch":"admin/r1","target_branch":"main","strategy":"fail_on_conflict","merge_id":"admin-r1-merge"} | {"merge_id":"admin-r1-merge","strategy":"fail_on_conflict","applied":0,"skipped":0,"conflicts":[]}
POST /console/api/admin/branches/delete | 200 | {"branch_id":"admin/r1"}
POST /console/api/admin/projections/create | 200 | {"projection_id":"proj-admin","export_path":"/admin/s","source":{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}
POST /console/api/admin/projections/proj-admin/delete | 200 | {}
POST /console/api/admin/autorag | 200 | {"policy_id":"rag-adm","source_bucket":"bucket-b","target_table":"team_b_rag"}
POST /console/api/admin/autorag/rag-adm/dlq/replay | 200 | {}
POST /console/api/admin/autorag/rag-adm/delete | 200 | {}
"#,
        )
        .await;
    fx.a.run_cases(
        r#"
POST /console/api/user/branches/delete | 200 | {"branch_id":"tenant-a/a-bucket"}
POST /console/api/user/projections/proj-a-s3/delete | 200 | {}
POST /console/api/user/projections/proj-a-oci/delete | 200 | {}
POST /console/api/user/branches/delete | 200 | {"branch_id":"tenant-a/oci-a"}
POST /console/api/user/autorag/rag-a/delete | 200 | {}
"#,
    )
    .await;
    fx.shutdown().await
}

#[tokio::test]
async fn console_security_shield_policy_worm_and_quarantine_enforcement() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    let bearer_a_ak = fx.a.access_key_id.clone().unwrap();
    let authority = fx.h.node.authority().unwrap();

    let pol_raw = r#"{"enabled":true,"compression_ratio_floor":0.95,"min_burst_ops":24,"min_burst_bytes":524288,"window_secs":20,"auto_worm_freeze":true,"auto_quarantine_principal":true,"worm_retain_secs":3600,"exempt_principals":["svc:backup"],"exempt_buckets":["cold-archive"]}"#;
    let new_pol: ShieldPolicy = serde_json::from_str(pol_raw).unwrap();
    assert_eq!(
        fx.adm
            .post_raw(
                "/console/api/admin/shield/policy",
                Some(&fx.h.origin),
                None,
                &serde_json::to_string(&ShieldPolicy::default()).unwrap()
            )
            .await,
        401
    );
    fx.adm
        .run_cases(&format!(
            r#"
POST /console/api/admin/shield/policy | 200 | {{"expected_policy_revision":0,"policy":{pol_raw}}}
POST /console/api/admin/shield/worm/seal | 200 | {{"lock_id":"worm-42","scope":"bucket:bucket-a","snapshot_id":"snap-42","base_generation":42,"retain_secs":3600,"principal_id":"{}","reason":"burst"}}
POST /console/api/admin/shield/worm/restore | 200 | {{"lock_id":"worm-42","target_scope":"bucket:bucket-a","target_generation":42,"reason":"clean"}}
"#,
            fx.a.principal
        ))
        .await;
    fx.a.run_cases(&format!(
        r#"POST /console/api/admin/shield/quarantine | 401|403 | {{"principal_id":"{}","reason":"x"}}"#,
        fx.b.principal
    ))
    .await;

    fx.adm
        .run_cases(&format!(
            r#"POST /console/api/admin/shield/quarantine | 200 | {{"principal_id":"{}","reason":"burst","incident_id":"inc-1","worm_lock_id":"worm-42"}}"#,
            fx.a.principal
        ))
        .await;
    // The admin binary persists the quarantine in the controller-backed shield table; the user
    // binary observes it through its own canonical security sync (1s jittered cadence).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let blk = loop {
        let resp =
            fx.a.post(
                "/console/api/user/objects/presign",
                r#"{"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#,
            )
            .await;
        if resp.status == 403 || std::time::Instant::now() >= deadline {
            break resp;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert!(
        fx.adm
            .get("/console/api/admin/shield/status")
            .await
            .json::<ShieldStatusReply>()
            .unwrap()
            .policy
            == new_pol
            && blk.status == 403
            && blk.text().unwrap().contains(contracts::QUARANTINED_MSG)
            && authority
                .signing_session(&bearer_a_ak)
                .await?
                .is_some_and(|s| s.is_quarantined()
                    && !s
                        .allows("s3:PutObject", "arn:aws:s3:::bucket-a/hello.txt")
                        .unwrap())
    );
    fx.adm
        .run_cases(&format!(
            r#"POST /console/api/admin/shield/unquarantine | 200 | {{"principal_id":"{}"}}"#,
            fx.a.principal
        ))
        .await;
    assert!(
        authority
            .signing_session(&bearer_a_ak)
            .await?
            .is_some_and(|s| {
                !s.is_quarantined()
                    && s.allows("s3:PutObject", "arn:aws:s3:::bucket-a/hello.txt")
                        .unwrap()
            })
    );
    // The user binary drops the quarantine on its next canonical security sync pass.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let resp =
            fx.a.post(
                "/console/api/user/objects/presign",
                r#"{"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#,
            )
            .await;
        if resp.status != 403 || std::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    fx.a.run_cases(
        r#"POST /console/api/user/objects/presign | 200 | {"bucket":"bucket-a","key":"hello.txt","method":"GET","expires_secs":300}"#,
    )
    .await;
    fx.shutdown().await
}

#[tokio::test]
async fn console_workload_oidc_k8s_irsa_and_static_iam_keys() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    let now = now_secs();
    let jwt = rs256::sign_jwt(
        &format!(
            r#"{{"iss":"{}","sub":"system:serviceaccount:prod-apps:worker","aud":["gamja-sts"],"iat":{},"nbf":{},"exp":{},"kubernetes.io":{{"namespace":"prod-apps","serviceaccount":{{"name":"worker","uid":"sa-1"}},"pod":{{"name":"worker-0","uid":"pod-1"}}}}}}"#,
            fx.iss,
            now - 5,
            now - 5,
            now + 3600
        ),
        "rsa-test-1",
    );
    // Embedded POST /sts is permanently purged from Console (`gamja-id` owns external STS).
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", WORKLOAD_ROLE_ARN),
            ("RoleSessionName", "k8s-pod-session"),
            ("DurationSeconds", "900"),
            ("WebIdentityToken", &jwt),
        ])
        .finish();
    let sts = Session::anon()
        .send(
            transport::http_client::HttpRequest::post(format!("{}/sts", fx.h.origin))
                .header("content-type", "application/x-www-form-urlencoded")
                .unwrap()
                .body(form_body),
        )
        .await
        .unwrap();
    assert_eq!(sts.status, 404);

    // Authority in-process WebIdentity minting produces AWS-standard 20-char `ASIA...` credentials.
    let authority = fx.h.node.authority().unwrap();
    let (identity, token_exp) = authority.verify_external_workload_token(&jwt).await?;
    let creds = authority
        .issue_verified_web_identity(auth::sts::VerifiedWebIdentityInput {
            identity,
            token_exp,
            email_verified: None,
            role_arn: WORKLOAD_ROLE_ARN,
            session_name: "k8s-pod-session",
            duration_seconds: Some(900),
            session_policy_json: Some(
                r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::prod-bucket/*"}]}"#,
            ),
            tags: &[],
            transitive_tag_keys: &[],
            source_identity: None,
        })
        .await?
        .credentials;
    assert!(auth::sts::is_sts_access_key(&creds.access_key_id));

    // Unified static IAM key CRUD (`/auth/v1/static-keys`) mints AWS-standard 20-char `AKIA...` keys.
    let cr = fx
        .adm
        .post(
            "/auth/v1/static-keys",
            r#"{"name":"ci-pipeline","description":"CI key","policy_json":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::prod-bucket/*\"}]}"}"#,
        )
        .await;
    assert_eq!(cr.status, 201);
    let key = cr.json::<Value>().unwrap()["access_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(auth::static_key::is_static_access_key(&key));
    fx.adm
        .run_cases(&format!(
            "GET /auth/v1/static-keys | 200\nPATCH /auth/v1/static-keys/{key} | 200 | {{\"disabled\":true}} | {{\"disabled\":true}}\nDELETE /auth/v1/static-keys/{key} | 204"
        ))
        .await;
    fx.shutdown().await
}

#[tokio::test]
async fn console_table_branch_and_as_of_routing_isolates_from_main() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    // 1. Create a tenant table and seed an item on `main`.
    fx.a.run_cases(
        r#"
POST /console/api/user/tables | 200 | {"name":"team_a_orders","partition_key":{"name":"pk","kind":"String"},"sort_key":{"name":"sk","kind":"String"}}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}}
POST /console/api/user/branches | 200 | {"branch_id":"tenant-a/1","scope":{"kind":"table","target":"team_a_orders"}} | {"status":"active"}
"#,
    )
    .await;

    // 2. Writes with `as_of_ms` MUST fail closed without mutating `main`.
    for (path, body) in [
        (
            "/console/api/user/tables/team_a_orders/items/put",
            r#"{"item":{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"mutated-hist"}},"as_of_ms":1700000000000}"#,
        ),
        (
            "/console/api/user/tables/team_a_orders/items/update",
            r#"{"key":{"pk":{"S":"o1"},"sk":{"S":"v1"}},"as_of_ms":1700000000000,"set":{"status":{"S":"mutated-hist"}},"remove":[]}"#,
        ),
        (
            "/console/api/user/tables/team_a_orders/items/delete",
            r#"{"key":{"pk":{"S":"o1"},"sk":{"S":"v1"}},"as_of_ms":1700000000000}"#,
        ),
    ] {
        let resp = fx.a.post(path, body).await;
        assert_eq!(resp.status, 400, "{path} with as_of_ms must fail closed");
    }
    // Verify `main` was completely untouched by the rejected historical writes.
    fx.a.run_cases(
        r#"
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}]}
"#,
    )
    .await;

    // 3. Writes with `branch_name: "tenant-a/1"` route via `__gamja_table_branch` and stay isolated from `main`.
    fx.a.run_cases(
        r#"
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"branch-v2"}},"branch_name":"tenant-a/1"}
POST /console/api/user/tables/team_a_orders/items/put | 200 | {"item":{"pk":{"S":"o2"},"sk":{"S":"v1"},"status":{"S":"branch-only"}},"branch_name":"tenant-a/1"}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}]}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o2","sk":"v1"} | {"count":0,"items":[]}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1","branch_name":"tenant-a/1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"branch-v2"}}]}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o2","sk":"v1","branch_name":"tenant-a/1"} | {"count":1,"items":[{"pk":{"S":"o2"},"sk":{"S":"v1"},"status":{"S":"branch-only"}}]}
POST /console/api/user/tables/team_a_orders/items/update | 200 | {"key":{"pk":{"S":"o1"},"sk":{"S":"v1"}},"branch_name":"tenant-a/1","set":{"status":{"S":"branch-v3"}},"remove":[]} | {"ok":true,"attributes":{"status":{"S":"branch-v3"}}}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}]}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1","as_of_ms":1700000000000} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"main-v1"}}]}
POST /console/api/user/tables/team_a_orders/items/delete | 200 | {"key":{"pk":{"S":"o2"},"sk":{"S":"v1"}},"branch_name":"tenant-a/1"}
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o2","sk":"v1","branch_name":"tenant-a/1"} | {"count":0,"items":[]}
"#,
    )
    .await;

    // 4. Real diff & merge through `__gamja_branch` propagates branch writes to `main`.
    let diff =
        fx.a.post_j(
            "/console/api/user/branches/diff",
            r#"{"source_branch":"tenant-a/1","target_branch":"main"}"#,
        )
        .await;
    assert!(!diff["entries"].as_array().unwrap().is_empty());
    let merge =
        fx.a.post_j(
            "/console/api/user/branches/merge",
            r#"{"source_branch":"tenant-a/1","target_branch":"main","strategy":"fail_on_conflict"}"#,
        )
        .await;
    assert_eq!(merge["applied"], 2);
    fx.a.run_cases(
        r#"
POST /console/api/user/tables/team_a_orders/items/query | 200 | {"mode":"get","pk":"o1","sk":"v1"} | {"count":1,"items":[{"pk":{"S":"o1"},"sk":{"S":"v1"},"status":{"S":"branch-v3"}}]}
"#,
    )
    .await;

    // 5. `x-gamja-branch` and `x-gamja-as-of` headers on unsupported endpoints or write mutations fail closed with 400.
    let unsupported =
        fx.a.req_with_headers(
            transport::http_client::Method::GET,
            "/console/api/user/tables",
            &[(contracts::headers::BRANCH, "tenant-a/1")],
            None,
        )
        .await;
    assert_eq!(unsupported.status, 400);

    let unsupported_as_of =
        fx.a.req_with_headers(
            transport::http_client::Method::GET,
            "/console/api/user/tables",
            &[(contracts::headers::AS_OF, "1700000000000")],
            None,
        )
        .await;
    assert_eq!(unsupported_as_of.status, 400);

    let as_of_query =
        fx.a.req_with_headers(
            transport::http_client::Method::POST,
            "/console/api/user/tables/team_a_orders/items/query",
            &[(contracts::headers::AS_OF, "1700000000000")],
            Some(br#"{"mode":"get","pk":"o1","sk":"v1"}"#),
        )
        .await;
    assert_eq!(as_of_query.status, 200);

    let as_of_conflict =
        fx.a.req_with_headers(
            transport::http_client::Method::POST,
            "/console/api/user/tables/team_a_orders/items/query",
            &[(contracts::headers::AS_OF, "1700000000000")],
            Some(br#"{"mode":"get","pk":"o1","sk":"v1","as_of_ms":9999}"#),
        )
        .await;
    assert_eq!(as_of_conflict.status, 400);

    let as_of_write_rejected =
        fx.a.req_with_headers(
            transport::http_client::Method::POST,
            "/console/api/user/tables/team_a_orders/items/put",
            &[(contracts::headers::AS_OF, "1700000000000")],
            Some(br#"{"item":{"pk":"o3","sk":"v1","status":"blocked"}}"#),
        )
        .await;
    assert_eq!(as_of_write_rejected.status, 400);

    let as_of_catalog_rejected =
        fx.a.req_with_headers(
            transport::http_client::Method::GET,
            "/console/api/user/catalog",
            &[(contracts::headers::AS_OF, "1700000000000")],
            None,
        )
        .await;
    assert_eq!(as_of_catalog_rejected.status, 400);

    fx.shutdown().await
}

#[tokio::test]
async fn console_route_requirements_enforce_iam_across_routes_and_tenant_tags() -> Result<()> {
    let fx = TenantClusterFixture::start().await?;
    let trust = trust_oidc_tags_policy();
    let ops_only_pol = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["cluster:Snapshot", "cluster:ExternalAuthGet", "storage:TriggerGc"],
            "Resource": "*"
        }]
    })
    .to_string();
    let deny_all_pol = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "sts:GetCallerIdentity",
            "Resource": "*"
        }]
    })
    .to_string();
    fx.adm
        .run_cases(&format!(
            r#"
POST /auth/v1/authz/roles | 200 | {}
POST /auth/v1/authz/roles | 200 | {}
"#,
            serde_json::json!({
                "namespace": "root",
                "name": "ops-viewer",
                "trust_policy_json": trust,
                "inline_policy_json": ops_only_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
            serde_json::json!({
                "namespace": "root",
                "name": "no-perms",
                "trust_policy_json": trust,
                "inline_policy_json": deny_all_pol,
                "max_session_secs": 3600,
                "enabled": true
            }),
        ))
        .await;

    let ops_jwt = sign_tenant_jwt(&fx.iss, "ops-user", "root", "ops");
    let ops = Session::login_web_identity_role(
        &fx.h,
        "arn:gamja:iam::root:role/ops-viewer",
        &ops_jwt,
        "ops-user",
    )
    .await;
    let empty_jwt = sign_tenant_jwt(&fx.iss, "empty-user", "root", "none");
    let empty = Session::login_web_identity_role(
        &fx.h,
        "arn:gamja:iam::root:role/no-perms",
        &empty_jwt,
        "empty-user",
    )
    .await;

    // Static route table & ConsoleAdminOp::requirement(): permitted actions -> 200, missing -> 403.
    ops.run_cases(
        r#"
GET /console/api/snapshot | 200
GET /console/api/admin/auth/config | 200
POST /console/api/admin/ops/preview | 200 | {"op":{"action":"gc_trigger","target_node_id":"agent-1","mark_timeout_ms":5000,"dry_run":true}}
POST /console/api/admin/ops/preview | 403 | {"op":{"action":"node_cordon","target_node_id":"agent-1","reason":"maint"}}
GET /console/api/admin/audit | 403
GET /console/api/ops/telemetry | 403
GET /console/api/ops/doctor | 403
GET /console/api/admin/shield/status | 403
GET /console/api/hooks | 403
GET /console/api/admin/branches | 403
GET /console/api/admin/projections | 403
GET /console/api/admin/autorag | 403
GET /console/api/user/tables | 403
GET /console/api/user/volumes | 403
"#,
    )
    .await;

    empty
        .run_cases(
            r#"
GET /console/api/snapshot | 403
GET /console/api/cluster/snapshot | 403
GET /console/api/admin/auth/config | 403
GET /console/api/admin/audit | 403
GET /console/api/ops/doctor | 403
GET /console/api/user/endpoints | 403
GET /console/api/user/tables | 403
GET /console/api/user/volumes | 403
GET /console/api/user/projections | 403
GET /console/api/user/branches | 403
GET /console/api/user/autorag | 403
GET /console/api/user/objects/summary?bucket=bucket-a | 403
POST /console/api/user/tables | 403 | {"name":"team_a_blocked","partition_key":{"name":"pk","kind":"S"}}
"#,
        )
        .await;

    // PrincipalTag/tenant_id cross-tenant checks across buckets, tables, volumes, projections.
    fx.a.run_cases(&format!(
        r#"
GET /console/api/user/objects/summary?bucket=bucket-a | 200
GET /console/api/user/objects/summary?bucket=bucket-b | 403
POST /console/api/user/tables | 200 | {{"name":"team_a_wp3b","partition_key":{{"name":"pk","kind":"S"}}}}
POST /console/api/user/tables | 403 | {{"name":"team_b_wp3b","partition_key":{{"name":"pk","kind":"S"}}}}
GET /console/api/user/volumes/{VOL_A_ID}/snapshots | 200
GET /console/api/user/volumes/{VOL_B_ID}/snapshots | 403
POST /console/api/user/projections/create | 200 | {{"projection_id":"proj-wp3b-a","export_path":"/s3/wp3b-a","source":{{"kind":"s3_bucket","bucket":"bucket-a","prefix":""}}}}
POST /console/api/user/projections/create | 403 | {{"projection_id":"proj-wp3b-b","export_path":"/s3/wp3b-b","source":{{"kind":"s3_bucket","bucket":"bucket-b","prefix":""}}}}
POST /console/api/user/projections/proj-wp3b-a/delete | 200 | {{}}
POST /console/api/user/tables/team_a_wp3b/delete | 200 | {{}}
"#
    ))
    .await;

    fx.shutdown().await
}

#[cfg(unix)]
#[tokio::test]
async fn console_binary_cli_and_shutdown() -> Result<()> {
    use std::{
        io::{BufRead, BufReader},
        process::{Child, Command, Stdio},
    };
    struct Server(Child);
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let pw = "pw-isolation-123";
    let h = DirectHarness::start(pw, None, None, None, None).await?;
    let dir = h._dir.path();
    let config = dir.join("console.toml");
    let bad = dir.join("invalid.toml");
    std::fs::write(&bad, "function_region = ''")?;
    std::fs::write(
        &config,
        format!(
            r#"
bind = "127.0.0.1:0"
metrics_bind = "127.0.0.1:0"
public_origin = "{}"
allow_insecure_loopback = true
[auth]
bootstrap_admin_password = "{pw}"
[bootstrap]
node_id = "console-test"
agent_addr = "{}"
tls_dir = "{}"
"#,
            h.origin,
            h.rpc_server.address(),
            dir.join("direct-tls").display()
        ),
    )?;

    for (path, binary, description) in [
        (
            env!("CARGO_BIN_EXE_gamja-console-admin"),
            "gamja-console-admin",
            "Admin Console: cluster operations, IAM administration, and 4-layer\nguarded cluster admin gateway",
        ),
        (
            env!("CARGO_BIN_EXE_gamja-console-user"),
            "gamja-console-user",
            "User Portal: storage/files/registry browsers, resumable uploads,\nuser tables/volumes/webhooks, and session IAM/STS endpoints",
        ),
    ] {
        let cli = || {
            let mut cmd = Command::new(path);
            cmd.env_clear()
                .env("GAMJA_LOG_FORMAT", "json")
                .current_dir(dir);
            cmd
        };
        let usage = format!(
            "Usage:
  {binary} serve [config.toml]
  {binary} check-config [config.toml]
  {binary} probe <http://127.0.0.1:9090/readyz|livez>

Stateless Gamja {description} (:8080 HTTP + :9090 probes/metrics).
Connects to gamja-controller (:7443) or directly to gamja-agent (:7000).\n"
        );
        for args in [&[][..], &["help"], &["--help"], &["-h"]] {
            let out = cli().args(args).output()?;
            assert!(out.status.success());
            assert_eq!(out.stdout, usage.as_bytes());
            assert!(out.stderr.is_empty());
        }
        for action in ["serve", "check-config"] {
            let out = cli().arg(action).arg(&bad).output()?;
            assert_eq!(out.status.code(), Some(1));
            let log: Value = serde_json::from_slice(&out.stderr).unwrap();
            assert_eq!(log["component"], binary);
            assert!(
                log["message"]
                    .as_str()
                    .unwrap()
                    .contains("invalid Lambda region")
            );
        }
        let out = cli().arg("check-config").arg(&config).output()?;
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.stdout,
            format!("{binary} configuration is valid.\n").as_bytes()
        );

        let mut server = Server(
            cli()
                .arg("serve")
                .arg(&config)
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let mut logs = BufReader::new(server.0.stderr.take().unwrap()).lines();
        for field in ["http", "metrics"] {
            let log = logs
                .by_ref()
                .map(|line| serde_json::from_str::<Value>(&line.unwrap()).unwrap())
                .find(|v| v["component"] == binary && v["fields"][field].is_string())
                .expect("missing listening address");
            let addr: SocketAddr = log["fields"][field].as_str().unwrap().parse().unwrap();
            assert!(addr.ip().is_loopback() && addr.port() != 0);
            if field == "http" {
                std::net::TcpStream::connect(addr)?;
            } else {
                let probe = cli()
                    .arg("probe")
                    .arg(format!("http://{addr}/livez"))
                    .output()?;
                assert!(
                    probe.status.success(),
                    "{}",
                    String::from_utf8_lossy(&probe.stderr)
                );
            }
        }
        assert!(
            Command::new("kill")
                .arg("-TERM")
                .arg(server.0.id().to_string())
                .status()?
                .success()
        );
        assert!(server.0.wait()?.success());
    }
    h.shutdown().await
}

// Fail-closed `404` surface isolation between `gamja-console-user` and `gamja-console-admin`
// (#717): neither binary serves or delegates the other surface, even for a root-admin session.

/// Every route family the user binary must reject with `404` (#717 block list).
const USER_BLOCKED: &[&str] = &[
    "/console/api/snapshot",
    "/console/api/cluster/snapshot",
    "/console/api/admin/branches",
    "/console/api/admin/platform-tables",
    "/console/api/admin/auth/config",
    "/console/api/admin/shield/status",
    "/console/api/ops/doctor",
    "/console/api/ops/telemetry",
    "/console/api/autopilot/status",
    "/console/api/events/stream",
    "/console/api/events/outbox",
    "/console/api/hooks",
    "/console/api/hooks/h1/test",
    "/console/api/tables/orders/search",
    "/console/api/placement/preview",
    "/console/api/operations",
    "/auth/v1/authz/roles",
    "/auth/v1/authz/policies",
    "/scim/v2/Users",
    "/scim/v2/Groups",
    "/auth/scim/v2/Users",
    "/auth/admin/disable",
];

/// User Portal routes the admin binary must reject with `404`.
const ADMIN_BLOCKED: &[&str] = &[
    "/console/api/user/endpoints",
    "/console/api/user/catalog",
    "/console/api/user/tables",
    "/console/api/user/branches",
    "/console/api/user/uploads/command",
    "/console/api/user/objects/summary",
];

async fn status_at(
    sess: &Session,
    addr: SocketAddr,
    method: transport::http_client::Method,
    path: &str,
) -> u16 {
    let mut req =
        transport::http_client::HttpRequest::new(method.clone(), format!("https://{addr}{path}"))
            .header("Cookie", &sess.cookie)
            .unwrap()
            .header("Origin", &sess.origin)
            .unwrap()
            .header("X-CSRF-Token", &sess.csrf)
            .unwrap();
    if method == transport::http_client::Method::POST {
        req = req
            .header("content-type", "application/json")
            .unwrap()
            .body("{}".to_owned());
    }
    sess.client.send(req).await.unwrap().status.as_u16()
}

#[tokio::test]
async fn user_binary_404s_admin_surface_and_admin_binary_404s_user_portal() -> Result<()> {
    let pw = "pw-isolation-123";
    let h = DirectHarness::start(pw, None, None, None, None).await?;
    let admin = Session::login_local(&h.origin, pw).await;
    let (user_addr, admin_addr) = (h.node.user.http_addr(), h.node.admin.http_addr());

    for path in USER_BLOCKED {
        for method in [
            transport::http_client::Method::GET,
            transport::http_client::Method::POST,
        ] {
            assert_eq!(
                status_at(&admin, user_addr, method.clone(), path).await,
                404,
                "gamja-console-user must fail closed with 404 on {method} {path}"
            );
        }
    }
    for path in ADMIN_BLOCKED {
        for method in [
            transport::http_client::Method::GET,
            transport::http_client::Method::POST,
        ] {
            assert_eq!(
                status_at(&admin, admin_addr, method.clone(), path).await,
                404,
                "gamja-console-admin must fail closed with 404 on {method} {path}"
            );
        }
    }

    // Each binary still serves its own surface and the shared session routes.
    assert_eq!(
        status_at(
            &admin,
            user_addr,
            transport::http_client::Method::GET,
            "/console/api/user/endpoints"
        )
        .await,
        200
    );
    for addr in [user_addr, admin_addr] {
        assert_eq!(
            status_at(
                &admin,
                addr,
                transport::http_client::Method::GET,
                "/auth/session"
            )
            .await,
            200
        );
        assert_ne!(
            status_at(
                &admin,
                addr,
                transport::http_client::Method::POST,
                "/auth/v1/authz/capabilities"
            )
            .await,
            404
        );
    }
    for path in ["/auth/v1/authz/roles", "/console/api/admin/branches"] {
        assert_ne!(
            status_at(
                &admin,
                admin_addr,
                transport::http_client::Method::GET,
                path
            )
            .await,
            404,
            "gamja-console-admin must serve {path}"
        );
    }
    h.shutdown().await
}

#[tokio::test]
async fn autorag_admin_recovery_blocks_user_until_checked_replacement() -> Result<()> {
    use contracts::auto_rag::{CreateAutoRagPolicyReq, PolicyBinding, PolicyOwner, codec::*};
    use model::binary::{seal_blake3_frame, verify_blake3_frame};
    let pw = "console-recovery-123";
    let mut h = DirectHarness::start(pw, None, None, None, None).await?;
    let cfg = (*h.node.user_config).clone();
    h.node.user.shutdown().await?;
    let mut old=serde_json::from_value::<CreateAutoRagPolicyReq>(serde_json::json!({
        "policy_id":"legacy","source_bucket":"photos","target_table":"old_index",
        "dense_embed":{"endpoint_url":"https://example.com/embed","model":"legacy-model","dimensions":4}
    })).unwrap().into_policy(1)?;
    let binding = PolicyBinding::new(PolicyOwner::User("alice".into()))?;
    old.binding = Some(binding.clone());
    let frame = encode_policy(&old)?;
    let mut raw = verify_blake3_frame(&frame, AUTO_RAG_POLICY_MAGIC, 2)?.to_vec();
    let pos = raw.windows(12).position(|w| w == b"legacy-model").unwrap() + 12;
    raw.splice(pos..=pos, [1, 0, 3, b'o', b'l', b'd']);
    let original = seal_blake3_frame(AUTO_RAG_POLICY_MAGIC, &raw);
    *h.autorag.legacy.lock().unwrap() =
        Some((contracts::Ulid::try_new().unwrap(), original.clone()));
    assert!(
        gamja_console::ConsoleUserNode::start(cfg.clone())
            .await
            .is_err()
    );
    let admin = Session::login_local(&h.origin, pw).await;
    let preflight = "/console/api/admin/autorag/preflight";
    let rebind = "/console/api/admin/autorag/rebind";
    let report = admin.post_j(preflight, "{}").await;
    assert_eq!(report[0]["record"]["reason"], "CredentialMigrationRequired");
    assert!(!report.to_string().contains("account_id"));
    let role = "arn:gamja:iam::team-a:role/embed";
    let body = serde_json::json!({"review":report[0],"target_table":"recovered_index","credentials":{
        "secret_arn":"arn:gamja:secretsmanager:us-east-1:team-a:secret:fresh","role_arn":role
    }});
    assert_ne!(admin.post(rebind, &body.to_string()).await.status, 200);
    let store = h.node.admin.authority().unwrap().authz_store();
    store.record_bucket_owner("photos", "team-a", "10:1")?;
    let mut forged = body.clone();
    forged["approved"] = true.into();
    assert_eq!(admin.post(rebind, &forged.to_string()).await.status, 400);
    assert_ne!(
        admin
            .post_raw(rebind, Some(&h.origin), None, &body.to_string())
            .await,
        200
    );
    let set_pass = |condition: bool| -> Result<()> {
        let old = store.get_role("root", "Administrator")?.unwrap();
        let mut pass =
            serde_json::json!({"Effect":"Allow","Action":"iam:PassRole","Resource":role});
        if condition {
            pass["Condition"] =
                serde_json::json!({"StringEquals":{"iam:PassedToService":"bedrock.amazonaws.com"}});
        }
        let policy = serde_json::json!({"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["system:*","storage:*","s3:*","tables-console:*","iam:SimulatePrincipalPolicy"],"Resource":"*"},pass
        ]});
        store.upsert_role(
            &auth::authz::ActorAuthority::root(),
            auth::authz::UpsertRoleInput {
                namespace: old.namespace,
                name: old.name,
                description: old.description,
                trust_policy_json: old.trust_policy_json,
                attached_policies: vec![],
                inline_policy_json: Some(policy.to_string()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: true,
                enabled: true,
            },
        )?;
        Ok(())
    };
    set_pass(true)?;
    assert!(matches!(
        admin.post(rebind, &body.to_string()).await.status.as_u16(),
        401 | 403
    ));
    assert_eq!(
        h.autorag.legacy.lock().unwrap().as_ref().unwrap().1,
        original
    );
    set_pass(false)?;
    let response = admin.post(rebind, &body.to_string()).await;
    assert_eq!(response.status, 200, "{:?}", response.text());
    assert_eq!(admin.post_j(preflight, "{}").await, serde_json::json!([]));
    let status = admin.get_j("/console/api/admin/autorag/legacy").await;
    assert_eq!(
        status["policy"]["binding"],
        serde_json::to_value(binding.next_revision()?).unwrap()
    );
    assert_eq!(status["policy"]["source_owner"]["account_id"], "team-a");
    assert!(!status.to_string().contains(role));
    h.node.user = gamja_console::ConsoleUserNode::start(cfg).await?;
    h.shutdown().await
}
