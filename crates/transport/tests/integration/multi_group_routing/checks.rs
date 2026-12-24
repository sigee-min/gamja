use super::recorders::{RecordingFiles, RecordingGroupState, RecordingObjects};
use contracts::{
    ObjectService,
    auto_rag::{
        AutoRagPolicy,
        rpc::{AutoRagRpcReq, AutoRagRpcResp, MAX_AUTORAG_STATUS_BATCH},
    },
    branch::{BranchId, BranchOwner, BranchScope, CreateBranchReq},
    branch_rpc::{BranchRpcReq, BranchRpcResp},
    controller::ReplicaGroupRecord,
    events::{CloudEvent, EventSeverity},
    files::{FilesNamespaceReadPort, FilesReadIoPort, FilesWriteIoPort, WriteSlice},
    projection::DeleteProjectionReq,
    projection_rpc::{ProjectionRpcReq, ProjectionRpcResp},
    rdb::{
        MAX_RDB_WIRE_FRAME_BYTES, RdbBatchExecuteResp, RdbBeginTxResp, RdbColumnMeta,
        RdbColumnType, RdbCommandTag, RdbCopyOutResp, RdbDescribeResp, RdbError, RdbIsolationLevel,
        RdbPort, RdbQueryResult, RdbRequest as RQ, RdbRequestRef as RR, RdbResponse as RP,
        RdbResultCap, RdbRoleAuthInfo, RdbRow, RdbSessionContext, RdbTxId, RdbValue,
        decode_rdb_request, decode_rdb_response, encode_rdb_request_ref, encode_rdb_response,
    },
    replication::{ReplicaGroupId, ReplicaId},
    sqs::{
        ChangeMessageVisibilityReq, CreateQueueReq, ExecutionCondition, GetQueueAttributesReq,
        GetQueueUrlReq, ListQueuesReq, ListQueuesResp, SendMessageBatchEntry, SendMessageBatchReq,
        SendMessageReq, SqsError, SqsErrorCode, SqsPort, SqsRpcRequest,
    },
    unified_view::{
        CreateProjectionReq, MountProjectionSpec, ProjectionId, ProjectionMode,
        ProjectionRbacScope, ProjectionSource,
    },
};
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, atomic::Ordering},
};
use transport::{AgentEndpoint, AgentPool, AutoRagClient};

pub(super) fn verify_objects(
    pool: &AgentPool,
    primary_addr: SocketAddr,
    obj_a: &RecordingObjects,
    obj_b: &RecordingObjects,
) -> Result<()> {
    let objects = pool.pooled_objects(None, Some("user"))?;
    let mut obj_groups_seen = BTreeSet::new();
    for ds_id in 1..=32u64 {
        let ds = DatasetId(ds_id);
        let put = objects
            .put_object_bytes(ds, "k", b"payload", ObjectCondition::Any, &[])?
            .into_info();
        let head = objects.head_object(ds, "k")?;
        assert_eq!(put.application_metadata, head.application_metadata);
        let expected_tag =
            if pool.group_endpoint_for_key(&ds.0.to_be_bytes())?.address == primary_addr {
                b"group-a".as_slice()
            } else {
                b"group-b".as_slice()
            };
        assert_eq!(head.application_metadata.as_slice(), expected_tag);
        obj_groups_seen.insert(head.application_metadata);
    }
    assert_eq!(
        obj_groups_seen.len(),
        2,
        "DatasetIds must distribute across both groups"
    );
    assert!(!obj_a.hits.lock().is_empty() && !obj_b.hits.lock().is_empty());
    Ok(())
}

pub(super) fn verify_files(
    pool: &AgentPool,
    primary_addr: SocketAddr,
    files_a: &RecordingFiles,
    files_b: &RecordingFiles,
) -> Result<()> {
    let base_files = pool.pooled_files(None);
    let mut roots_seen = BTreeSet::new();
    for ds_id in 1..=32u64 {
        let ds = DatasetId(ds_id);
        let info = base_files.for_dataset(ds).export_info().unwrap();
        let expected_root =
            if pool.group_endpoint_for_key(&ds.0.to_be_bytes())?.address == primary_addr {
                101
            } else {
                202
            };
        assert_eq!(info.root, expected_root);
        roots_seen.insert(info.root);
    }
    assert_eq!(
        roots_seen.len(),
        2,
        "Files datasets must distribute across both groups"
    );
    assert!(files_a.hits.load(Ordering::Relaxed) > 0 && files_b.hits.load(Ordering::Relaxed) > 0);

    // Exercise specialized calls through both Arc and the live pooled client.
    let files = Arc::new(base_files.for_dataset(DatasetId(1)));
    let hits = || files_a.hits.load(Ordering::Relaxed) + files_b.hits.load(Ordering::Relaxed);
    let before = hits();
    assert!(files.readdir_plus(7, 8, 9).unwrap().eof);
    let mut out = Vec::new();
    assert_eq!(
        files
            .read_stream(7, Some((2, 3)), 4, 70_000, &mut out)
            .unwrap(),
        9
    );
    assert_eq!(out, b"versioned");
    assert_eq!(files.write_checked(7, 2, 3, 4, b"checked").unwrap(), 7);
    let slice = |inode, offset, data| WriteSlice {
        inode,
        offset,
        data,
        precondition: None,
    };
    assert_eq!(
        files
            .write_group_slices(&[slice(7, 4, b"abc"), slice(8, 5, b"de")])
            .unwrap(),
        [3, 2]
    );
    assert_eq!(hits() - before, 4);
    Ok(())
}

pub(super) fn verify_sqs(
    rt: &tokio::runtime::Runtime,
    pool: &AgentPool,
    state_a: &RecordingGroupState,
    state_b: &RecordingGroupState,
) -> Result<()> {
    let sqs = pool.sqs_client()?;
    rt.block_on(async {
        let mut expected_urls = BTreeSet::new();
        for i in 0..20 {
            let name = format!("orders-queue-{i}");
            let cq = CreateQueueReq {
                namespace: "root".into(),
                queue_name: name.clone(),
                ..Default::default()
            };
            let created = sqs.create_queue(&cq).await.unwrap();
            let frames = || [state_a, state_b].map(|s| s.sqs_frames.lock().len());
            let tenant = sqs
                .create_queue(&CreateQueueReq {
                    namespace: "tenant".into(),
                    ..cq
                })
                .await
                .unwrap();
            let mut gq = GetQueueUrlReq {
                namespace: "root".into(),
                queue_name: name,
                queue_owner_aws_account_id: None,
            };
            for (owner, expected) in [
                (None, &created),
                (Some("root"), &created),
                (Some("000000000000"), &created),
                (Some(""), &created),
                (Some("tenant"), &tenant),
            ] {
                let on_a = state_a.sqs_queues.lock().contains_key(&expected.queue_url);
                gq.queue_owner_aws_account_id = owner.map(String::from);
                let [a, b] = frames();
                let result = sqs.get_queue_url(&gq).await;
                let [x, y] = frames();
                assert_eq!(
                    [x - a, y - b],
                    [usize::from(on_a), usize::from(!on_a)],
                    "{gq:?}"
                );
                assert_eq!(result.unwrap().queue_url, expected.queue_url);
            }
            let before = frames();
            for owner in [" ", "root ", "root/tenant", "root\0"] {
                gq.queue_owner_aws_account_id = Some(owner.into());
                assert_eq!(
                    sqs.get_queue_url(&gq).await.unwrap_err().code,
                    SqsErrorCode::InvalidParameterValue
                );
            }
            assert_eq!(frames(), before);
            let sq = SendMessageReq {
                queue_url: created.queue_url.clone(),
                message_body: "hello".into(),
                ..Default::default()
            };
            let sent = sqs.send_message(&sq).await.unwrap();
            let aq = GetQueueAttributesReq {
                queue_url: created.queue_url.clone(),
                attribute_names: vec!["All".into()],
            };
            let attrs = sqs.get_queue_attributes(&aq).await.unwrap();
            assert_eq!(
                format!("msg-{}", attrs.attributes["GroupTag"]),
                sent.message_id
            );
            expected_urls.insert(created.queue_url);
        }
        assert!(!state_a.sqs_queues.lock().is_empty() && !state_b.sqs_queues.lock().is_empty());
        let lq = ListQueuesReq {
            namespace: "root".into(),
            ..Default::default()
        };
        let listed = sqs.list_queues(&lq).await.unwrap();
        assert_eq!(
            listed.queue_urls.into_iter().collect::<BTreeSet<_>>(),
            expected_urls
        );
        assert!(listed.next_token.is_none());
        let u = expected_urls.into_iter().next().unwrap();
        let owner_a = state_a.sqs_queues.lock().contains_key(&u);
        let mid = "https://sqs.local/root/pg-0500-b";
        let mut o: Vec<_> = (0..1001)
            .map(|i| format!("https://sqs.local/root/pg-{i:04}"))
            .collect();
        *state_a.sqs_queues.lock() = o.iter().map(|u| (u.clone(), String::new())).collect();
        *state_b.sqs_queues.lock() = BTreeMap::from([(mid.into(), String::new())]);
        o.push(mid.into());
        o.sort();
        let lreq = |next_token, max_results| ListQueuesReq {
            namespace: "root".into(),
            queue_name_prefix: Some("pg-".into()),
            next_token,
            max_results,
        };
        for max in [1000, 333] {
            let (mut got, mut tok) = (Vec::new(), None);
            while {
                let p = sqs.list_queues(&lreq(tok.take(), Some(max))).await.unwrap();
                got.extend(p.queue_urls);
                tok = p.next_token;
                tok.is_some()
            } {}
            assert_eq!(got, o, "max={max}");
        }
        // Script: "u1,u2|tok" (bare names -> sqs.local/root/) or "!" (AccessDenied).
        let url = |s: &str| {
            format!(
                "https://{}{s}",
                if s.contains('/') {
                    ""
                } else {
                    "sqs.local/root/"
                }
            )
        };
        let pg = |s: &str| {
            if s == "!" {
                return Err(SqsError::access_denied("x"));
            }
            let (u, t) = s.split_once('|').unwrap_or((s, ""));
            Ok(ListQueuesResp {
                queue_urls: u.split(',').filter(|x| !x.is_empty()).map(url).collect(),
                next_token: (!t.is_empty()).then(|| t.into()),
            })
        };
        let (xa, xb, d) = ("b.local/root/a", "a.local/root/z", &["d1", "d2"][..]);
        let (sa, sb) = (&state_a.sqs_list_script, &state_b.sqs_list_script);
        use SqsErrorCode as E;
        for (a, b, tok, max, want) in [
            (&["|k", "d1"][..], &["d2,d1"][..], None, 10, Ok(d)),
            (&[xa], &[xb], Some(xb), 10, Ok(&[xa][..])),
            (&[], &[], None, 0, Err(E::InvalidParameterValue)),
            (&[], &[], None, 1001, Err(E::InvalidParameterValue)),
            (&["|a", "|b", "|a"], &[""], None, 10, Err(E::InternalError)),
            (&["!"], &["d1"], None, 10, Err(E::AccessDenied)),
        ] {
            sa.lock().extend(a.iter().copied().map(pg));
            sb.lock().extend(b.iter().copied().map(pg));
            let res = sqs.list_queues(&lreq(tok.map(url), Some(max))).await;
            assert_eq!(
                res.map(|r| r.queue_urls).map_err(|e| e.code),
                want.map(|w| w.iter().copied().map(url).collect())
            );
            sa.lock().clear();
            sb.lock().clear();
        }
        let batch = SendMessageBatchReq {
            queue_url: u.clone(),
            entries: vec![SendMessageBatchEntry {
                id: "1".into(),
                message_body: "b".into(),
                ..Default::default()
            }],
        };
        let vis = ChangeMessageVisibilityReq {
            queue_url: u.clone(),
            receipt_handle: "r".into(),
            visibility_timeout: 5,
            ..Default::default()
        };
        let adm = ChangeMessageVisibilityReq {
            execution: Some(ExecutionCondition {
                message_id: "m".into(),
                expires_at_ms: 9,
                max_attempts: 2,
            }),
            ..vis.clone()
        };
        state_a.sqs_frames.lock().clear();
        state_b.sqs_frames.lock().clear();
        sqs.change_message_visibility(&vis).await.unwrap();
        assert_eq!(sqs.claim_execution(&adm).await.unwrap().receipt_gen, 2);
        sqs.send_message_batch(&batch).await.unwrap();
        assert_eq!(
            sqs.get_queue_authz_info(&u).await.unwrap().namespace,
            "root"
        );
        let (fa, fb) = (state_a.sqs_frames.lock(), state_b.sqs_frames.lock());
        let (got, other) = if owner_a { (&*fa, &*fb) } else { (&*fb, &*fa) };
        assert!(other.is_empty());
        let reqs = [
            SqsRpcRequest::ChangeMessageVisibility(vis),
            SqsRpcRequest::ChangeMessageVisibility(adm),
            SqsRpcRequest::SendMessageBatch(batch),
            SqsRpcRequest::GetQueueAuthzInfo { queue_url: u },
        ];
        assert_eq!(got.len(), reqs.len());
        for (w, req) in got.iter().zip(reqs) {
            let p = serde_json::to_vec(&req).unwrap();
            let want = [
                b"GJSQ01\0\x01\x01".as_slice(),
                &(p.len() as u32).to_be_bytes(),
                &p,
            ]
            .concat();
            assert_eq!(&w[..w.len() - 32], want.as_slice());
        }
    });
    Ok(())
}

pub(super) fn verify_rdb(
    rt: &tokio::runtime::Runtime,
    pool: &AgentPool,
    ep_a: &AgentEndpoint,
    ep_b: &AgentEndpoint,
    groups: &[ReplicaGroupRecord],
) -> Result<()> {
    let rdb = pool.rdb_client()?;
    rt.block_on(async {
        let mut rdb_groups = BTreeSet::new();
        for i in 0..20 {
            let mut session = RdbSessionContext {
                cluster: "prod".into(),
                database: format!("app_db_{i}"),
                ..Default::default()
            };
            let beg = rdb
                .begin_tx(&session, RdbIsolationLevel::ReadCommitted, false)
                .await
                .unwrap();
            session.tx_id = Some(beg.tx_id);
            if i == 0 {
                // Mid-tx topology update adding a 3rd group must NOT break tx affinity!
                let ep_c = AgentEndpoint {
                    node_id: "agent-g3".into(),
                    replica_id: Some(ReplicaId([3; 16])),
                    address: SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
                    is_primary: false,
                    ready: true,
                };
                let mut expanded_groups = groups.to_vec();
                expanded_groups.push(ReplicaGroupRecord {
                    group_id: ReplicaGroupId([3; 16]),
                    leader_replica: ReplicaId([3; 16]),
                    members: vec![ReplicaId([3; 16])],
                    ..groups[0].clone()
                });
                pool.replace_topology(2, vec![ep_a.clone(), ep_b.clone(), ep_c], &expanded_groups)
                    .unwrap();
            }
            let res = rdb
                .execute_statement(&session, "SELECT 1", &[])
                .await
                .unwrap();
            if let RdbValue::Text(tag) = &res.rows[0].values[0] {
                rdb_groups.insert(tag.clone());
            }
            if i % 2 == 0 {
                rdb.commit_tx(&session, beg.tx_id).await.unwrap();
            } else {
                rdb.rollback_tx(&session, beg.tx_id).await.unwrap();
            }
            if i == 0 {
                pool.replace_topology(3, vec![ep_a.clone(), ep_b.clone()], groups)
                    .unwrap();
            }
        }
        assert_eq!(
            rdb_groups.len(),
            2,
            "RDB databases must distribute across both leaders"
        );
        let (empty, s) = (RdbSessionContext { cluster: "".into(), database: "".into(), ..Default::default() }, RdbSessionContext::default());
        async fn qtag(rdb: &transport::RdbPeerClient, ctx: &RdbSessionContext) -> String {
            match &rdb.execute_statement(ctx, "SELECT 1", &[]).await.unwrap().rows[0].values[0] { RdbValue::Text(t) => t.clone(), _ => panic!("expected text") }
        }
        assert_eq!(qtag(&rdb, &empty).await, qtag(&rdb, &s).await);
        let _ = (rdb.describe_statement(&s, "SELECT $1", &[23]).await.unwrap(), rdb.batch_execute(&s, "SELECT $1", &[vec![RdbValue::Null]]).await.unwrap(), rdb.copy_in(&s, "COPY t FROM STDIN", &[0, 255]).await.unwrap(), rdb.copy_out(&s, "COPY t TO STDOUT").await.unwrap());
        assert_eq!(rdb.get_role_auth_info("prod", "alice").await.unwrap().role_name, "alice");
        for (rev, commit) in [(4, true), (6, false)] {
            let mut ts = RdbSessionContext { cluster: "prod".into(), database: "aff_test".into(), ..Default::default() };
            let tx = rdb.begin_tx(&ts, RdbIsolationLevel::Serializable, false).await.unwrap().tx_id;
            ts.tx_id = Some(tx);
            let owner = qtag(&rdb, &ts).await;
            let o1 = groups.iter().find(|g| (g.group_id.0[0] == 1) != (owner == "group-a")).unwrap().clone();
            pool.replace_topology(rev, vec![ep_a.clone(), ep_b.clone()], &[o1.clone(), ReplicaGroupRecord { group_id: ReplicaGroupId([9; 16]), ..o1 }]).unwrap();
            assert_eq!(qtag(&rdb, &ts).await, owner);
            let fail = RdbSessionContext { user: "fail_tx".into(), ..ts.clone() };
            assert!((if commit { rdb.commit_tx(&fail, tx).await } else { rdb.rollback_tx(&fail, tx).await }).is_err());
            assert!(rdb.execute_statement(&ts, "SELECT 1", &[]).await.is_err());
            pool.replace_topology(rev + 1, vec![ep_a.clone(), ep_b.clone()], groups).unwrap();
            rdb.commit_tx(&ts, tx).await.unwrap();
        }
        let mut set = tokio::task::JoinSet::new();
        for i in 0..8 {
            let c = rdb.clone();
            set.spawn(async move {
                let mut cs = RdbSessionContext { cluster: "prod".into(), database: format!("c_{i}"), ..Default::default() };
                let tx = c.begin_tx(&cs, RdbIsolationLevel::ReadCommitted, false).await.unwrap().tx_id;
                cs.tx_id = Some(tx);
                c.execute_statement(&cs, "SELECT 1", &[]).await.unwrap();
                c.commit_tx(&cs, tx).await.unwrap();
            });
        }
        while let Some(res) = set.join_next().await { res.unwrap(); }
        let (sql, oids, copy, tx) = ("SELECT 'a\"b\\c\n\u{1F600}'", vec![25u32], (0..=255u8).collect::<Vec<_>>(), RdbTxId(7));
        let (vals, sets, cap) = (vec![RdbValue::Null, RdbValue::Array(vec![RdbValue::Null, RdbValue::Bytea(copy.clone())])], vec![vec![RdbValue::Null]], Some(RdbResultCap { max_rows: Some(10), max_bytes: Some(4096) }));
        let frame = |k: u8, p: &[u8]| { let mut b = [b"GJRDB1\0\x01".as_slice(), &[k], &(p.len() as u32).to_be_bytes(), p].concat(); b.extend_from_slice(blake3::hash(&b).as_bytes()); b };
        macro_rules! parity { ($($v:ident { $($f:ident : $br:expr => $ow:expr),+ };)+) => {{ $( let g = encode_rdb_request_ref(RR::$v { $($f: $br),+ }).unwrap(); let o = RQ::$v { $($f: $ow),+ }; assert_eq!(g, frame(1, &serde_json::to_vec(&o).unwrap())); assert_eq!(decode_rdb_request(&g).unwrap(), o); )+ }}; }
        parity! {
            DescribeStatement { session: &s => s.clone(), sql: sql => sql.into(), param_oids: &oids => oids.clone() };
            ExecuteStatement { session: &s => s.clone(), sql: sql => sql.into(), params: &vals => vals.clone(), param_oids: &oids => oids.clone(), result_cap: cap => cap };
            BatchExecute { session: &s => s.clone(), sql: sql => sql.into(), param_sets: &sets => sets.clone() };
            BeginTx { session: &s => s.clone(), isolation: RdbIsolationLevel::RepeatableRead => RdbIsolationLevel::RepeatableRead, read_only: true => true };
            CommitTx { session: &s => s.clone(), tx_id: tx => tx };
            RollbackTx { session: &s => s.clone(), tx_id: tx => tx };
            CopyIn { session: &s => s.clone(), sql: sql => sql.into(), payload: &copy => copy.clone() };
            CopyIn { session: &s => s.clone(), sql: sql => sql.into(), payload: &[7] => vec![7] };
            CopyIn { session: &s => s.clone(), sql: sql => sql.into(), payload: &[] => vec![] };
            CopyOut { session: &s => s.clone(), sql: sql => sql.into() };
            GetRoleAuthInfo { cluster: "c" => "c".into(), role_name: "r" => "r".into() };
        }
        let q = RdbQueryResult { columns: vec![RdbColumnMeta::simple("c", RdbColumnType::Text, true)], rows: vec![RdbRow { values: vals }], command_tag: RdbCommandTag::Select(1), rows_affected: 1, tx_id: None, truncated: false };
        for r in [RP::Ack, RP::Describe(RdbDescribeResp { param_oids: oids, columns: q.columns.clone() }), RP::Query(q.clone()), RP::Batch(RdbBatchExecuteResp { results: vec![q] }), RP::BeginTx(RdbBeginTxResp { tx_id: tx }), RP::CopyOut(RdbCopyOutResp { payload: copy, rows_exported: 1 }), RP::RoleAuthInfo(RdbRoleAuthInfo { role_name: "r".into(), can_login: true, is_superuser: false, has_rds_iam: false, scram_verifier: None }), RP::RdbErr(RdbError::internal("e"))] {
            let g = encode_rdb_response(&r).unwrap(); assert_eq!(g, frame(2, &serde_json::to_vec(&r).unwrap())); assert_eq!(decode_rdb_response(&g).unwrap(), r);
        }
        let exact = MAX_RDB_WIRE_FRAME_BYTES - encode_rdb_request_ref(RR::GetRoleAuthInfo { cluster: "", role_name: "" }).unwrap().len();
        assert_eq!(encode_rdb_request_ref(RR::GetRoleAuthInfo { cluster: "", role_name: &"a".repeat(exact) }).unwrap().len(), MAX_RDB_WIRE_FRAME_BYTES);
        assert!(encode_rdb_request_ref(RR::GetRoleAuthInfo { cluster: "", role_name: &"a".repeat(exact + 1) }).is_err());
        let q_base = RdbQueryResult { columns: vec![], rows: vec![RdbRow { values: vec![RdbValue::Array(vec![RdbValue::Text("a\"b\\c\n".into())]), RdbValue::Text(String::new())] }], command_tag: RdbCommandTag::Select(1), rows_affected: 1, tx_id: None, truncated: false };
        let q_exact = MAX_RDB_WIRE_FRAME_BYTES - encode_rdb_response(&RP::Query(q_base.clone())).unwrap().len();
        let q_pad = |t: String| { let mut q = q_base.clone(); q.rows[0].values[1] = RdbValue::Text(t); RP::Query(q) };
        assert_eq!(encode_rdb_response(&q_pad(format!("{}\"", "a".repeat(q_exact - 2)))).unwrap().len(), MAX_RDB_WIRE_FRAME_BYTES);
        assert!(encode_rdb_response(&q_pad(format!("{}\"", "a".repeat(q_exact - 1)))).is_err());
        let (mut trail, mut flip) = (frame(1, br#"{"GetRoleAuthInfo":{"cluster":"","role_name":""}}"#), frame(1, br#"{"GetRoleAuthInfo":{"cluster":"","role_name":""}}"#));
        flip[10] ^= 1; trail.push(0);
        for bad in [frame(2, b"{}"), flip, trail, b"XXXXXX".to_vec(), vec![0; MAX_RDB_WIRE_FRAME_BYTES + 1]] { assert!(decode_rdb_request(&bad).is_err()); }
    });
    Ok(())
}

pub(super) fn verify_branches(
    pool: &AgentPool,
    state_a: &RecordingGroupState,
    state_b: &RecordingGroupState,
) -> Result<()> {
    let branch_cli = pool.branch_client()?;
    for i in 0..16 {
        let id = BranchId::parse(format!("feat/b-{i}"))?;
        branch_cli.call(&BranchRpcReq::CreateBranch(CreateBranchReq {
            branch_id: id.clone(),
            parent_branch: None,
            scope: BranchScope::Bucket("photos".into()),
            as_of: None,
            owner: None,
        }))?;
        let fetched = branch_cli.call(&BranchRpcReq::GetBranch(id))?;
        assert!(matches!(fetched, BranchRpcResp::Branch(Some(_))));
    }
    assert!(!state_a.branches.lock().is_empty() && !state_b.branches.lock().is_empty());
    let BranchRpcResp::Branches(all_branches) =
        branch_cli.call(&BranchRpcReq::ListBranches { scope: None })?
    else {
        panic!("expected Branches");
    };
    assert_eq!(all_branches.len(), 16);
    use super::dispatch::{BRANCH_LIST_CALLS as CALLS, GroupMockExtension};
    use transport::{AgentPoolConfig, DirectPeerPool, MultiplexServices, ServerConfig};
    use {BranchRpcReq as BQ, BranchRpcResp as BR, std::mem::discriminant as d};
    let (bq, vq) = (&BQ::ListBranches { scope: None }, &BQ::ListBlockVolumes);
    let vols = |c: &transport::BranchClient| match c.call(vq)? {
        BR::BlockVolumes(v) => Ok(v.into_iter().map(|b| b.volume_id).collect::<Vec<_>>()),
        _ => panic!("expected BlockVolumes"),
    };
    let take = || CALLS.each_ref().map(|c| c.swap(0, Ordering::Relaxed));
    let [a, b] = <[_; 2]>::try_from(pool.endpoints()).unwrap();
    let ab = vec![a.clone(), b.clone()];
    let unav = d(&Error::resource_exhausted(""));
    let g = |i, l, sub_quorum_fail_closed| ReplicaGroupRecord {
        group_id: ReplicaGroupId([i; 16]),
        leader_replica: ReplicaId([l; 16]),
        term: contracts::replication::AuthorityTerm(1),
        members: vec![ReplicaId([l; 16])],
        erasure: None,
        last_promotion_ms: 1,
        sub_quorum_fail_closed,
    };
    let (nb, va, vb) = (state_b.branches.lock().len(), "vol-group-a", "vol-group-b");
    let (g11, g22, g12) = (g(1, 1, false), g(2, 2, false), g(1, 2, false));
    let (v1, v2, ob, both) = (g11.clone(), g22.clone(), &[vb][..], &[va, vb][..]);
    let cases = [
        (2, vec![a.clone()], None, None),
        (3, vec![a, AgentEndpoint { ready: false, ..b }], None, None),
        (4, ab.clone(), Some(vec![v1, g(2, 2, true)]), None),
        (5, ab.clone(), Some(vec![]), None),
        (6, ab.clone(), Some(vec![g12, v2]), Some((nb, [0, 2], ob))),
        (7, ab, Some(vec![g11, g22]), Some((16, [2, 2], both))),
    ];
    for (rev, eps, grps, want) in cases {
        match grps {
            Some(gs) => pool.replace_topology(rev, eps, &gs)?,
            None => pool.replace_endpoints(rev, eps)?,
        }
        take();
        let (br, vr, got) = (branch_cli.call(bq), vols(&branch_cli), take());
        let Some((n, cnt, vs)) = want else {
            assert_eq!((d(&br.unwrap_err()), d(&vr.unwrap_err())), (unav, unav));
            assert_eq!(got, [0, 0]);
            continue;
        };
        let BR::Branches(bs) = br? else { panic!() };
        let exp: Vec<String> = vs.iter().map(|s| (*s).into()).collect();
        assert_eq!((bs.len(), vr?, got), (n, exp, cnt));
    }
    use pki::PeerRole as R;
    let tc = crate::common::TestCerts::new("branch-direct")?;
    let (sc, cc) = (tc.issue(R::Agent, "a")?, tc.issue(R::Console, "c")?);
    let st = Arc::new(RecordingGroupState::default());
    let tag = "group-b";
    let ext = GroupMockExtension { tag, state: st };
    let svcs = MultiplexServices::default().with_extension(&ext)?;
    let srv = sc.serve(ServerConfig::mtls((Ipv4Addr::LOCALHOST, 0).into()), svcs)?;
    let dp = DirectPeerPool::new_mtls(&cc.ca_pem, &cc.cert_pem, &cc.key_pem)?;
    let dc = dp.branch_client(srv.address(), std::time::Duration::from_secs(5))?;
    let cfg = AgentPoolConfig::mtls(&cc.ca_pem, &cc.cert_pem, &cc.key_pem)?;
    let ac = AgentPool::direct(AgentEndpoint::direct(srv.address()), cfg)?.branch_client()?;
    let exp_d = (vec![vb.into()], BR::Branches(vec![]));
    for c in [&dc, &ac] {
        assert_eq!((vols(c)?, c.call(bq)?), exp_d);
    }
    srv.shutdown()?;
    let mut duplicate = state_a.branches.lock().values().next().unwrap().clone();
    duplicate.owner = Some(BranchOwner::parse("v1 https://issuer root sub bob")?);
    let id = duplicate.branch_id.clone();
    assert!(
        state_b
            .branches
            .lock()
            .insert(id.clone(), duplicate)
            .is_none()
    );
    assert!(matches!(
        branch_cli.call(&BranchRpcReq::ListBranches { scope: None }),
        Err(Error::Conflict(_))
    ));
    state_b.branches.lock().remove(&id);
    Ok(())
}

pub(super) fn verify_projections(
    pool: &AgentPool,
    state_a: &RecordingGroupState,
    state_b: &RecordingGroupState,
) -> Result<()> {
    let proj_cli = pool.projection_client()?;
    for i in 0..16 {
        let pid = ProjectionId::parse(format!("proj-{i}"))?;
        proj_cli.call(&ProjectionRpcReq::Create(Box::new(
            CreateProjectionReq::new(MountProjectionSpec {
                projection_id: pid.clone(),
                export_path: format!("/mnt/p-{i}"),
                source: ProjectionSource::S3Bucket {
                    bucket: "photos".into(),
                    prefix: String::new(),
                },
                mode: ProjectionMode::ReadOnly,
                rbac: ProjectionRbacScope {
                    owner_principal: "alice".into(),
                    allowed_principals: Vec::new(),
                    allow_read_roles: Vec::new(),
                    allow_write_roles: Vec::new(),
                    read_only_for_non_owners: true,
                },
                entries: Vec::new(),
            }),
        )))?;
        assert!(matches!(
            proj_cli.call(&ProjectionRpcReq::Get(pid))?,
            ProjectionRpcResp::Get(Some(_))
        ));
    }
    assert!(!state_a.projections.lock().is_empty() && !state_b.projections.lock().is_empty());
    let ProjectionRpcResp::List(all_projs) = proj_cli.call(&ProjectionRpcReq::List)? else {
        panic!("expected ProjectionList");
    };
    assert_eq!(all_projs.len(), 16);
    let id = all_projs[0].projection_id.clone();
    let ProjectionRpcResp::Inspect(Some(mount)) =
        proj_cli.call(&ProjectionRpcReq::Inspect(id.clone()))?
    else {
        panic!("missing projection")
    };
    assert_eq!(mount.projection, all_projs[0]);
    assert_eq!(mount.incarnation, 1);
    let delete = DeleteProjectionReq {
        projection_id: id.clone(),
    };
    assert!(matches!(
        proj_cli.call(&ProjectionRpcReq::DeleteBound(delete.clone(), 2)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(
        proj_cli.call(&ProjectionRpcReq::DeleteBound(delete, mount.incarnation))?,
        ProjectionRpcResp::Unit
    );
    assert_eq!(
        proj_cli.call(&ProjectionRpcReq::Get(id))?,
        ProjectionRpcResp::Get(None)
    );
    Ok(())
}

pub(super) fn verify_autorag(
    pool: &AgentPool,
    primary_addr: SocketAddr,
    state_a: &RecordingGroupState,
    state_b: &RecordingGroupState,
) -> Result<()> {
    let rag_cli = pool.autorag_client()?;
    for i in 0..16 {
        let policy_id = format!("policy-{i}");
        rag_cli.call(&AutoRagRpcReq::UpsertPolicy(AutoRagPolicy {
            source_owner: None,
            binding: None,
            policy_id: policy_id.clone(),
            source_bucket: "docs".into(),
            prefix_filter: String::new(),
            target_table: "rag_chunks".into(),
            vector_index_name: None,
            sparse_index_name: None,
            chunk_tokens: 512,
            chunk_overlap: 64,
            sparse_bm25: true,
            provider_dims: None,
            provider_id: None,
            include_prefixes: Vec::new(),
            include_suffixes: Vec::new(),
            max_object_bytes: 1 << 20,
            enabled: true,
            created_at_ms: 1,
            updated_at_ms: 1,
        }))?;
        assert!(matches!(
            rag_cli.call(&AutoRagRpcReq::GetStatus { policy_id })?,
            AutoRagRpcResp::Status(Some(_))
        ));
        rag_cli.call(&AutoRagRpcReq::EnqueueEvent {
            event: CloudEvent::new(
                format!("ev-{i}"),
                "s3",
                "s3.put",
                1,
                format!("docs/doc-{i}.txt"),
                EventSeverity::Info,
                serde_json::json!({}),
            ),
            dataset_hint_id: Some(i as u64 + 1),
        })?;
    }
    assert!(!state_a.policies.lock().is_empty() && !state_b.policies.lock().is_empty());
    assert!(!state_a.events.lock().is_empty() && !state_b.events.lock().is_empty());
    let AutoRagRpcResp::Policies(all_policies) = rag_cli.call(&AutoRagRpcReq::ListPolicies)? else {
        panic!("expected Policies");
    };
    assert_eq!(all_policies.len(), 16);
    let AutoRagRpcResp::QueueStats(stats) = rag_cli.call(&AutoRagRpcReq::QueueStats)? else {
        panic!("expected QueueStats");
    };
    assert_eq!(stats.enqueued_total, 16);
    verify_autorag_status_batches(pool, primary_addr, state_a, state_b, &all_policies[0])?;
    verify_autorag_status_batch_continuations(&rag_cli, state_a)
}

fn verify_autorag_status_batches(
    pool: &AgentPool,
    primary_addr: SocketAddr,
    first: &RecordingGroupState,
    second: &RecordingGroupState,
    template: &AutoRagPolicy,
) -> Result<()> {
    // Seed directly so the test measures read calls without issuing 1,024 writes.
    const CATALOG_SIZE: usize = 1024;
    first.policies.lock().clear();
    second.policies.lock().clear();
    for index in (0..CATALOG_SIZE).rev() {
        let policy_id = format!("rag-batch-{index:04}");
        let endpoint = pool.group_endpoint_for_key(format!("autorag\0{policy_id}").as_bytes())?;
        let owner = if endpoint.address == primary_addr {
            first
        } else {
            second
        };
        owner.policies.lock().insert(
            policy_id.clone(),
            AutoRagPolicy {
                policy_id,
                ..template.clone()
            },
        );
    }
    let client = pool.autorag_client()?;
    let AutoRagRpcResp::Policies(policies) = client.call(&AutoRagRpcReq::ListPolicies)? else {
        panic!("expected Policies");
    };
    let mut policy_ids: Vec<_> = policies
        .into_iter()
        .map(|policy| policy.policy_id)
        .collect();
    assert_eq!(policy_ids.len(), CATALOG_SIZE);
    let deleted_id = &policy_ids[CATALOG_SIZE / 2];
    first.policies.lock().remove(deleted_id);
    second.policies.lock().remove(deleted_id);
    let point_reads = || {
        first.point_status_reads.load(Ordering::Relaxed)
            + second.point_status_reads.load(Ordering::Relaxed)
    };
    let point_reads_before = point_reads();

    let AutoRagRpcResp::Statuses(statuses) = client.call(&AutoRagRpcReq::GetStatuses {
        policy_ids: policy_ids.clone(),
    })?
    else {
        panic!("expected Statuses");
    };
    let (fb, sb) = (first.status_batches.lock(), second.status_batches.lock());
    assert!(!fb.is_empty() && !sb.is_empty());
    assert_eq!(
        fb.iter().chain(sb.iter()).map(Vec::len).sum::<usize>(),
        CATALOG_SIZE
    );
    assert!(fb.len() + sb.len() <= CATALOG_SIZE.div_ceil(MAX_AUTORAG_STATUS_BATCH) + 1);
    drop((fb, sb));
    assert_eq!(point_reads(), point_reads_before);
    assert_eq!(statuses.len(), CATALOG_SIZE);
    for (exp, st) in policy_ids.iter().zip(statuses) {
        assert_eq!(
            st.as_ref().map(|r| &r.policy.policy_id),
            (exp != deleted_id).then_some(exp)
        );
    }
    policy_ids.push("rag-read-error".into());
    assert!(matches!(
        client.call(&AutoRagRpcReq::GetStatuses { policy_ids }),
        Err(Error::InvalidArgument(msg)) if msg.as_ref() == "status read failed"
    ));
    Ok(())
}

fn verify_autorag_status_batch_continuations(
    client: &AutoRagClient,
    owner: &RecordingGroupState,
) -> Result<()> {
    // All five IDs route to the same agent, including the two deleted below.
    let ids = {
        let mut p = owner.policies.lock();
        let ids: Vec<_> = p.keys().take(5).cloned().collect();
        assert_eq!(ids.len(), 5);
        p.remove(&ids[1]);
        p.remove(&ids[4]);
        ids
    };
    owner.status_batches.lock().clear();
    owner.short_status_replies.lock().extend([2, 1]);
    let before = owner.point_status_reads.load(Ordering::Relaxed);
    let AutoRagRpcResp::Statuses(st) = client.call(&AutoRagRpcReq::GetStatuses {
        policy_ids: ids.clone(),
    })?
    else {
        panic!("expected combined Statuses");
    };
    assert_eq!(
        *owner.status_batches.lock(),
        [ids.clone(), ids[2..].to_vec(), ids[3..].to_vec()]
    );
    let got: Vec<_> = st
        .iter()
        .map(|s| s.as_ref().map(|r| &r.policy.policy_id))
        .collect();
    assert_eq!(
        got,
        [Some(&ids[0]), None, Some(&ids[2]), Some(&ids[3]), None]
    );
    assert_eq!(owner.point_status_reads.load(Ordering::Relaxed), before);
    Ok(())
}
