use super::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage};
use contracts::table::{
    EnsurePlatformTablesRequest, GetItemReq, PlatformTableEnsurePort, TableId, TableKey, TablePort,
    platform_specs::kvstore_data_spec,
};
use gamja_agent::AgentNode;
use kvstore::{KvEngine, SessionState, engine::schema, resp::RespValue};
use model::{Result, time::SystemClock};
use std::{
    env,
    path::Path,
    process::Command,
    sync::{Arc, Barrier},
};
use table::{keys, workers::TtlReaper};

fn session() -> SessionState {
    SessionState::new(1, "ns", "cluster", false)
}

fn engine(node: &AgentNode, id: TableId) -> KvEngine {
    KvEngine::new(
        id,
        node.table_router().unwrap(),
        Arc::new(SystemClock),
        None,
    )
}

fn command(engine: &KvEngine, args: &[&'static str]) -> RespValue {
    let args: Vec<_> = args.iter().copied().map(Into::into).collect();
    engine.execute(&mut session(), &args)
}

fn check_replicas(
    pair: &K4ReplicatedAgentPair,
    id: TableId,
    high: u64,
    only_mark: bool,
) -> Result<()> {
    pair.primary()
        .microstore_shard_for_key(&id.0.to_be_bytes())
        .runtime()
        .read_fence()?;
    for node in [pair.primary(), pair.follower()] {
        check_generation(node, id, high, only_mark)?;
    }
    Ok(())
}

fn check_generation(node: &AgentNode, id: TableId, high: u64, only_mark: bool) -> Result<()> {
    let pk = schema::data_pk(&session().keyspace(), b"key").unwrap();
    let key = schema::table_key(pk, schema::WATERMARK_SK);
    let rt = node.table_router().unwrap().engine_for_table(id)?;
    let mark = rt
        .engine()
        .get_item(&GetItemReq {
            table_id: id,
            key: key.clone(),
            consistent_read: false,
            projection_expr: None,
            expr_attr_names: Default::default(),
        })?
        .item
        .unwrap();
    assert!(schema::is_generation_watermark(&mark));
    assert_eq!(schema::get_u64_attr(&mark, "high").unwrap(), Some(high));
    if only_mark {
        check_rows(node, id, &[key])?;
        assert_zero_residual_storage(node, &[&keys::ttl_prefix(id)?])?;
    }
    Ok(())
}

fn check_rows(node: &AgentNode, id: TableId, expected: &[TableKey]) -> Result<()> {
    let prefix = keys::row_prefix(id)?;
    let mut rows = Vec::new();
    for shard in node.microstore_router().shards().iter() {
        for row in shard
            .snapshot()?
            .scan_prefix_iter(&prefix, volume::tree::MAX_SCAN)
        {
            rows.push(row?.0.to_vec());
        }
    }
    let mut expected = expected
        .iter()
        .map(|key| keys::row_key(id, key))
        .collect::<Result<Vec<_>>>()?;
    expected.sort();
    rows.sort();
    assert_eq!(rows, expected);
    Ok(())
}

#[test]
fn expiry_and_recreation_survive_promotion() -> Result<()> {
    const ROOT: &str = "GAMJA_KV_GENERATION_ROOT";
    const PHASE: &str = "GAMJA_KV_GENERATION_PHASE";
    if let Some(root) = env::var_os(ROOT) {
        let root = Path::new(&root);
        let phase = env::var(PHASE).unwrap();
        run_phase(root, &phase)?;
        // Libtest also returns success if the exact filter matches zero tests.
        std::fs::create_dir(root.join(phase))?;
        return Ok(());
    }

    let dir = tempfile::tempdir()?;
    for phase in ["write", "promote", "recover"] {
        let status = Command::new(env::current_exe()?)
            .args([
                "--exact",
                "kvstore_generation::expiry_and_recreation_survive_promotion",
                "--nocapture",
            ])
            .env(ROOT, dir.path())
            .env(PHASE, phase)
            .env("TMPDIR", dir.path())
            .status()?;
        assert!(status.success(), "{phase} failed with {status}");
        assert!(dir.path().join(phase).is_dir(), "{phase} did not complete");
    }
    Ok(())
}

fn run_phase(root: &Path, phase: &str) -> Result<()> {
    let term = match phase {
        "write" => 1,
        "promote" => 2,
        "recover" => 3,
        _ => panic!("unknown phase {phase}"),
    };
    let pair = K4ReplicatedAgentPair::start_in(root, "kv-generation", 61, term, term > 1)?;
    let id = pair
        .primary()
        .table_router()
        .unwrap()
        .ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![kvstore_data_spec()],
        })?
        .tables[0]
        .table_id;
    if phase == "write" {
        let kv = engine(pair.primary(), id);
        assert_eq!(
            command(&kv, &["HSET", "key", "old", "secret"]),
            RespValue::integer(1)
        );
        assert_eq!(
            command(&kv, &["PEXPIRE", "key", "1"]),
            RespValue::integer(1)
        );
        check_replicas(&pair, id, 1, false)?;
    } else if phase == "promote" {
        let node = pair.primary();
        let kv = engine(node, id);
        check_generation(node, id, 1, false)?;
        let rt = node.table_router().unwrap().engine_for_table(id)?;
        // Sweep through the rounded TTL even if restart took less than a second.
        let through = schema::ttl_secs_for(kv.now_ms() + 1);
        TtlReaper::new(rt.engine()).reap_expired_once(id, through, 16)?;
        assert_eq!(command(&kv, &["HGET", "key", "old"]), RespValue::Null);
        let pk = schema::data_pk(&session().keyspace(), b"key").unwrap();
        check_rows(
            node,
            id,
            &[
                schema::table_key(&pk, schema::WATERMARK_SK),
                schema::table_key(&pk, schema::hash_sk(1, b"old").unwrap()),
            ],
        )?;
        // Either the cleaner commits first or its root guard loses to HSET.
        // A second sweep must converge without touching generation two.
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            let cleanup = scope.spawn(|| {
                start.wait();
                kv.reclaim_retired_rows(&session().keyspace(), b"key", 16)
                    .unwrap()
            });
            start.wait();
            assert_eq!(
                command(&kv, &["HSET", "key", "new", "ok"]),
                RespValue::integer(1)
            );
            cleanup.join().unwrap();
        });
        kv.reclaim_retired_rows(&session().keyspace(), b"key", 16)
            .unwrap();
        check_replicas(&pair, id, 2, false)?;
        check_rows(
            node,
            id,
            &[
                schema::table_key(&pk, schema::WATERMARK_SK),
                schema::table_key(&pk, schema::META_SK),
                schema::table_key(&pk, schema::hash_sk(2, b"new").unwrap()),
                schema::key_index_key(&session().keyspace(), b"key").unwrap(),
            ],
        )?;
        assert_eq!(command(&kv, &["HGET", "key", "old"]), RespValue::Null);
        assert_eq!(command(&kv, &["HGET", "key", "new"]), RespValue::bulk("ok"));
        assert_eq!(command(&kv, &["DEL", "key"]), RespValue::integer(1));
        check_replicas(&pair, id, 2, true)?;
    } else {
        let kv = engine(pair.primary(), id);
        check_replicas(&pair, id, 2, true)?;
        assert_eq!(command(&kv, &["RPUSH", "key", "x"]), RespValue::integer(1));
        check_replicas(&pair, id, 3, false)?;
        assert_eq!(command(&kv, &["DEL", "key"]), RespValue::integer(1));
        check_replicas(&pair, id, 3, true)?;
    }
    pair.shutdown()
}
