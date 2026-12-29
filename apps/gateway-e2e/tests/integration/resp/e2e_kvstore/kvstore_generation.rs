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
        assert_zero_residual_storage(
            node,
            &[&keys::ttl_prefix(id)?, &keys::kv_retirement_prefix(id)?],
        )?;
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
    for rows in [255, 256, 300] {
        let case = dir.path().join(rows.to_string());
        std::fs::create_dir(&case)?;
        for phase in ["write", "promote", "recover"] {
            let status = Command::new(env::current_exe()?)
                .args([
                    "--exact",
                    "resp::e2e_kvstore::kvstore_generation::expiry_and_recreation_survive_promotion",
                    "--nocapture",
                ])
                .env(ROOT, &case)
                .env(PHASE, phase)
                .env("TMPDIR", dir.path())
                .status()?;
            assert!(status.success(), "{phase} failed with {status}");
            assert!(case.join(phase).is_dir(), "{phase} did not complete");
        }
    }
    Ok(())
}

pub(super) fn drain(node: &AgentNode, id: TableId) -> Result<()> {
    let rt = node.table_router().unwrap().engine_for_table(id)?;
    for _ in 0..64 {
        rt.kv_retirement_step()?;
        if rt
            .engine()
            .store()
            .snapshot()?
            .scan_prefix(&keys::kv_retirement_prefix(id)?, None, 1)?
            .entries
            .is_empty()
        {
            return Ok(());
        }
    }
    panic!("retirement queue failed to drain")
}

fn seed(kv: &KvEngine, rows: usize) {
    for start in (0..rows).step_by(32) {
        let count = (rows - start).min(32);
        let mut args = vec!["HSET".into(), "key".into()];
        for i in start..start + count {
            args.push(format!("old{i:04}").into());
            // Exercise a real slab release on the final page.
            args.push(if i + 1 == rows {
                vec![7; 80 * 1024].into()
            } else {
                "secret".into()
            });
        }
        assert_eq!(
            kv.execute(&mut session(), &args),
            RespValue::integer(count as i64)
        );
    }
}

fn check_terminal_commands(pair: &K4ReplicatedAgentPair, id: TableId, mut high: u64) -> Result<()> {
    let kv = engine(pair.primary(), id);
    for (create, remove, expected) in [
        (
            vec!["HSET", "key", "f", "v"],
            vec!["HDEL", "key", "f"],
            RespValue::integer(1),
        ),
        (
            vec!["RPUSH", "key", "v"],
            vec!["LPOP", "key"],
            RespValue::bulk("v"),
        ),
        (
            vec!["SADD", "key", "v"],
            vec!["SREM", "key", "v"],
            RespValue::integer(1),
        ),
        (
            vec!["ZADD", "key", "1", "v"],
            vec!["ZREM", "key", "v"],
            RespValue::integer(1),
        ),
        (
            vec!["SADD", "key", "v"],
            vec!["EXPIRE", "key", "0"],
            RespValue::integer(1),
        ),
        (
            vec!["ZADD", "key", "1", "v"],
            vec!["SET", "key", "string"],
            RespValue::ok(),
        ),
    ] {
        assert_eq!(command(&kv, &create), RespValue::integer(1));
        high += 1;
        assert_eq!(command(&kv, &remove), expected);
        if remove[0] == "SET" {
            high += 1;
            drain(pair.primary(), id)?;
            assert_eq!(command(&kv, &["GET", "key"]), RespValue::bulk("string"));
            assert_eq!(command(&kv, &["DEL", "key"]), RespValue::integer(1));
        }
        drain(pair.primary(), id)?;
        check_replicas(pair, id, high, true)?;
    }
    Ok(())
}

fn run_phase(root: &Path, phase: &str) -> Result<()> {
    let rows: usize = root.file_name().unwrap().to_str().unwrap().parse().unwrap();
    let term = match phase {
        "write" => 1,
        "promote" => 2,
        "recover" => 3,
        _ => panic!("unknown phase {phase}"),
    };
    let pair = K4ReplicatedAgentPair::start_in(root, "kv-generation", 61, term > 1)?;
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
        seed(&kv, rows);
        assert!(pair.primary().slab_fabric().cas_index().live_bytes() > 0);
        match rows {
            255 => assert_eq!(command(&kv, &["DEL", "key"]), RespValue::integer(1)),
            256 => assert_eq!(command(&kv, &["MSET", "key", "string"]), RespValue::ok()),
            _ => assert_eq!(
                command(&kv, &["PEXPIRE", "key", "1"]),
                RespValue::integer(1)
            ),
        }
        check_replicas(&pair, id, if rows == 256 { 2 } else { 1 }, false)?;
    } else if phase == "promote" {
        let node = pair.primary();
        let kv = engine(node, id);
        let rt = node.table_router().unwrap().engine_for_table(id)?;
        if rows == 300 {
            TtlReaper::new(rt.engine()).reap_expired_once(
                id,
                schema::ttl_secs_for(kv.now_ms() + 1),
                16,
            )?;
        } else if rows == 256 {
            assert_eq!(command(&kv, &["GET", "key"]), RespValue::bulk("string"));
            assert_eq!(command(&kv, &["DEL", "key"]), RespValue::integer(1));
        }
        assert_eq!(command(&kv, &["HGET", "key", "old0000"]), RespValue::Null);
        let pk = schema::data_pk(&session().keyspace(), b"key").unwrap();
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            let cleanup = scope.spawn(|| {
                start.wait();
                drain(node, id)
            });
            start.wait();
            assert_eq!(
                command(&kv, &["HSET", "key", "new", "ok"]),
                RespValue::integer(1)
            );
            cleanup.join().unwrap()
        })?;
        let live = if rows == 256 { 3 } else { 2 };
        check_replicas(&pair, id, live, false)?;
        for replica in [pair.primary(), pair.follower()] {
            check_rows(
                replica,
                id,
                &[
                    schema::table_key(&pk, schema::WATERMARK_SK),
                    schema::table_key(&pk, schema::META_SK),
                    schema::table_key(&pk, schema::hash_sk(live, b"new").unwrap()),
                    schema::key_index_key(&session().keyspace(), b"key").unwrap(),
                ],
            )?;
            assert_zero_residual_storage(
                replica,
                &[&keys::kv_retirement_prefix(id)?, &keys::ttl_prefix(id)?],
            )?;
        }
        assert_eq!(command(&kv, &["HGET", "key", "new"]), RespValue::bulk("ok"));
        assert_eq!(command(&kv, &["DEL", "key"]), RespValue::integer(1));
        drain(node, id)?;
        check_replicas(&pair, id, live, true)?;
    } else {
        let kv = engine(pair.primary(), id);
        let high = if rows == 256 { 3 } else { 2 };
        check_replicas(&pair, id, high, true)?;
        assert_eq!(command(&kv, &["RPUSH", "key", "x"]), RespValue::integer(1));
        check_replicas(&pair, id, high + 1, false)?;
        assert_eq!(command(&kv, &["DEL", "key"]), RespValue::integer(1));
        drain(pair.primary(), id)?;
        check_replicas(&pair, id, high + 1, true)?;
        if rows == 256 {
            check_terminal_commands(&pair, id, high + 1)?;
        }
    }
    pair.shutdown()
}
