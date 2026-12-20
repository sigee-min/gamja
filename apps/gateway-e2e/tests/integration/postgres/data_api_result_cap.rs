//! Integration & regression tests for #1584 Data API result cap headers:
//! - `x-gamja-result-max-rows: 1000` against a 5M-row streaming `SELECT *` returns 1,000 rows,
//!   sets `x-gamja-result-truncated: true`, and keeps the internal `GJRDB1` RPC frame bounded.
//! - `x-gamja-result-max-bytes: 1048576` returns a whole-row prefix `<= 1 MiB` (both RPC frame
//!   and Data API JSON body) and sets `x-gamja-result-truncated: true`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::common;

use common::{LiveRdbStack, mint_akia_key};
use contracts::{
    headers,
    rdb::{
        MAX_RDB_WIRE_FRAME_BYTES, RdbPort, RdbResponse, RdbResultCap, RdbSessionContext,
        encode_rdb_response,
    },
    table::ordered_i64,
};
use gateway_kit::http::test_support::{DATA_API_ALLOW_POLICY, execute_body};
use model::binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame};
use serde_json::{Value, json};
use std::time::Duration;
use transport::{AgentEndpoint, AgentPool, AgentPoolConfig, bootstrap::load_committed_pki};
use volume::KvOp;

fn encode_five_million_row(schema_version: u64, id: i64, body: &[u8]) -> Vec<u8> {
    seal_versioned_frame(
        &Magic::RdbTupleV1.as_6(),
        1,
        Endian::Big,
        48 + body.len(),
        |w| {
            w.write_u64_be(schema_version);
            w.write_u16_be(2);
            w.write_u16_be(0);
            w.write_u8(0);
            w.write_bytes(&id.to_be_bytes());
            w.write_u8(0);
            w.write_bytes_u32(body, 16 * 1024 * 1024, "rdb_inline_col", Endian::Big)?;
            Ok(())
        },
    )
    .unwrap()
}

mod scale {
    use super::*;
    #[tokio::test]
    async fn data_api_max_rows_and_max_bytes_cap() {
        result_cap::<100_000>().await;
    }

    #[tokio::test]
    #[ignore = "heavy: five million rows"]
    async fn data_api_max_rows_and_max_bytes_cap_five_million_row_select() {
        result_cap::<5_000_000>().await;
    }
}

#[tokio::test]
async fn data_api_json_rejects_duplicate_labels() {
    const SECRET: &str = "arn:aws:secretsmanager:us-east-1:000000000000:secret:db-cred";
    let stack = LiveRdbStack::data_api(1, SECRET).await;
    let authority = stack.authority();
    let (ak, sk) = mint_akia_key(&authority, "rdb-dup-tester", DATA_API_ALLOW_POLICY).await;
    authority.authorizer().record_security_sync();
    stack.sync_gw_authz();
    let addr = stack.gw.data_api_addr();
    let call = async |sql: &str, json_mode: bool, hdrs: &[(&str, &str)]| {
        let mut req = execute_body(sql);
        if json_mode {
            req["formatRecordsAs"] = json!("JSON");
        }
        super::common::live_data_request(&stack, addr, "/Execute", &req, (&ak, &sk, None), hdrs)
            .await
    };
    for (sql, hdrs) in [
        ("SELECT 1 AS x, 2 AS x", &[][..]),
        (
            "SELECT 1 AS x, 2 AS x",
            &[(headers::RDB_RESULT_MAX_BYTES, "1024")][..],
        ),
        ("SELECT 1 AS x, 2 AS x WHERE false", &[][..]),
    ] {
        let (status, rh, body) = call(sql, true, hdrs).await;
        let err = rh
            .iter()
            .find(|(k, _)| k == "x-amzn-errortype")
            .map(|(_, v)| v.as_str());
        assert_eq!(
            (status, err),
            (400, Some("BadRequestException")),
            "{sql}: {}",
            String::from_utf8_lossy(&body)
        );
        assert!(String::from_utf8_lossy(&body).contains("duplicate"));
    }
    let (_, _, raw) = call("SELECT 1 AS x, 2 AS x", false, &[]).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&raw).unwrap()["records"],
        json!([[{"longValue": 1}, {"longValue": 2}]])
    );
    let (st, _, cs) = call("SELECT 1 AS x, 1 AS \"X\"", true, &[]).await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&cs));
    let cs_json: Value = serde_json::from_slice(&cs).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(cs_json["formattedRecords"].as_str().unwrap()).unwrap(),
        json!([{"x": 1, "X": 1}])
    );
    assert_eq!(
        call("CREATE TABLE t (id INT PRIMARY KEY, body TEXT)", false, &[])
            .await
            .0,
        200
    );
    let pad = "a".repeat(300);
    let ins = format!("INSERT INTO t VALUES (1, '{pad}'), (2, '{pad}'), (3, '{pad}')");
    assert_eq!(call(&ins, false, &[]).await.0, 200);
    let (st, rh, tb) = call(
        "SELECT id AS a, body AS b FROM t ORDER BY id",
        true,
        &[(headers::RDB_RESULT_MAX_BYTES, "700")],
    )
    .await;
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&tb));
    assert!(
        rh.iter()
            .any(|(k, v)| k == headers::RDB_RESULT_TRUNCATED && v == "true")
    );
    assert!(tb.len() <= 700);
    let t_json: Value = serde_json::from_slice(&tb).unwrap();
    let rows: Value = serde_json::from_str(t_json["formattedRecords"].as_str().unwrap()).unwrap();
    let arr = rows.as_array().unwrap();
    assert!((1..3).contains(&arr.len()) && arr[0].get("a").is_some() && arr[0].get("b").is_some());
    let nsql = "SELECT ARRAY[ARRAY[id, id + 1], ARRAY[id + 2, id + 3]] AS m FROM t ORDER BY id";
    let (st, _, raw) = call(nsql, false, &[]).await;
    let m0 = json!([{"arrayValue":{"arrayValues":[{"longValues":[1,2]},{"longValues":[3,4]}]}}]);
    let rec0 = &serde_json::from_slice::<Value>(&raw).unwrap()["records"][0];
    assert_eq!((st, rec0), (200, &m0));
    let (st, _, fj) = call(nsql, true, &[]).await;
    let fj: Value = serde_json::from_slice(&fj).unwrap();
    let f0: Value = serde_json::from_str(fj["formattedRecords"].as_str().unwrap()).unwrap();
    assert_eq!((st, &f0[0]), (200, &json!({"m": [[1, 2], [3, 4]]})));
    let cap_s = (raw.len() - 1).to_string();
    let (st, rh, cb) = call(nsql, false, &[(headers::RDB_RESULT_MAX_BYTES, &cap_s)]).await;
    let c: Value = serde_json::from_slice(&cb).unwrap();
    let tr = rh.contains(&(headers::RDB_RESULT_TRUNCATED.into(), "true".into()));
    assert!(st == 200 && tr && cb.len() < raw.len() && c["records"].as_array().unwrap().len() == 2);
    let bad = |st: u16, rh: &[(String, String)], b: &[u8], msg: &str| {
        let s = String::from_utf8_lossy(b);
        let et = ("x-amzn-errortype".into(), "BadRequestException".into());
        let ok_err = st == 400 && rh.contains(&et) && s.contains(msg);
        let no_ok = !s.contains("records") && !s.contains("Records") && !s.contains("Fields");
        let no_tr = !rh.iter().any(|(k, _)| k == headers::RDB_RESULT_TRUNCATED);
        assert!(
            ok_err && no_ok && !s.contains("updateResults") && no_tr,
            "{s}"
        );
    };
    for sql in [
        "SELECT 'NaN'::float4",
        "SELECT 'Infinity'::float4",
        "SELECT '-Infinity'::float4",
        "SELECT 'NaN'::float8",
        "SELECT 'Infinity'::float8",
        "SELECT '-Infinity'::float8",
        "SELECT ARRAY[ARRAY[1.0::float8, 'NaN'::float8]]",
        "SELECT ARRAY[ARRAY['Infinity'::float4]]",
    ] {
        for jm in [false, true] {
            let (st, rh, b) = call(sql, jm, &[]).await;
            bad(st, &rh, &b, "non-finite float");
        }
    }
    for (sql, tw, jw) in [
        ("SELECT ARRAY[NULL, ''] AS a", None, r#"[{"a":[null,""]}]"#),
        (
            "SELECT ARRAY['', ''] AS a",
            Some(r#"[[{"arrayValue":{"stringValues":["",""]}}]]"#),
            r#"[{"a":["",""]}]"#,
        ),
        (
            "SELECT ARRAY[ARRAY[NULL, '']] AS a",
            None,
            r#"[{"a":[[null,""]]}]"#,
        ),
        (
            "SELECT NULL::float8 AS n, 1.5::float4 AS f4, -0.0::float8 AS z, 'ok' AS s",
            Some(
                r#"[[{"isNull":true},{"doubleValue":1.5},{"doubleValue":-0.0},{"stringValue":"ok"}]]"#,
            ),
            r#"[{"f4":1.5,"n":null,"s":"ok","z":-0.0}]"#,
        ),
    ] {
        let (st, rh, raw) = call(sql, false, &[]).await;
        match tw {
            Some(want) => {
                let rs = String::from_utf8_lossy(&raw);
                let rec = serde_json::to_string(
                    &serde_json::from_slice::<Value>(&raw).unwrap()["records"],
                )
                .unwrap();
                assert!(
                    st == 200 && rec == want && (!sql.contains("-0.0") || rs.contains("-0.0")),
                    "{rs}"
                );
            }
            None => bad(st, &rh, &raw, "NULL element"),
        }
        let (st, _, fj) = call(sql, true, &[]).await;
        let fstr = serde_json::from_slice::<Value>(&fj).unwrap()["formattedRecords"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!((st, fstr.as_str()), (200, jw), "{sql}");
    }
    let breq = json!({"resourceArn": execute_body("")["resourceArn"], "secretArn": SECRET, "database": "postgres", "sql": "INSERT INTO t VALUES (:id, 'x') RETURNING 'NaN'::float8", "parameterSets": [[{"name": "id", "value": {"longValue": 4}}]]});
    let (st, rh, bb) = super::common::live_data_request(
        &stack,
        addr,
        "/BatchExecute",
        &breq,
        (&ak, &sk, None),
        &[],
    )
    .await;
    bad(st, &rh, &bb, "non-finite float");
    stack.shutdown().await;
}

async fn result_cap<const TOTAL_ROWS: usize>() {
    const SQL: &str = "SELECT * FROM five_million_table ORDER BY id";
    const RDB_ROW_PREFIX: &[u8] = b"\x83rdb/r";
    const ROW_BODY: &[u8] = b"fixture";

    let stack = LiveRdbStack::data_api_with_tuning(
        4,
        "arn:aws:secretsmanager:us-east-1:000000000000:secret:db-cred",
        Some(512 * 1024 * 1024),
        Some(0),
    )
    .await;
    let authority = stack.authority();
    let (ak, sk) = mint_akia_key(&authority, "rdb-cap-tester", DATA_API_ALLOW_POLICY).await;
    authority.authorizer().record_security_sync();
    stack.sync_gw_authz();

    // The database is assigned to one shard. Give each image enough room for that assignment.
    let router = stack.agent.microstore_router();
    let shards = router.shards();
    for (idx, shard) in shards.iter().enumerate() {
        let path = stack._dir.path().join(format!("result-cap-data-{idx}.img"));
        shard.join_online_image(&path, 2 << 30).unwrap();
    }
    let material = load_committed_pki(&stack._dir.path().join("gw-rdb-pki"))
        .unwrap()
        .unwrap();
    let rpc = AgentPool::direct(
        AgentEndpoint::direct(stack.agent.rpc_addr()),
        AgentPoolConfig::mtls(&material.ca_pem, &material.cert_pem, &material.key_pem).unwrap(),
    )
    .unwrap()
    .rdb_client()
    .unwrap();
    let session = RdbSessionContext::default();
    rpc.execute_statement(
        &session,
        "CREATE TABLE five_million_table (id BIGINT PRIMARY KEY, body TEXT NOT NULL)",
        &[],
    )
    .await
    .unwrap();
    // Seed row 1 through the real COPY path so the engine creates the exact key prefix and tuple
    // encoding, then bulk-load rows 2..=TOTAL_ROWS into the owning shard's Store via commit_kv_ops.
    let first = rpc
        .copy_in(
            &session,
            "COPY five_million_table FROM STDIN",
            b"1\tfixture\n",
        )
        .await
        .unwrap();
    assert_eq!(first.rows_affected, 1);

    let (owner_store, row_prefix, schema_version, row_val_len) = {
        let mut found = None;
        for shard in shards.iter() {
            let store = shard.engine_composition_store().0;
            let scan = store.scan_prefix(RDB_ROW_PREFIX, None, 4).unwrap();
            if !scan.entries.is_empty() {
                assert_eq!(scan.entries.len(), 1);
                let (sample_key, sample_val) = &scan.entries[0];
                assert_eq!(sample_key.len(), RDB_ROW_PREFIX.len() + 8 + 1 + 8);
                assert_eq!(sample_key[RDB_ROW_PREFIX.len() + 8], 0x02);
                assert_eq!(
                    &sample_key[RDB_ROW_PREFIX.len() + 9..],
                    &ordered_i64(1).to_be_bytes()
                );
                let mut reader = open_sealed_frame(
                    sample_val,
                    &Magic::RdbTupleV1.as_6(),
                    1,
                    Endian::Big,
                    "rdb_tuple",
                )
                .unwrap();
                let schema_version = reader.read_u64_be().unwrap();
                assert_eq!(
                    encode_five_million_row(schema_version, 1, ROW_BODY),
                    *sample_val,
                    "bulk-seed tuple bytes must match engine COPY encoding byte-for-byte"
                );
                let mut prefix = [0u8; 14];
                prefix.copy_from_slice(&sample_key[..14]);
                found = Some((store, prefix, schema_version, sample_val.len()));
                break;
            }
        }
        found.expect("row 1 written by COPY must exist on one shard")
    };
    drop(shards);
    drop(router);

    let batch_rows = owner_store.limits().max_write_operations;
    let key_len = row_prefix.len() + 1 + 8;
    let mut keys_buf = Vec::with_capacity(batch_rows * key_len);
    let mut vals_buf = Vec::with_capacity(batch_rows * row_val_len);
    for start in (2..=TOTAL_ROWS).step_by(batch_rows) {
        keys_buf.clear();
        vals_buf.clear();
        let end = (start + batch_rows).min(TOTAL_ROWS + 1);
        for id in start..end {
            keys_buf.extend_from_slice(&row_prefix);
            keys_buf.push(0x02);
            keys_buf.extend_from_slice(&ordered_i64(id as i64).to_be_bytes());
            vals_buf.extend_from_slice(&encode_five_million_row(
                schema_version,
                id as i64,
                ROW_BODY,
            ));
        }
        let ops: Vec<KvOp<'_>> = keys_buf
            .chunks_exact(key_len)
            .zip(vals_buf.chunks_exact(row_val_len))
            .map(|(k, v)| KvOp::Put(k, v))
            .collect();
        owner_store
            .commit_kv_ops(&ops, Duration::from_secs(30))
            .unwrap_or_else(|err| panic!("bulk seed batch at {start}: {err}"));
    }

    // Check the exact encoded result from the agent's production RPC execution path.
    for (cap, frame_bound) in [
        (
            RdbResultCap {
                max_rows: Some(1_000),
                max_bytes: None,
            },
            3 * 1024 * 1024 - 1,
        ),
        (
            RdbResultCap {
                max_rows: None,
                max_bytes: Some(1_048_576),
            },
            1_048_576,
        ),
    ] {
        let result = rpc
            .execute_statement_capped(&session, SQL, &[], Some(cap))
            .await
            .unwrap();
        assert!(result.truncated);
        if let Some(max_rows) = cap.max_rows {
            assert_eq!(result.rows.len(), max_rows);
        }
        assert!(!result.rows.is_empty());
        let frame = encode_rdb_response(&RdbResponse::Query(result)).unwrap();
        assert!(frame.len() <= frame_bound && frame.len() <= MAX_RDB_WIRE_FRAME_BYTES);
    }

    let addr = stack.gw.data_api_addr();
    for (headers, format_json) in [
        ([(headers::RDB_RESULT_MAX_ROWS, "1000")], false),
        ([(headers::RDB_RESULT_MAX_BYTES, "1048576")], false),
        ([(headers::RDB_RESULT_MAX_BYTES, "65536")], true),
    ] {
        let mut request = execute_body(SQL);
        if format_json {
            request["formatRecordsAs"] = json!("JSON");
        }
        let (status, response_headers, body) = super::common::live_data_request(
            &stack,
            addr,
            "/Execute",
            &request,
            (&ak, &sk, None),
            &headers,
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        assert!(
            response_headers
                .iter()
                .any(|(key, value)| key == headers::RDB_RESULT_TRUNCATED && value == "true")
        );
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        if headers[0].0 == headers::RDB_RESULT_MAX_ROWS {
            assert_eq!(parsed["records"].as_array().unwrap().len(), 1_000);
            assert_eq!(parsed["records"][0][0]["longValue"], 1);
            assert_eq!(parsed["records"][999][0]["longValue"], 1_000);
        } else if format_json {
            assert!(body.len() <= 65_536);
            let rows: Value =
                serde_json::from_str(parsed["formattedRecords"].as_str().unwrap()).unwrap();
            assert!(!rows.as_array().unwrap().is_empty());
        } else {
            assert!(body.len() <= 1_048_576);
            let records = parsed["records"].as_array().unwrap();
            assert!(!records.is_empty());
            assert!(records.iter().all(|r| r.as_array().unwrap().len() == 2));
        }
    }

    let (status, response_headers, body) = super::common::live_data_request(
        &stack,
        addr,
        "/Execute",
        &execute_body(&format!(
            "SELECT id, body FROM five_million_table WHERE id > {} ORDER BY id ASC LIMIT 10",
            TOTAL_ROWS - 10
        )),
        (&ak, &sk, None),
        &[(headers::RDB_RESULT_MAX_ROWS, "10")],
    )
    .await;
    assert_eq!(status, 200);
    assert!(
        !response_headers
            .iter()
            .any(|(key, _)| key == headers::RDB_RESULT_TRUNCATED)
    );
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    let records = parsed["records"].as_array().unwrap();
    assert_eq!(records.len(), 10);
    assert_eq!(records[0][0]["longValue"], TOTAL_ROWS - 9);
    assert_eq!(records[9][0]["longValue"], TOTAL_ROWS);

    stack.shutdown().await;
}
