//! Real Multi-Process Table + Hybrid Vector E2E Suite (Phase 9 Slice 9D).

use super::msa_e2e::{
    EdgePeerClient, ProcessGuard, SiblingBin, cauth, http_get_raw, init_single_controller,
    issue_token_rpc, provision_e2e_sa, reserve_loopback_addrs, run_bin_ok, spawn_svc, wait_until,
};
use contracts::controller::PeerRole;
use serde_json::{Value, json};
use std::{
    cmp::Ordering as CmpOrdering,
    collections::BTreeSet,
    fs,
    net::SocketAddr,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};
use transport::ControllerClient;

const TABLE_SA_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*"],"Resource":"*"}]}"#;

async fn dyn_raw(
    c: &EdgePeerClient,
    a: SocketAddr,
    ak: &str,
    sk: &str,
    op: &str,
    body: &[u8],
) -> (u16, Value) {
    let (s, b) = c
        .sigv4(a, "dynamodb", ak, sk, "POST", "/", Some(op), body)
        .await;
    let v =
        serde_json::from_slice(&b).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&b)}));
    (s, v)
}
async fn dyn_ok(
    c: &EdgePeerClient,
    a: SocketAddr,
    ak: &str,
    sk: &str,
    op: &str,
    body: &Value,
) -> Value {
    let (s, v) = dyn_raw(c, a, ak, sk, op, &serde_json::to_vec(body).unwrap()).await;
    assert_eq!(s, 200, "{op} failed: {v}");
    v
}
async fn vec_q(
    c: &EdgePeerClient,
    a: SocketAddr,
    ak: &str,
    sk: &str,
    tbl: &str,
    body: &Value,
) -> Value {
    let mut payload = body.clone();
    if let Some(obj) = payload.as_object_mut() {
        obj.insert("TableName".into(), json!(tbl));
    }
    let raw = serde_json::to_vec(&payload).unwrap();
    let (s, b) = c
        .sigv4(
            a,
            "gamjavector",
            ak,
            sk,
            "POST",
            "/",
            Some("GamjaVector_20260101.QueryVectors"),
            &raw,
        )
        .await;
    assert_eq!(s, 200, "vec query failed: {}", String::from_utf8_lossy(&b));
    serde_json::from_slice(&b).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn spawn_agent(
    dir: &Path,
    nid: &str,
    rack: &str,
    rpc: SocketAddr,
    m: SocketAddr,
    ctrl: &str,
    tok: &str,
    logs: &Path,
) -> ProcessGuard {
    let img = dir.join(format!("{nid}.img"));
    run_bin_ok(
        SiblingBin::Cli,
        &["storage", "create-image", img.to_str().unwrap(), "67108864"],
        &[],
    );
    let pki = dir.join(format!("pki-{nid}"));
    spawn_svc(
        SiblingBin::Agent,
        nid,
        &["serve"],
        &format!(
            "GAMJA_NODE_ID={nid}\nGAMJA_RACK={rack}\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={rpc}\nGAMJA_METRICS_BIND={m}\nGAMJA_CONTROLLER={ctrl}\nGAMJA_JOIN_TOKEN={tok}\nGAMJA_PKI_DIR={}\nGAMJA_HEARTBEAT_INTERVAL_MS=250\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true",
            img.display(),
            pki.display()
        ),
        m,
        logs,
    )
}

fn spawn_gw(
    dir: &Path,
    bind: SocketAddr,
    m: SocketAddr,
    ctrl: &str,
    tok: &str,
    logs: &Path,
) -> ProcessGuard {
    spawn_svc(
        SiblingBin::GwTable,
        "gamja-gw-table",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=gw-table-1\nGAMJA_TABLE_BIND={bind}\nGAMJA_METRICS_BIND={m}\nGAMJA_TABLE_REGION=us-east-1\nGAMJA_PUBLIC_ORIGIN=http://{bind}\nGAMJA_ALLOW_INSECURE_LOOPBACK=true\nGAMJA_CONTROLLER={ctrl}\nGAMJA_JOIN_TOKEN={tok}\nGAMJA_PKI_DIR={}\nGAMJA_CERT_DNS=localhost\nGAMJA_CERT_IPS=127.0.0.1",
            dir.join("pki-gw").display()
        ),
        m,
        logs,
    )
}

fn build_vecs(
    seed: u64,
    dim: usize,
    k: usize,
    n: usize,
    qn: usize,
) -> (Vec<Vec<f32>>, Vec<Vec<f32>>) {
    let mut s = seed;
    let mut next = || -> f32 {
        s = s.wrapping_add(model::hash::SPLITMIX_GAMMA);
        let z = ((s ^ (s >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9)
            ^ (((s ^ (s >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9)) >> 27))
            .wrapping_mul(0x94d0_49bb_1331_11eb);
        (((z ^ (z >> 31)) >> 40) as f32 / (1u32 << 24) as f32) * 2.0 - 1.0
    };
    let norm = |v: &mut [f32]| {
        let d = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-8);
        v.iter_mut().for_each(|x| *x /= d);
    };
    let cs: Vec<Vec<f32>> = (0..k)
        .map(|_| {
            let mut c: Vec<f32> = (0..dim).map(|_| next()).collect();
            norm(&mut c);
            c
        })
        .collect();
    let sample = |cnt, j: f32, next: &mut dyn FnMut() -> f32| -> Vec<Vec<f32>> {
        (0..cnt)
            .map(|i| {
                let mut v: Vec<f32> = cs[i % k].iter().map(|&c| c + j * next()).collect();
                norm(&mut v);
                v
            })
            .collect()
    };
    (sample(n, 0.18, &mut next), sample(qn, 0.22, &mut next))
}

fn cos_dist(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b).map(|(x, y)| x * y).sum();
    let na = a.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-8);
    let nb = b.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-8);
    1.0 - dot / (na * nb)
}

fn prom_u64(body: &str, name: &str) -> u64 {
    body.lines()
        .find_map(|l| {
            l.trim()
                .rsplit_once(' ')
                .filter(|(m, _)| *m == name)
                .and_then(|(_, v)| v.parse().ok())
        })
        .unwrap_or(0)
}

fn cli_tbl(sub: &str, ctrl: &str, pki: &Path) -> Value {
    let full = format!(
        "table {sub} --controller {ctrl} --pki-dir {}",
        pki.display()
    );
    let args: Vec<&str> = full.split_whitespace().collect();
    serde_json::from_slice(&run_bin_ok(SiblingBin::Cli, &args, &[]).stdout).unwrap()
}

#[test]
fn table_vector_e2e_dynamo_hybrid_vector_and_online_split() {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();
        let a = reserve_loopback_addrs(12);
        let (_ctrl, co, pki) = init_single_controller(dir.path(), a[0], a[1], "table-vector-e2e", 81, &logs);
        let cc = ControllerClient::connect_mtls_files(vec![co.clone()], &pki).unwrap();
        let (t1, t2, t3, tgw, tcon) = (
            issue_token_rpc(&cc, PeerRole::Agent, "agent-1"),
            issue_token_rpc(&cc, PeerRole::Agent, "agent-2"),
            issue_token_rpc(&cc, PeerRole::Agent, "agent-3"),
            issue_token_rpc(&cc, PeerRole::GatewayTable, "gw-table-1"),
            issue_token_rpc(&cc, PeerRole::Console, "console-tbl"),
        );

        let _a1 = spawn_agent(dir.path(), "agent-1", "rack-1", a[2], a[3], &co, &t1, &logs);
        let _a2 = spawn_agent(dir.path(), "agent-2", "rack-2", a[4], a[5], &co, &t2, &logs);
        wait_until(15, "2 agents", || (cc.cluster_snapshot().ok()?.agents.len() >= 2).then_some(()));
        let http = EdgePeerClient::enroll(&cc, &co, "edge-data-1");
        let (ak, sk) = provision_e2e_sa(&http, dir.path(), "tbl", a[10], a[11], &cauth(&co, &tcon, &dir.path().join("pki-con")), &logs, TABLE_SA_POLICY).await;
        let _gw = spawn_gw(dir.path(), a[8], a[9], &co, &tgw, &logs);
        let gw = a[8];

        // 1. DynamoDB CRUD, LSI, ConditionExpression, TransactWrite (abort+commit), TTL, CLI list/describe.
        let ct: Value = serde_json::from_str(r#"{"TableName":"orders_tbl","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"},{"AttributeName":"sk","AttributeType":"N"},{"AttributeName":"score","AttributeType":"N"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}],"LocalSecondaryIndexes":[{"IndexName":"by_score","KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"score","KeyType":"RANGE"}],"Projection":{"ProjectionType":"ALL"}}],"TimeToLiveSpecification":{"AttributeName":"ttl","Enabled":true}}"#).unwrap();
        dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.CreateTable", &ct).await;
        assert!(cli_tbl("list", &co, &pki)["tables"].as_array().unwrap().iter().any(|t| t["name"] == "orders_tbl"));
        let ord_id = cli_tbl("describe orders_tbl", &co, &pki)["schema"]["id"].as_u64().unwrap();
        assert_eq!(cli_tbl(&format!("describe {ord_id}"), &co, &pki)["schema"]["name"], "orders_tbl");
        assert_eq!(cli_tbl("vector describe orders_tbl", &co, &pki)["table_id"], ord_id);
        assert!(!std::process::Command::new(env!("CARGO_BIN_EXE_gamja")).args(["table", "describe", "missing_tbl", "--controller", &co, "--pki-dir", pki.to_str().unwrap()]).output().unwrap().status.success());

        let now = model::time::now_secs();
        for (pk, sk_v, sc, cnt, ttl) in [("u1", 1, 50, 1, None), ("u1", 2, 90, 2, None), ("u1", 3, 20, 3, None), ("u2", 1, 70, 5, None), ("u1", 999, 99, 1, Some(now - 60))] {
            let mut it = json!({"pk":{"S":pk},"sk":{"N":sk_v.to_string()},"score":{"N":sc.to_string()},"cnt":{"N":cnt.to_string()},"status":{"S":"open"}});
            if let Some(t) = ttl { it["ttl"] = json!({"N": t.to_string()}); }
            dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.PutItem", &json!({"TableName":"orders_tbl","Item":it})).await;
        }
        let (cs, ce) = dyn_raw(&http, gw, &ak, &sk, "DynamoDB_20120810.PutItem", br#"{"TableName":"orders_tbl","Item":{"pk":{"S":"u1"},"sk":{"N":"1"},"score":{"N":"1"},"cnt":{"N":"1"}},"ConditionExpression":"attribute_not_exists(pk)"}"#).await;
        assert!(cs == 400 && ce["__type"].as_str().unwrap().ends_with("ConditionalCheckFailedException"));
        let upd = dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.UpdateItem", &serde_json::from_str(r##"{"TableName":"orders_tbl","Key":{"pk":{"S":"u1"},"sk":{"N":"1"}},"UpdateExpression":"SET #st = :c, cnt = cnt + :i","ConditionExpression":"cnt = :e","ExpressionAttributeNames":{"#st":"status"},"ExpressionAttributeValues":{":c":{"S":"closed"},":i":{"N":"9"},":e":{"N":"1"}},"ReturnValues":"ALL_NEW"}"##).unwrap()).await;
        assert!(upd["Attributes"]["status"]["S"] == "closed" && upd["Attributes"]["cnt"]["N"] == "10");
        assert_eq!(dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.DeleteItem", &serde_json::from_str(r#"{"TableName":"orders_tbl","Key":{"pk":{"S":"u2"},"sk":{"N":"1"}},"ReturnValues":"ALL_OLD"}"#).unwrap()).await["Attributes"]["pk"]["S"], "u2");
        assert!(dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.GetItem", &serde_json::from_str(r#"{"TableName":"orders_tbl","Key":{"pk":{"S":"u2"},"sk":{"N":"1"}},"ConsistentRead":true}"#).unwrap()).await.get("Item").is_none());

        let qb = dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.Query", &serde_json::from_str(r#"{"TableName":"orders_tbl","KeyConditionExpression":"pk = :pk AND sk BETWEEN :lo AND :hi","ExpressionAttributeValues":{":pk":{"S":"u1"},":lo":{"N":"1"},":hi":{"N":"10"}},"ScanIndexForward":false,"ConsistentRead":true}"#).unwrap()).await;
        assert_eq!(qb["Items"].as_array().unwrap().iter().map(|i| i["sk"]["N"].as_str().unwrap()).collect::<Vec<_>>(), vec!["3", "2", "1"]);
        let ql = dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.Query", &serde_json::from_str(r#"{"TableName":"orders_tbl","IndexName":"by_score","KeyConditionExpression":"pk = :pk AND score >= :m","ExpressionAttributeValues":{":pk":{"S":"u1"},":m":{"N":"50"}},"ScanIndexForward":true}"#).unwrap()).await;
        assert!(ql["Items"].as_array().unwrap().iter().map(|i| i["score"]["N"].as_str().unwrap()).collect::<Vec<_>>().starts_with(&["50", "90"]));

        let (as_, ab) = dyn_raw(&http, gw, &ak, &sk, "DynamoDB_20120810.TransactWriteItems", br#"{"TransactItems":[{"Put":{"TableName":"orders_tbl","Item":{"pk":{"S":"u3"},"sk":{"N":"1"},"score":{"N":"5"},"cnt":{"N":"1"}}}},{"ConditionCheck":{"TableName":"orders_tbl","Key":{"pk":{"S":"u1"},"sk":{"N":"1"}},"ConditionExpression":"cnt = :w","ExpressionAttributeValues":{":w":{"N":"999"}}}}]}"#).await;
        assert!(as_ == 400 && ab["__type"].as_str().unwrap().ends_with("TransactionCanceledException"));
        assert!(dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.GetItem", &serde_json::from_str(r#"{"TableName":"orders_tbl","Key":{"pk":{"S":"u3"},"sk":{"N":"1"}},"ConsistentRead":true}"#).unwrap()).await.get("Item").is_none());
        dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.TransactWriteItems", &serde_json::from_str(r#"{"ClientRequestToken":"tx-1","TransactItems":[{"Put":{"TableName":"orders_tbl","Item":{"pk":{"S":"u3"},"sk":{"N":"1"},"score":{"N":"5"},"cnt":{"N":"1"}}}},{"Update":{"TableName":"orders_tbl","Key":{"pk":{"S":"u1"},"sk":{"N":"1"}},"UpdateExpression":"SET cnt = cnt + :i","ExpressionAttributeValues":{":i":{"N":"5"}}}}]}"#).unwrap()).await;
        assert_eq!(dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.GetItem", &serde_json::from_str(r#"{"TableName":"orders_tbl","Key":{"pk":{"S":"u1"},"sk":{"N":"1"}},"ConsistentRead":true}"#).unwrap()).await["Item"]["cnt"]["N"], "15");
        let ttl_dl = Instant::now() + Duration::from_secs(15);
        while dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.GetItem", &serde_json::from_str(r#"{"TableName":"orders_tbl","Key":{"pk":{"S":"u1"},"sk":{"N":"999"}},"ConsistentRead":true}"#).unwrap()).await.get("Item").is_some() {
            assert!(Instant::now() < ttl_dl, "TTL item not reaped");
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        // 1b. Index dialect contract: CLI vs DynamoDB vs User API defaults, BM25, boundaries, errors, round-trip.
        let cs = cli_tbl("vector create cli_idx_tbl --namespace root --dense d_idx:emb:16 --sparse s_idx:body:bm25:unicode:1500:700 --payload p_idx:tags:tagset --multivec mv_idx:tok:8 --dry-run", &co, &pki)["request"]["spec"].clone();
        assert!(cs["vector_indexes"][0]["quantization"] == "Int8Scalar" && cs["vector_indexes"][0]["metric"] == "Cosine" && cs["vector_indexes"][0]["nlist"] == 16 && cs["sparse_indexes"][0]["metric"]["Bm25"] == json!({"k1_millis":1500,"b_millis":700}) && cs["sparse_indexes"][0]["tokenizer"] == "UnicodeWordCjk2Gram" && cs["payload_indexes"][0]["field_type"] == "TagSet" && cs["multi_vector_indexes"][0]["metric"] == "Dot" && cs["multi_vector_indexes"][0]["compression"] == "RaBitQ4");
        for (extra, needle) in [
            ("--dense bad:emb:16:cosine:bogus", "unsupported vector quantization"),
            ("--sparse bad:body:bm25:bogus", "invalid sparse tokenizer"),
            ("--payload bad:t:bogus", "invalid payload field type"),
            ("--dense bad:emb:0", "vector dimension must be within 1..=16384"),
            ("--dense dup:emb:16 --payload dup:t:keyword", "duplicate index name in table"),
            ("--top-k 5", "unknown vector create flag"),
            ("--dense bad:emb:abc", "dense spec dimension must be u16"),
            ("--sparse bad:body:bm25:unicode:abc:500", "invalid k1_millis"),
            ("--sparse s_dot:tok:dot:pretokenized:bad:bad", "dot metric does not accept"),
            ("--sparse s_dot:tok:dot:pretokenized:1500:700", "dot metric does not accept"),
            ("--sparse s_dot:tok:dot:unicode:1500", "dot metric does not accept"),
            ("--sparse s_dot:tok:SPLADE:pretokenized:1200:750", "dot metric does not accept"),
            ("--pk", "--pk requires"),
        ] {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_gamja")).args(format!("table vector create bad_tbl --namespace root --dry-run {extra}").split_whitespace()).output().unwrap();
            assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains(needle), "{extra}: {}", String::from_utf8_lossy(&out.stderr));
        }
        let no_ns = std::process::Command::new(env!("CARGO_BIN_EXE_gamja")).args(["table", "vector", "create", "bad_tbl", "--dry-run"]).output().unwrap();
        assert!(!no_ns.status.success() && String::from_utf8_lossy(&no_ns.stderr).contains("vector create requires --namespace <ns>"));
        let ro = cli_tbl("vector create ro_tbl --dry-run --partitions 2 --sk sk:number --pk id:binary --sparse s_dot:tok:dot:pretokenized --multivec mv2:m:4:l2:float16 --namespace root", &co, &pki)["request"].clone();
        assert!(ro["initial_partitions"] == 2 && ro["spec"]["key_schema"]["partition_key"] == json!({"name":"id","kind":"Binary"}) && ro["spec"]["key_schema"]["sort_key"] == json!({"name":"sk","kind":"Number"}) && ro["spec"]["sparse_indexes"][0]["metric"] == "DotProduct" && ro["spec"]["multi_vector_indexes"][0]["metric"] == "L2" && ro["spec"]["multi_vector_indexes"][0]["compression"] == "Float16");
        let desc = dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.CreateTable", &json!({"TableName":"ddb_idx_tbl","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"VectorIndexes":[{"IndexName":"d_idx","VectorAttribute":"emb","Dimension":16}],"SparseIndexes":[{"IndexName":"s_bm25","Attribute":"body"},{"IndexName":"s_dot","Attribute":"toks","Metric":{"DOT_PRODUCT":{}},"Tokenizer":"PRE_TOKENIZED_SPARSE"}],"PayloadIndexes":[{"IndexName":"p_kw","Attribute":"cat","FieldType":"KEYWORD"}],"MultiVectorIndexes":[{"IndexName":"mv_idx","Attribute":"mv","Dimensions":8}]})).await["TableDescription"].clone();
        let d_rt = contracts::table::json_codec::decode_table_description(&desc, contracts::table::TableOwnership::user("root")).unwrap();
        assert!(d_rt.vector_indexes[0].quantization == contracts::table::QuantizationKind::Float32 && d_rt.multi_vector_indexes[0].metric == contracts::table::DistanceMetric::Cosine && d_rt.multi_vector_indexes[0].compression == contracts::table::QuantizationKind::Float32 && d_rt.sparse_indexes[0].metric == contracts::table::SparseMetric::Bm25 { k1_millis: 1200, b_millis: 750 } && d_rt.sparse_indexes[1].metric == contracts::table::SparseMetric::DotProduct && cli_tbl("describe ddb_idx_tbl", &co, &pki)["schema"]["vector_indexes"][0]["quantization"] == "Float32");
        let (st, eb) = dyn_raw(&http, gw, &ak, &sk, "DynamoDB_20120810.CreateTable", br#"{"TableName":"bad_bm25","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"}],"SparseIndexes":[{"IndexName":"s_bad","Attribute":"body","BMillis":1001}]}"#).await;
        assert!(st == 400 && eb["message"].as_str().unwrap_or("").contains("BM25 b_millis must be within 0..=1000"), "{st} {eb}");
        let u_spec = contracts::table::json_codec::build_user_table_spec(serde_json::from_value(json!({"name":"usr_idx_tbl","partition_key":{"name":"pk","kind":"s"},"vector_indexes":[{"name":"d_idx","vector_attr":"emb","dimension":16,"metric":"cosine","quantization":"int8"}],"sparse_indexes":[{"name":"s_idx","attribute":"body","metric":"SPLADE","tokenizer":"cjk"}],"payload_indexes":[{"name":"p_idx","attribute":"tags","field_type":"tags"}],"multi_vector_indexes":[{"name":"mv_idx","attribute":"mv","dimensions":8,"metric":"MAXSIM_COSINE"}]})).unwrap(), 1, "root").unwrap();
        assert!(u_spec.multi_vector_indexes[0].metric == contracts::table::DistanceMetric::Cosine && u_spec.multi_vector_indexes[0].compression == contracts::table::QuantizationKind::RaBitQ4 && u_spec.sparse_indexes[0].metric == contracts::table::SparseMetric::DotProduct);
        for (req, needle) in [
            (json!({"name":"usr_bad","partition_key":{"name":"pk","kind":"s"},"vector_indexes":[{"name":"d_idx","vector_attr":"emb","dimension":16,"metric":"cosine","quantization":"int8","nlist":0}]}), "vector index nlist must be within 1..=16384"),
            (json!({"name":"usr_bad","partition_key":{"name":"pk","kind":"s"},"multi_vector_indexes":[{"name":"mv_idx","attribute":"mv","dimensions":4097,"metric":"dot"}]}), "multi-vector dimensions must be within 1..=4096"),
            (json!({"name":"usr_bad","partition_key":{"name":"pk","kind":"s"},"multi_vector_indexes":[{"name":"mv_idx","attribute":"mv","dimensions":8,"metric":"BOGUS"}]}), "unsupported distance metric 'BOGUS'"),
        ] {
            assert!(contracts::table::json_codec::build_user_table_spec(serde_json::from_value(req).unwrap(), 1, "root").unwrap_err().to_string().contains(needle), "{needle}");
        }

        // 2. Hybrid Filtered Vector Search (INT8 + RABITQ4) Recall@10 >= 0.90 + Prometheus metrics.
        let (vecs_a, queries) = build_vecs(0x5150_9D01, 32, 4, 80, 20);
        let (vecs_b, _) = build_vecs(0x9999_1234, 32, 4, 80, 1);
        for (tbl, q) in [("vec_int8_tbl", "INT8"), ("vec_rabitq_tbl", "RABITQ4")] {
            dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.CreateTable", &json!({"TableName":tbl,"AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"},{"AttributeName":"sk","AttributeType":"N"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}],"VectorIndexes":[{"IndexName":"emb_idx","VectorAttribute":"emb","Dimension":32,"DistanceMetric":"COSINE","Quantization":q,"Nlist":4}]})).await;
            let mut elig = Vec::new();
            for (i, v) in vecs_a[..76].iter().enumerate() {
                let cat = if i % 3 == 0 { "skip" } else { elig.push((i, v.clone())); "keep" };
                dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.PutItem", &json!({"TableName":tbl,"Item":{"pk":{"S":"tenant-a"},"sk":{"N":i.to_string()},"category":{"S":cat},"emb":{"V":v}}})).await;
            }
            for (i, v) in vecs_b.iter().enumerate() {
                dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.PutItem", &json!({"TableName":tbl,"Item":{"pk":{"S":"tenant-b"},"sk":{"N":i.to_string()},"category":{"S":"keep"},"emb":{"V":v}}})).await;
            }
            assert!(cli_tbl(&format!("compact-vectors {tbl} emb_idx"), &co, &pki)["compacted_vectors"].as_u64().unwrap() >= 76);
            for (off, v) in vecs_a[76..].iter().enumerate() {
                let i = 76 + off;
                elig.push((i, v.clone()));
                dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.PutItem", &json!({"TableName":tbl,"Item":{"pk":{"S":"tenant-a"},"sk":{"N":i.to_string()},"category":{"S":"keep"},"emb":{"V":v}}})).await;
            }
            let mut hits_ok = 0usize;
            for qv in &queries {
                let mut sc: Vec<_> = elig.iter().map(|(sk, v)| (*sk, cos_dist(qv, v))).collect();
                sc.sort_by(|x, y| x.1.partial_cmp(&y.1).unwrap_or(CmpOrdering::Equal));
                let truth: BTreeSet<_> = sc.iter().take(10).map(|(sk, _)| *sk).collect();
                let resp = vec_q(&http, gw, &ak, &sk, tbl, &json!({"IndexName":"emb_idx","PartitionKey":"tenant-a","Vector":qv,"TopK":10,"Nprobe":4,"Oversample":32,"FilterExpression":"category = :c","ExpressionAttributeValues":{":c":{"S":"keep"}}})).await;
                let hits = resp["Hits"].as_array().unwrap();
                assert_eq!(hits.len(), 10);
                for h in hits {
                    assert!(h["Key"]["pk"]["S"] == "tenant-a" && h["Item"]["category"]["S"] == "keep");
                    if truth.contains(&h["Item"]["sk"]["N"].as_str().unwrap().parse::<usize>().unwrap()) { hits_ok += 1; }
                }
            }
            assert!((hits_ok as f64) / 200.0 >= 0.90, "Recall@10 {q} < 0.90");
        }
        let proms: Vec<String> = [a[3], a[5]].into_iter().map(|m| http_get_raw(m, "/metrics").unwrap().1).collect();
        assert!(proms.iter().all(|b| !b.contains("GJVEC001") && !b.contains("BinaryRaBitQ") && !b.contains("IVF")));
        let sum = |k: &str| -> u64 { proms.iter().map(|b| prom_u64(b, k)).sum() };
        assert!(sum("gamja_vector_queries_total") >= 40 && sum("gamja_vector_rabitq4_fastscan_queries_total") >= 20 && sum("gamja_vector_segments") >= 2 && sum("gamja_vector_hot_extent_bytes") > 0 && sum("gamja_vector_compacted_delta_vectors_total") >= 152);
        let pk = transport::bootstrap::load_committed_pki(&pki).unwrap().unwrap();
        let (mut rb, mut hb) = (0, 0);
        for ep in [a[2], a[4]] {
            let c = transport::AgentClient::with_tls(transport::ClientConfig::mtls(ep), &pk.ca_pem, &pk.cert_pem, &pk.key_pem).unwrap();
            let t = contracts::agent::AgentAdmin::telemetry(&c).unwrap().table.unwrap();
            (rb, hb) = (rb + t.vector_rabitq4_fastscan_queries_total, hb + t.vector_hot_extent_bytes);
        }
        assert!(rb >= 20 && hb > 0);

        // 3. Online SplitPartition under live concurrent traffic with zero lost writes.
        let _a3 = spawn_agent(dir.path(), "agent-3", "rack-3", a[6], a[7], &co, &t3, &logs);
        wait_until(15, "3 agents", || (cc.cluster_snapshot().ok()?.agents.len() >= 3).then_some(()));
        dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.CreateTable", &serde_json::from_str(r#"{"TableName":"split_tbl","AttributeDefinitions":[{"AttributeName":"pk","AttributeType":"S"},{"AttributeName":"sk","AttributeType":"N"}],"KeySchema":[{"AttributeName":"pk","KeyType":"HASH"},{"AttributeName":"sk","KeyType":"RANGE"}],"VectorIndexes":[{"IndexName":"emb_idx","VectorAttribute":"emb","Dimension":32,"DistanceMetric":"COSINE","Quantization":"INT8","Nlist":4}]}"#).unwrap()).await;
        let mut expected = Vec::new();
        for i in 0..40 {
            let pk = format!("k-{i:03}");
            dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.PutItem", &json!({"TableName":"split_tbl","Item":{"pk":{"S":pk},"sk":{"N":"1"},"gen":{"N":"0"}}})).await;
            expected.push(pk);
        }
        let pid = cli_tbl("describe split_tbl", &co, &pki)["directory"]["partitions"][0]["id"].as_u64().unwrap();
        let (stop, live_cnt) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let (sr, lr, hb, bg_ak, bg_sk) = (stop.clone(), live_cnt.clone(), http.clone(), ak.clone(), sk.clone());
        let bg = tokio::spawn(async move {
            let (mut committed, mut seq) = (Vec::new(), 0usize);
            while !sr.load(Ordering::Acquire) {
                let pk = if seq % 2 == 0 { format!("a-live-{seq:04}") } else { format!("z-live-{seq:04}") };
                for (op, body) in [
                    ("DynamoDB_20120810.PutItem", serde_json::to_vec(&json!({"TableName":"split_tbl","Item":{"pk":{"S":pk},"sk":{"N":"1"},"gen":{"N":seq.to_string()}}})).unwrap()),
                    ("DynamoDB_20120810.GetItem", br#"{"TableName":"split_tbl","Key":{"pk":{"S":"k-000"},"sk":{"N":"1"}}}"#.to_vec()),
                ] {
                    let mut ok = false;
                    for _ in 0..60 {
                        let (s, _) = dyn_raw(&hb, gw, &bg_ak, &bg_sk, op, &body).await;
                        if s == 200 { ok = true; break; }
                        if !matches!(s, 400 | 500 | 503) { break; }
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    assert!(ok, "{op} dropped during split");
                }
                committed.push(pk);
                seq += 1;
                lr.fetch_add(1, Ordering::Release);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            committed
        });
        let wait_live = |min: usize| {
            let cnt = live_cnt.clone();
            async move {
                let dl = Instant::now() + Duration::from_secs(5);
                while cnt.load(Ordering::Acquire) < min {
                    assert!(Instant::now() < dl);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            }
        };
        wait_live(3).await;
        let (co2, pki2) = (co.clone(), pki.clone());
        let sp = tokio::task::spawn_blocking(move || cli_tbl(&format!("split-partition split_tbl {pid}"), &co2, &pki2)).await.unwrap();
        assert!(sp["epoch"] == 2 && sp["directory"]["partitions"].as_array().unwrap().len() == 2);
        wait_live(12).await;
        stop.store(true, Ordering::Release);
        let live_keys = bg.await.unwrap();
        assert!(live_keys.len() >= 10);
        for pk in ["a-post-split", "z-post-split"] {
            dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.PutItem", &json!({"TableName":"split_tbl","Item":{"pk":{"S":pk},"sk":{"N":"1"},"gen":{"N":"999"},"emb":{"V":vecs_a[0]}}})).await;
            expected.push(pk.into());
        }
        use contracts::table::{CompactVectorsReq, PartitionDirectorySnapshot, PartitionId, VectorSearchPort};
        let directory: PartitionDirectorySnapshot = serde_json::from_value(sp["directory"].clone()).unwrap();
        let upper = &directory.partitions[1];
        assert_ne!(upper.id, PartitionId(1));
        let cluster = cc.cluster_snapshot().unwrap();
        let group = cluster.replica_groups.iter().find(|g| g.group_id == upper.group_id).unwrap();
        let agent = cluster.agents.iter().find(|a| a.replica_id == group.leader_replica).unwrap();
        let peers = transport::DirectPeerPool::new_mtls(&pk.ca_pem, &pk.cert_pem, &pk.key_pem).unwrap();
        let ep = transport::bootstrap::resolve_socket_addr(&agent.rpc_addr).unwrap();
        let client = peers.table_client(ep, Duration::from_secs(10)).unwrap();
        let compact = |id| client.compact_vectors(&CompactVectorsReq {
            table_id: directory.table_id, index_name: "emb_idx".into(), partition_id: Some(id),
        });
        let admin = peers.agent_client(ep, Duration::from_secs(10)).unwrap();
        let compacted = || contracts::agent::AgentAdmin::telemetry(&admin).unwrap().table.unwrap().vector_compacted_delta_total;
        let before = compacted();
        let absent = compact(PartitionId(u64::MAX));
        assert!(matches!(absent, Err(model::Error::NotFound)), "{absent:?}");
        assert!(contracts::table::is_partition_moved_error(&compact(directory.partitions[0].id).unwrap_err()));
        assert_eq!(compacted(), before);
        assert_eq!(compact(upper.id).unwrap().compacted_vectors, 1);
        assert_eq!(cli_tbl("compact-vectors split_tbl emb_idx", &co, &pki)["compacted_vectors"], 2);
        expected.extend(live_keys);
        for pk in &expected {
            let g = dyn_ok(&http, gw, &ak, &sk, "DynamoDB_20120810.GetItem", &json!({"TableName":"split_tbl","Key":{"pk":{"S":pk},"sk":{"N":"1"}},"ConsistentRead":true})).await;
            assert_eq!(g["Item"]["pk"]["S"], pk.as_str());
        }
    });
}

#[tokio::test]
async fn signed_branch_preview_rechecks_concurrent_write_and_image_access() {
    use contracts::{
        branch_stack::{StackRef, StackScope},
        public_api::ServiceId,
    };
    use pki::PeerRole;
    use transport::bootstrap::write_pki_files_atomic;
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("logs");
    fs::create_dir_all(&logs).unwrap();
    let a = reserve_loopback_addrs(12);
    let img = dir.path().join("branch.img");
    run_bin_ok(
        SiblingBin::Cli,
        &["storage", "create-image", img.to_str().unwrap(), "67108864"],
        &[],
    );
    let mut pki = super::TestPki::new("branch-preview");
    let (cert, key) = pki.issue(PeerRole::Edge, "edge-1");
    let edge = EdgePeerClient::from_pem(&cert, &key, &pki.ca_pem, Default::default());
    let mut tls = |role, node: &str| {
        let path = dir.path().join(node);
        let (cert, key) = pki.issue(role, node);
        write_pki_files_atomic(&path, &pki.ca_pem, &cert, &key).unwrap();
        format!("GAMJA_TLS_DIR={}", path.display())
    };
    let _agent = spawn_svc(
        SiblingBin::Agent,
        "agent",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=agent-1\nGAMJA_DEVICES={}\nGAMJA_AGENT_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_AGENT_ALLOW_CONSOLE_ADMIN=true\n{}",
            img.display(),
            a[0],
            a[1],
            tls(PeerRole::Agent, "agent-1")
        ),
        a[1],
        &logs,
    );
    let direct = |config: String| format!("GAMJA_AGENT={}\n{config}", a[0]);
    let full = provision_e2e_sa(&edge,dir.path(),"full",a[2],a[3],&direct(tls(PeerRole::Console,"console-full")),&logs,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["branch:*","dynamodb:*"],"Resource":"*"}]}"#).await;
    let limited = provision_e2e_sa(&edge,dir.path(),"limited",a[8],a[9],&direct(tls(PeerRole::Console,"console-limited")),&logs,
        r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"branch:DiffBranch","Resource":"*"}]}"#).await;
    let restricted = provision_e2e_sa(
        &edge,
        dir.path(),
        "restricted",
        a[10],
        a[11],
        &direct(tls(PeerRole::Console, "console-restricted")),
        &logs,
        r#"{"Version":"2012-10-17","Statement":[
            {"Effect":"Allow","Action":["branch:*","dynamodb:*"],"Resource":"*"},
            {"Effect":"Deny","Action":"dynamodb:GetItem","Resource":"*",
             "Condition":{"ForAnyValue:StringEquals":{"dynamodb:LeadingKeys":["one"]}}}
        ]}"#,
    )
    .await;
    let _user = spawn_svc(
        SiblingBin::ConsoleUser,
        "user",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=console-user\nGAMJA_CONSOLE_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_PUBLIC_ORIGIN=https://{}\nGAMJA_ALLOW_INSECURE_LOOPBACK=true\n{}",
            a[4],
            a[5],
            a[4],
            direct(tls(PeerRole::Console, "console-user"))
        ),
        a[5],
        &logs,
    );
    let _table = spawn_svc(
        SiblingBin::GwTable,
        "table",
        &["serve"],
        &format!(
            "GAMJA_NODE_ID=gw-table-1\nGAMJA_TABLE_BIND={}\nGAMJA_METRICS_BIND={}\nGAMJA_TABLE_REGION=us-east-1\nGAMJA_PUBLIC_ORIGIN=http://{}\nGAMJA_ALLOW_INSECURE_LOOPBACK=true\n{}",
            a[6],
            a[7],
            a[6],
            direct(tls(PeerRole::GatewayTable, "gw-table-1"))
        ),
        a[7],
        &logs,
    );
    let call = async |creds: &(String, String), body: Value, status: u16| {
        let path = format!(
            "/branch/v1/{}",
            contracts::request_id::Ulid::try_new().unwrap()
        );
        let (code, bytes) = edge
            .sigv4(
                a[4],
                ServiceId::Branch.sigv4_name(),
                &creds.0,
                &creds.1,
                "POST",
                &path,
                None,
                &serde_json::to_vec(&body).unwrap(),
            )
            .await;
        assert_eq!(code, status);
        if code != 200 {
            assert!(!String::from_utf8_lossy(&bytes).contains("private-image"));
            return Value::Null;
        }
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    let ddb = async |op: &str, body: &Value| dyn_ok(&edge, a[6], &full.0, &full.1, op, body).await;
    let hash = json!({"AttributeName":"pk","KeyType":"HASH"});
    let by_score = json!([hash,{"AttributeName":"score","KeyType":"RANGE"}]);
    let schema = json!({
        "TableName":"orders","BillingMode":"PAY_PER_REQUEST",
        "AttributeDefinitions":(["pk","sk","score"].map(|name| json!({"AttributeName":name,"AttributeType":"S"}))),
        "KeySchema":[hash,{"AttributeName":"sk","KeyType":"RANGE"}],
        "LocalSecondaryIndexes":[
            {"IndexName":"keys","KeySchema":by_score,"Projection":{"ProjectionType":"KEYS_ONLY"}},
            {"IndexName":"docs","KeySchema":by_score,"Projection":{"ProjectionType":"INCLUDE","NonKeyAttributes":["doc"]}}
        ]
    });
    let tables = ["orders", "parcels", "returns"];
    for name in tables {
        let mut table = schema.clone();
        table["TableName"] = json!(name);
        ddb("DynamoDB_20120810.CreateTable", &table).await;
    }
    let members = tables.map(|resource| json!({"service":"table","resource":resource}));
    let create = async |creds: &(String, String), name: &str| {
        let request =
            json!({"CreateBranch":{"name":name,"members":members,"as_of":{"kind":"latest"}}});
        serde_json::from_value::<StackRef>(call(creds, request, 200).await).unwrap()
    };
    let stack = create(&full, "draft").await;
    let scope = StackScope::from_stack(&stack);
    let put = async |item: Value| ddb("DynamoDB_20120810.PutItem", &item).await;
    put(json!({"TableName":"orders","BranchName":stack.members[0].branch_id,"Item":{"pk":{"S":"one"},"sk":{"S":"x"},"val":{"S":"private-image"}}})).await;
    let preview = json!({"PreviewBranch":[scope,"Promote"]});
    let detail = json!({"DiffBranch":[scope,{"member":0,"detail":true}]});
    call(&limited, preview.clone(), 401).await;
    call(&limited, detail.clone(), 401).await;
    // The member-wide allow alone must not bypass the denial on row "one".
    let private = create(&restricted, "restricted").await;
    let private_scope = StackScope::from_stack(&private);
    put(json!({"TableName":"orders","BranchName":private.members[0].branch_id,"Item":{"pk":{"S":"one"},"sk":{"S":"x"},"val":{"S":"private-image"}}})).await;
    call(
        &restricted,
        json!({"DiffBranch":[private_scope,{"member":0,"detail":true}]}),
        401,
    )
    .await;
    let mut substituted = preview.clone();
    substituted["PreviewBranch"][0]["members"][0]["resource"] = json!("other");
    call(&full, substituted, 401).await;
    let keys = call(&full, json!({"DiffBranch":[scope,{"member":0}]}), 200).await;
    assert!(keys.get("details").is_none());
    assert!(!keys.to_string().contains("private-image"));
    let values = call(&full, detail, 200).await;
    assert!(
        values["details"][0]["branch"]
            .to_string()
            .contains("private-image")
    );
    let clean = call(&full, preview.clone(), 200).await;
    assert_eq!(clean["eligible"], true);
    assert_eq!(clean, call(&full, preview.clone(), 200).await);
    put(json!({"TableName":"orders","Item":{"pk":{"S":"one"},"sk":{"S":"x"},"val":{"S":"concurrent"}}})).await;
    call(&full, json!({"PromoteBranch":scope}), 409).await;
    assert_eq!(call(&full, preview, 200).await["conflict_count"], 1);
    let merge =
        json!({"PreviewBranch":[scope,{"Merge":{"merge_id":"try","strategy":"prefer_main"}}]});
    assert_eq!(call(&full, merge, 200).await["eligible"], true);

    let branch = &stack.members[0].branch_id;
    // The larger document makes the INCLUDE entry a base pointer.
    let rows = [("b", "1", "brief"), ("a", "2", include_str!("../../../../README.md"))]
        .map(|(sk, score, doc)| json!({"pk":{"S":"p"},"sk":{"S":sk},"score":{"S":score},"doc":{"S":doc},"note":{"S":sk}}));
    for row in &rows {
        put(json!({"TableName":"orders","BranchName":branch,"Item":row})).await;
    }
    let returns = &stack.members[2].branch_id;
    put(json!({"TableName":"returns","BranchName":returns,"Item":rows[0]})).await;
    // Forward the CLI signature over the fixture edge and count actual diff requests.
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, service::service_fn};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = format!("http://{}", listener.local_addr().unwrap());
    let calls = AtomicUsize::new(0);
    let forward = |req: Request<Incoming>| async {
        let (parts, body) = req.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        if let Some(diff) = body.get("DiffBranch") {
            // Invalidate the internally followed cursor with an unrelated branch write.
            if calls.fetch_add(1, Ordering::Relaxed) == 1 {
                put(json!({"TableName":"orders","BranchName":private.members[0].branch_id,"Item":rows[0]})).await;
            }
            assert_ne!(diff[1]["detail"], true);
        }
        let url = format!("https://{}{}", a[4], parts.uri);
        let mut req = transport::http_client::HttpRequest::new(parts.method, url).body(bytes);
        req.headers = parts.headers;
        let reply = edge.send(req).await.unwrap();
        let mut response = Response::new(Full::new(reply.body));
        *response.status_mut() = reply.status;
        Ok::<_, std::convert::Infallible>(response)
    };
    let cli = async |creds: &(String, String), opts: &str, ok: bool| {
        calls.store(0, Ordering::Relaxed);
        let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_gamja"));
        cmd.args(["branch", "diff", "draft", "--addr", &addr])
            .args(opts.split_whitespace())
            .env("AWS_ACCESS_KEY_ID", &creds.0)
            .env("AWS_SECRET_ACCESS_KEY", &creds.1)
            .env("AWS_REGION", "us-east-1");
        let out = tokio::select! {
            result = cmd.output() => result.unwrap(),
            () = async {
                loop {
                    let (stream, _) = listener.accept().await.unwrap();
                    assert!(ok || !opts.contains("--output"), "unexpected request for {opts}");
                    let io = hyper_util::rt::TokioIo::new(stream);
                    hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service_fn(forward)).await.unwrap();
                }
            } => unreachable!(),
        };
        let error = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), ok, "{opts} {error}");
        if !ok {
            assert!(out.stdout.is_empty());
            return Value::Null;
        }
        if opts.contains("--page-size") {
            assert_eq!(calls.load(Ordering::Relaxed), 1);
        }
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let mut resume = String::new();
    for (selection, sizes) in [
        ("", &[2, 1, 0, 1][..]),
        ("--output json --member table:orders", &[2, 1][..]),
    ] {
        let mut entries = Vec::new();
        let mut cursor = String::new();
        for (index, size) in sizes.iter().enumerate() {
            let page = cli(&full, &format!("{selection} --page-size 2 {cursor}"), true).await;
            assert_eq!(page["member"]["resource"], tables[index.saturating_sub(1)]);
            let done = page.get("nextCursor") == Some(&Value::Null);
            assert_eq!(done, index + 1 == sizes.len());
            let batch = page["entries"].as_array().unwrap();
            assert_eq!(batch.len(), *size);
            entries.extend_from_slice(batch);
            cursor = page["nextCursor"]
                .as_str()
                .map_or_else(String::new, |s| format!("--cursor {s}"));
            if resume.is_empty() {
                resume.clone_from(&cursor);
            }
        }
        assert!(cursor.is_empty());
        let all = cli(&full, &format!("{selection} --format json"), true).await;
        assert_eq!(json!(entries), all);
    }
    let over = contracts::branch::MAX_BRANCH_DIFF_LIMIT + 1;
    for bad in [
        "--page-size 0",
        &format!("--page-size {over}"),
        "--page-size 2 --format table",
        "--page-size 2 --output table",
        "--page-size 2 --output yaml",
        "--page-size 2 --page-size 2",
        "--page-size 2 --cursor bad",
        &resume,
        &format!("--page-size 2 --member table:orders {resume}"),
    ] {
        cli(&full, bad, false).await;
    }
    let stale = format!("--page-size 2 {resume}");
    cli(&limited, &stale, false).await;
    put(json!({"TableName":"returns","BranchName":returns,"Item":rows[1]})).await;
    cli(&full, &stale, false).await;
    for index in ["keys", "docs"] {
        let mut query = json!({"TableName":"orders","BranchName":branch,"IndexName":index,
            "KeyConditionExpression":"pk = :p","ExpressionAttributeValues":{":p":{"S":"p"}},
            "FilterExpression":"attribute_not_exists(note)","ConsistentRead":true,"Limit":1});
        for (page, row) in rows.iter().enumerate() {
            let mut projected = json!({"pk":row["pk"],"sk":row["sk"],"score":row["score"]});
            if index == "docs" {
                projected["doc"] = row["doc"].clone();
            }
            let mut cursor = Value::Null;
            let projected = json!([projected]);
            let named = json!({"Select":"SPECIFIC_ATTRIBUTES","ProjectionExpression":"note"});
            for (mut request, expected) in [
                (json!({}), Some(&projected)),
                (
                    json!({"Select":"ALL_PROJECTED_ATTRIBUTES"}),
                    Some(&projected),
                ),
                (json!({"Select":"COUNT"}), None),
                (json!({"Select":"ALL_ATTRIBUTES"}), Some(&json!([row]))),
                (named, Some(&json!([{"note":row["note"]}]))),
            ] {
                for (key, value) in query.as_object().unwrap() {
                    request[key] = value.clone();
                }
                let result = ddb("DynamoDB_20120810.Query", &request).await;
                assert_eq!(result["Count"], 1);
                assert_eq!(result["ScannedCount"], 1);
                assert_eq!(result.get("Items"), expected);
                if request.get("Select").is_none() {
                    cursor = result["LastEvaluatedKey"].clone();
                    assert_eq!(cursor.is_object(), page == 0);
                }
                assert_eq!(result["LastEvaluatedKey"], cursor);
            }
            query["ExclusiveStartKey"] = cursor;
        }
    }
}

#[test]
fn table_vector_cli_direct_directory_fail_closed() {
    use contracts::table::*;
    use transport::{bootstrap::write_pki_files_atomic, *};
    struct M(
        TableSchema,
        PartitionDirectorySnapshot,
        AtomicBool,
        parking_lot::Mutex<(usize, Option<Value>)>,
    );
    macro_rules! st { ($($m:ident($t:ty)->$r:ty;)*) => { $(fn $m(&self,_:$t)->model::Result<$r>{Err(model::Error::NotFound)})* }; }
    impl TablePort for M {
        st! { put_item(&PutItemReq)->PutItemResp; get_item(&GetItemReq)->GetItemResp; update_item(&UpdateItemReq)->UpdateItemResp; delete_item(&DeleteItemReq)->DeleteItemResp; query(&QueryReq)->QueryResp; batch_get(&BatchGetReq)->BatchGetResp; batch_write(&BatchWriteReq)->BatchWriteResp; transact_write(&TransactWriteReq)->TransactWriteResp; prepare_transact_item(&PrepareTransactReq)->PrepareTransactResp; commit_transact(&CommitTransactReq)->(); abort_transact(&AbortTransactReq)->(); table_metrics(TableId)->TableMetricsSnapshot; }
    }
    impl VectorSearchPort for M {
        fn vector_query(&self, _: &VectorQueryReq) -> model::Result<VectorQueryResp> {
            Err(model::Error::NotFound)
        }
        fn compact_vectors(&self, _: &CompactVectorsReq) -> model::Result<CompactVectorsResp> {
            self.3.lock().0 += 1;
            Ok(serde_json::from_str(r#"{"compacted_vectors":7,"segment_bytes":0}"#).unwrap())
        }
        fn hybrid_query(&self, req: &HybridQueryReq) -> model::Result<HybridQueryResp> {
            let mut s = self.3.lock();
            s.0 += 1;
            let dst =
                s.1.get_or_insert_with(|| json!({}))
                    .as_object_mut()
                    .unwrap();
            for (k, v) in serde_json::to_value(req).unwrap().as_object().unwrap() {
                if !v.is_null() {
                    dst.insert(k.clone(), v.clone());
                }
            }
            Ok(serde_json::from_str(r#"{"items":[{"key":{"pk":{"String":"k_z"},"sk":null},"item":{},"score":0,"dense_rank":2,"sparse_rank":2},{"key":{"pk":{"String":"k_a"},"sk":null},"item":{},"score":0,"dense_rank":1,"sparse_rank":1}],"plan":{"execution_path":"HybridRrf","estimated_candidates":10,"selectivity_bps":1000}}"#).unwrap())
        }
        fn multi_vector_query(
            &self,
            req: &MultiVectorQueryReq,
        ) -> model::Result<MultiVectorQueryResp> {
            let mut s = self.3.lock();
            (s.0, s.1) = (s.0 + 1, serde_json::to_value(req).ok());
            Ok(serde_json::from_str(r#"{"items":[{"key":{"pk":{"String":"k_dup"},"sk":null},"item":null,"score":1.5},{"key":{"pk":{"String":"k_z"},"sk":null},"item":{},"score":2}],"plan":{"execution_path":"MultiVectorMaxSim","estimated_candidates":10,"selectivity_bps":1000}}"#).unwrap())
        }
    }
    impl PartitionDirectoryPort for M {
        fn get_table_schema(&self, _: TableId) -> model::Result<TableSchema> {
            self.3.lock().0 += 1;
            Ok(self.0.clone())
        }
        fn get_table_schema_by_name(&self, n: &TableName) -> model::Result<TableSchema> {
            self.3.lock().0 += 1;
            match n.as_str() {
                "missing" | "100" => Err(model::Error::NotFound),
                "err_tbl" => Err(model::Error::conflict("boom")),
                _ => Ok(self.0.clone()),
            }
        }
        fn get_directory(&self, _: TableId) -> model::Result<PartitionDirectorySnapshot> {
            self.3.lock().0 += 1;
            (!self.2.load(Ordering::Acquire))
                .then(|| self.1.clone())
                .ok_or(model::Error::NotFound)
        }
        fn route_key(&self, _: TableId, pk: &[u8]) -> model::Result<PartitionRange> {
            self.3.lock().0 += 1;
            self.1.locate(pk).cloned()
        }
    }
    let (d, mut pki) = (tempfile::tempdir().unwrap(), super::TestPki::new("vc"));
    let (ac, ak) = pki.issue(PeerRole::Agent, "a");
    let (lc, lk) = pki.issue(PeerRole::Console, "l");
    let pd = d.path().join("pki");
    write_pki_files_atomic(&pd, &pki.ca_pem, &lc, &lk).unwrap();
    let sc = serde_json::from_str::<TableSpec>(r#"{"name":"vec_tbl","ownership":{"User":{"namespace":"root"}},"key_schema":{"partition_key":{"name":"pk","kind":"String"}},"created_at_ms":1}"#).unwrap().into_schema(TableId(42));
    let g1 = "01".repeat(16);
    let md = serde_json::from_str(&format!(r#"{{"table_id":42,"epoch":1,"partitions":[{{"id":1,"table_id":42,"start_key":[],"end_key":[109],"group_id":"{g1}","epoch":1}},{{"id":2,"table_id":42,"start_key":[109],"end_key":null,"group_id":"{g1}","epoch":1}}]}}"#)).unwrap();
    let m = Arc::new(M(sc, md, AtomicBool::new(false), Default::default()));
    let tbl = TableServices::new(m.clone())
        .with_vector(m.clone())
        .with_directory(m.clone());
    let sv = MultiplexServices::default().with_table(tbl);
    let cfg = ServerConfig::mtls("127.0.0.1:0".parse().unwrap());
    let srv = start_multiplex_tls(cfg, sv, &ac, &ak, &pki.ca_pem).unwrap();
    let af = format!("--agent {} --tls-dir {}", srv.address(), pd.display());
    for fail in [false, true] {
        m.2.store(fail, Ordering::Release);
        for (cmd, want) in [
            (
                "multivec vec_tbl --index mv_idx --vectors 1,0;0,1 --top-k 3 --explain",
                "k_z,k_dup",
            ),
            (
                "hybrid vec_tbl --dense-index d_idx --dense-vector 1,0 --sparse-index s_idx --sparse-vector 1:1 --fusion rrf --rrf-k 60 --top-k 3 --explain",
                "k_a,k_z",
            ),
        ] {
            let argv = format!("table vector {cmd} {af}");
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"));
            let o = c.args(argv.split_whitespace()).output().unwrap();
            assert_eq!(
                o.status.success(),
                !fail,
                "{cmd}: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            if !fail {
                let v: Value = serde_json::from_slice(&o.stdout).unwrap();
                let got: Vec<_> = v["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|i| i["key"]["pk"]["String"].as_str().unwrap())
                    .collect();
                assert!(got.join(",") == want && v["plan"]["estimated_candidates"] == 20);
            }
        }
    }
    m.2.store(false, Ordering::Release);
    let flt = r#"{"Eq":{"attribute":"cat","value":{"Keyword":"a"}}}"#;
    let run_v = |c: &str| {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(format!("table vector {c}").split_whitespace())
            .output()
            .unwrap()
    };
    for row in [
        format!("hybrid --no-item --consistent-read --filter {flt} --ef-search 32 --nprobe 4 --sparse-weight 0.25 --dense-weight 0.75 --fusion WEIGHTED_LINEAR --text-query hello --sparse-vector [[1,0.5],[2,1.5]] --sparse-index s_idx --dense-vector [1,0] --dense-index d_idx|{{\"fusion\":{{\"WeightedLinear\":{{\"dense_weight\":0.75,\"sparse_weight\":0.25}}}},\"top_k\":64,\"consistent_read\":true,\"include_item\":false,\"explain\":false,\"nprobe\":4,\"ef_search\":32,\"text_query\":\"hello\",\"dense_index\":\"d_idx\",\"dense_vector\":[1.0,0.0],\"sparse_index\":\"s_idx\",\"sparse_vector\":[[1,0.5],[2,1.5]],\"payload_filter\":{flt}}}"),
        "hybrid --fusion bogus --fusion rrf --dense-index d_idx --dense-vector 1,0|{\"fusion\":{\"Rrf\":{\"k\":60}},\"top_k\":10,\"consistent_read\":false,\"include_item\":true,\"explain\":false}".into(),
        format!("multivec --consistent-read --no-item --filter {flt} --vectors [[1,0],[0,1]] --index mv_idx|{{\"index_name\":\"mv_idx\",\"query_vectors\":[[1.0,0.0],[0.0,1.0]],\"top_k\":10,\"consistent_read\":true,\"include_item\":false,\"explain\":false,\"payload_filter\":{flt}}}"),
        "hybrid --fusion linear --dense-weight 0.75 --sparse-weight 0.25 --dense-index d_idx --dense-vector 1,0|{\"fusion\":{\"WeightedLinear\":{\"dense_weight\":0.75,\"sparse_weight\":0.25}}}".into(),
        "hybrid --rrf-k 42 --fusion rrf --dense-index d_idx --dense-vector 1,0|{\"fusion\":{\"Rrf\":{\"k\":42}}}".into(),
        "hybrid --rrf-k 42 --dense-index d_idx --dense-vector 1,0|{\"fusion\":{\"Rrf\":{\"k\":42}}}".into(),
        "hybrid --fusion linear --rrf-k 42 --fusion rrf --dense-index d_idx --dense-vector 1,0|{\"fusion\":{\"Rrf\":{\"k\":42}}}".into(),
    ] {
        let (cmd, want) = row.split_once('|').unwrap();
        let (sub, rest) = cmd.split_once(' ').unwrap();
        m.3.lock().1 = None;
        let o = run_v(&format!("{sub} vec_tbl {af} {rest}"));
        let got = m.3.lock().1.take().unwrap();
        let w: Value = serde_json::from_str(want).unwrap();
        assert!(o.status.success() && w.as_object().unwrap().iter().all(|(k, v)| &got[k] == v), "{cmd}: {got} {}", String::from_utf8_lossy(&o.stderr));
    }
    m.3.lock().0 = 0;
    for line in [
        "search --index d_idx --text words --vector 1,0|exactly one",
        "search --index d_idx --text words|requires --addr",
        "multivec --index mv_idx --vectors 1,0 --text words|choose --vectors",
        "hybrid --dense-index d_idx --text words|requires --addr",
        "multivec --vectors 1,0|requires --index",
        "multivec --index mv_idx|requires --vectors",
        "multivec --index mv_idx --vectors [[1,\"x\"]]|must be numbers",
        "multivec --index mv_idx --vectors 1,0 --dense-index d_idx|unknown multivec query flag",
        "hybrid --dense-index d_idx --dense-vector 1,0 --top-k|missing flag argument value",
        "hybrid --dense-index d_idx --dense-vector 1,0 --top-k 0|top_k",
        "hybrid --dense-index d_idx --dense-vector 1,0 --fusion bogus|invalid --fusion strategy",
        "hybrid --sparse-index s_idx --sparse-vector bad|id:weight",
        "hybrid --dense-index d_idx --dense-vector 1,0 --filter {|PayloadPredicate JSON",
        "hybrid --namespace root|unknown hybrid query flag",
        "hybrid --dense-index d_idx --dense-vector 1,0 --dense-weight 0.25|apply only to --fusion linear",
        "hybrid --dense-index d_idx --dense-vector 1,0 --sparse-weight 0.25|apply only to --fusion linear",
        "hybrid --dense-index d_idx --dense-vector 1,0 --fusion rrf --dense-weight 0.25|apply only to --fusion linear",
        "hybrid --sparse-weight 0.25 --fusion RRF --dense-index d_idx --dense-vector 1,0|apply only to --fusion linear",
        "hybrid --dense-index d_idx --dense-vector 1,0 --fusion linear --rrf-k 42|applies only to --fusion rrf",
        "hybrid --rrf-k 42 --fusion linear --dense-index d_idx --dense-vector 1,0|applies only to --fusion rrf",
        "hybrid --dense-index d_idx --dense-vector 1,0 --fusion weighted_linear --rrf-k 42|applies only to --fusion rrf",
        "hybrid --rrf-k 42 --fusion WEIGHTED_LINEAR --dense-index d_idx --dense-vector 1,0|applies only to --fusion rrf",
        "hybrid --fusion bogus --fusion linear --rrf-k 42 --dense-index d_idx --dense-vector 1,0|applies only to --fusion rrf",
    ] {
        let (cmd, needle) = line.split_once('|').unwrap();
        let (sub, rest) = cmd.split_once(' ').unwrap();
        m.3.lock().1 = None;
        let o = run_v(&format!("{sub} vec_tbl {af} {rest}"));
        assert!(
            !o.status.success()
                && String::from_utf8_lossy(&o.stderr).contains(needle)
                && m.3.lock().0 == 0,
            "{cmd}: {} (q={})",
            String::from_utf8_lossy(&o.stderr),
            m.3.lock().0
        );
    }
    let dr = run_v("create tbl --namespace root --dry-run");
    assert!(dr.status.success() && m.3.lock().0 == 0);
    for (cmd, want, needle) in [
        ("describe vec_tbl", 2, "\"id\": 42"),
        ("describe 42", 2, "\"name\": \"vec_tbl\""),
        ("describe 100", 3, "\"name\": \"vec_tbl\""),
        ("vector describe 777", 1, "\"table_id\": 42"),
        ("compact-vectors vec_tbl idx", 2, "\"compacted_vectors\": 7"),
        ("compact-vectors vec_tbl idx --x", 0, "unknown compact"),
        ("vector describe missing", 1, "not found"),
        ("vector describe err_tbl", 1, "boom"),
        ("vector describe bad!name", 0, "table name"),
    ] {
        m.3.lock().0 = 0;
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(format!("table {cmd} {af}").split_whitespace())
            .output()
            .unwrap();
        let ok = needle.starts_with('"');
        let s = String::from_utf8_lossy(if ok { &o.stdout } else { &o.stderr });
        assert!(
            o.status.success() == ok && m.3.lock().0 == want && s.contains(needle),
            "{cmd} {s}"
        );
    }
}
