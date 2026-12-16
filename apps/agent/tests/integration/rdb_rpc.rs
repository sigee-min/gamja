use super::{env_cfg, sign_leaf};
use contracts::{
    controller::PeerRole,
    rdb::{RdbErrorCode, RdbIsolationLevel, RdbPort, RdbSessionContext, RdbValue},
    sqs::{CreateQueueReq, ReceiveMessageReq, SqsPort},
};
use gamja_agent::AgentNode;
use model::Result;
use pki::{CaAuthority, now_secs};
use std::{net::SocketAddr, time::Duration};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, DirectPeerPool, bootstrap::write_pki_files_atomic,
};
use volume::Limits;

fn mtls_pool(
    addr: SocketAddr,
    ca: &CaAuthority,
    ca_pem: &[u8],
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<AgentPool> {
    let (cert, key) = sign_leaf(ca, now_secs(), serial, role, node_id)?;
    let cfg = AgentPoolConfig::mtls(ca_pem, &cert, &key)?;
    AgentPool::direct(AgentEndpoint::direct(addr), cfg)
}

#[test]
fn rdb_rpc_extension_enforces_mtls_rbac_persists_toast_branch_and_sqs_outbox() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("agent-rdb.img");
    drop(pool::Pool::create_image(&img, 64 << 20, Limits::default())?);

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("agent-rdb-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ac, ak) = sign_leaf(&ca, now, 2, PeerRole::Agent, "agent-rdb-1")?;
    let tls_dir = dir.path().join("pki");
    write_pki_files_atomic(&tls_dir, &ca_pem, &ac, &ak)?;

    let node = AgentNode::start(env_cfg(&[
        ("GAMJA_NODE_ID", "agent-rdb-1"),
        ("GAMJA_DEVICES", img.to_str().unwrap()),
        ("GAMJA_AGENT_BIND", "127.0.0.1:0"),
        ("GAMJA_METRICS_BIND", "off"),
        ("GAMJA_TLS_DIR", tls_dir.to_str().unwrap()),
    ])?)?;
    let addr = node.rpc_addr();

    let gw_rdb_pool = mtls_pool(addr, &ca, &ca_pem, 40, PeerRole::GatewayRdb, "gw-rdb-1")?;
    let gw_sqs_pool = mtls_pool(addr, &ca, &ca_pem, 41, PeerRole::GatewaySqs, "gw-sqs-1")?;
    let gw_table_pool = mtls_pool(addr, &ca, &ca_pem, 42, PeerRole::GatewayTable, "gw-table-1")?;
    let (dc, dk) = sign_leaf(&ca, now, 43, PeerRole::GatewayRdb, "gw-rdb-direct")?;
    let direct_pool = DirectPeerPool::new_mtls(&ca_pem, &dc, &dk)?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let rdb = gw_rdb_pool.rdb_client().unwrap();
        let direct_rdb = direct_pool
            .rdb_client(addr, Duration::from_secs(10))
            .unwrap();
        let sqs = gw_sqs_pool.sqs_client().unwrap();

        // Authenticate before any SQL can bootstrap this cluster.
        let cold = rdb.get_role_auth_info("auth", "postgres").await.unwrap();
        assert_eq!(cold.role_name, "postgres");
        assert!(cold.can_login && cold.is_superuser && cold.has_rds_iam);
        let warm = direct_rdb
            .get_role_auth_info("auth", "postgres")
            .await
            .unwrap();
        assert_eq!(warm, cold);
        let missing = rdb.get_role_auth_info("auth", "missing").await.unwrap_err();
        assert_eq!(missing.code, RdbErrorCode::InvalidPassword);

        let sess = RdbSessionContext::default();
        rdb.execute_statement(&sess, "CREATE EXTENSION IF NOT EXISTS vector", &[])
            .await
            .unwrap();
        rdb.execute_statement(&sess, "CREATE EXTENSION IF NOT EXISTS aws_sqs", &[])
            .await
            .unwrap();
        rdb.execute_statement(
            &sess,
            "CREATE TABLE docs (id BIGSERIAL PRIMARY KEY, body TEXT, emb vector(3))",
            &[],
        )
        .await
        .unwrap();

        // Insert a >= 4 KiB payload that automatically TOASTs into the live agent's SlabFabric.
        let big_body = "R".repeat(8192);
        rdb.execute_statement(
            &sess,
            "INSERT INTO docs (body, emb) VALUES ($1, '[1.0, 0.0, 0.0]'::vector(3))",
            &[RdbValue::Text(big_body.clone())],
        )
        .await
        .unwrap();

        // Read back via DirectPeerPool::rdb_client() to verify both pooled & direct RPC paths.
        let sel = direct_rdb
            .execute_statement(&sess, "SELECT id, body FROM docs WHERE id = 1", &[])
            .await
            .unwrap();
        assert_eq!(sel.rows.len(), 1);
        assert_eq!(sel.rows[0].values[1], RdbValue::Text(big_body));

        // End-to-end live SQL transaction -> aws_sqs.send_message -> gamja-agent SqsEngine!
        let q = sqs
            .create_queue(&CreateQueueReq {
                queue_name: "rdb-outbox-q".into(),
                ..Default::default()
            })
            .await
            .unwrap();
        let tx = rdb
            .begin_tx(&sess, RdbIsolationLevel::Serializable, false)
            .await
            .unwrap();
        let mut tx_sess = sess.clone();
        tx_sess.tx_id = Some(tx.tx_id);
        // Replace a bound TOAST value and publish its retirement via explicit COMMIT.
        let replacement = "S".repeat(8192);
        rdb.execute_statement(
            &tx_sess,
            "UPDATE docs SET body = $1 WHERE id = 1",
            &[RdbValue::Text(replacement.clone())],
        )
        .await
        .unwrap();
        rdb.execute_statement(
            &tx_sess,
            "SELECT aws_sqs.send_message($1, 'hello-from-sql-tx')",
            &[RdbValue::Text(q.queue_url.clone())],
        )
        .await
        .unwrap();
        rdb.commit_tx(&tx_sess, tx.tx_id).await.unwrap();

        let updated = direct_rdb
            .execute_statement(&sess, "SELECT body FROM docs WHERE id = 1", &[])
            .await
            .unwrap();
        assert_eq!(updated.rows[0].values[0], RdbValue::Text(replacement));

        let received = sqs
            .receive_message(&ReceiveMessageReq {
                queue_url: q.queue_url,
                max_number_of_messages: Some(5),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(received.messages.len(), 1);
        assert_eq!(received.messages[0].body, "hello-from-sql-tx");

        // Role auth info over :7000 /v1/rdb/role_info
        rdb.execute_statement(&sess, "CREATE ROLE iam_app WITH LOGIN PASSWORD 'pw'", &[])
            .await
            .unwrap();
        rdb.execute_statement(&sess, "GRANT rds_iam TO iam_app", &[])
            .await
            .unwrap();
        let info = rdb.get_role_auth_info("default", "iam_app").await.unwrap();
        assert!(info.can_login && info.has_rds_iam && info.scram_verifier.is_some());

        // GatewayTable peer MUST be rejected on /v1/rdb/* by SPIFFE mTLS RBAC.
        let unauth_rdb = gw_table_pool.rdb_client().unwrap();
        assert!(
            unauth_rdb
                .execute_statement(&sess, "SELECT 1", &[])
                .await
                .is_err()
        );
    });

    drop(gw_rdb_pool);
    drop(gw_sqs_pool);
    drop(gw_table_pool);
    drop(direct_pool);
    node.shutdown()?;
    Ok(())
}
