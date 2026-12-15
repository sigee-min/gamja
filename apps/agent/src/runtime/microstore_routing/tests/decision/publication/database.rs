//! The actual GatewayRdb mTLS service, four shard owners and SCRAM challenge.
use super::*;
use contracts::{
    rdb::{RdbPort, RdbSessionContext, ScramVerifier},
    stack_rpc::rdb::Admission,
};
use rdb::storage::keys::{db_index_prefix, db_row_prefix, db_sequence_prefix};
use std::sync::atomic::{AtomicUsize, Ordering};
use wire::{Action, Effect, Kind, ServiceReply};

const CREATE: &str = r#"{"type":"database","extensions":[]}"#;
const DELETE: &str = r#"{"type":"dropDatabase","deletionPolicy":"delete"}"#;
type Hook = Arc<dyn Fn() -> Result<()> + Send + Sync>;

fn evaluated(c: &wire::MutationContext) -> wire::Evaluated {
    let mut e = evaluation(&c.lease, c.kind);
    e.context = c.clone();
    e.context
        .dependencies
        .insert("cluster".into(), "primary".into());
    e
}
struct Gateway<'a> {
    t: &'a MicroStoreTableRouter,
    engine: Arc<rdb::RdbEngine>,
    verifier: ScramVerifier,
}
impl<'a> Gateway<'a> {
    fn new(t: &'a MicroStoreTableRouter) -> Self {
        let verifier = ScramVerifier::generate("catalog-test").unwrap();
        let engine = rdb_engine(t);
        let cat = engine.catalog();
        cat.ensure_bootstrap("primary").unwrap();
        let mut admin = cat.get_role("primary", "postgres").unwrap().unwrap();
        if admin.scram_verifier.is_none() {
            admin.scram_verifier = Some(verifier.format());
            cat.put_role(&admin).unwrap();
        }
        Self {
            t,
            engine,
            verifier: ScramVerifier::parse(admin.scram_verifier.as_ref().unwrap()).unwrap(),
        }
    }
    fn send(&self, mut e: wire::MutationContext, plan: &str, hook: Option<Hook>) -> Result<String> {
        let body=format!(r#"{{"adminSecretArn":"arn:gamja:secretsmanager:east:acme:secret:admin","plan":{plan}}}"#).into_bytes();
        e.dependencies.insert("cluster".into(), "primary".into());
        e.payload = model::ChunkId::from_bytes(&body).0;
        let ServiceReply::RdbChallenge { nonce, .. } = forward(
            self.t,
            evaluated(&e),
            Effect::RdbChallenge {
                admin: "postgres".into(),
            },
        )?
        else {
            panic!("missing challenge")
        };
        let effect = Effect::Rdb(Box::new(Admission {
            body,
            admin: "postgres".into(),
            proof: model::crypto::hmac_sha256(&self.verifier.server_key, &nonce),
            role_verifier: None,
        }));
        let ServiceReply::Published(id) =
            forward_on(self.t, evaluated(&e), effect, self.engine.clone(), hook)?
        else {
            panic!("missing receipt")
        };
        Ok(id)
    }
    fn sql(
        &self,
        sql: &str,
        tx: Option<contracts::rdb::RdbTxId>,
    ) -> contracts::rdb::RdbResult<contracts::rdb::RdbQueryResult> {
        let ctx = RdbSessionContext {
            cluster: "primary".into(),
            database: "orders".into(),
            tx_id: tx,
            ..Default::default()
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(self.engine.execute_statement(&ctx, sql, &[]))
    }
    fn populate(&self, lease: &Lease) -> Result<(wire::MutationContext, u32)> {
        let mut e = evaluation(lease, Kind::RdbDatabase).context;
        let id = self.send(e.clone(), CREATE, None)?;
        let db = self
            .engine
            .catalog()
            .require_database("primary", "orders")
            .unwrap();
        self.sql("CREATE TABLE items (id INT PRIMARY KEY, label TEXT)", None)
            .unwrap();
        self.sql("CREATE INDEX labels ON items (label)", None)
            .unwrap();
        self.sql("INSERT INTO items VALUES (1,'one'),(2,'two')", None)
            .unwrap();
        e.operation_id = "cd".repeat(32);
        e.action = Action::Delete(id);
        e.expected_revision = Some(1);
        Ok((e, db.db_id))
    }
    fn verify(&self, id: u32) -> Result<()> {
        let cat = self.engine.catalog();
        assert!(cat.get_database("primary", "orders").unwrap().is_none());
        assert!(cat.list_tables(id).unwrap().is_empty());
        assert!(cat.list_indexes(id).unwrap().is_empty());
        assert!(cat.list_schemas(id).unwrap().is_empty());
        for prefix in [
            db_row_prefix(id),
            db_index_prefix(id),
            db_sequence_prefix(id),
            b"\x83rdb_sys/drop/".to_vec(),
        ] {
            assert_eq!(count(self.t, &prefix)?, 0);
        }
        Ok(())
    }
}
fn count(t: &MicroStoreTableRouter, prefix: &[u8]) -> Result<usize> {
    let shards = t.router.shards();
    assert_eq!(shards.len(), 4);
    let mut n = 0;
    for shard in shards.iter() {
        n += shard
            .snapshot()?
            .scan_prefix(prefix, None, 128)?
            .entries
            .len();
    }
    Ok(n)
}
fn stop_at(n: usize) -> Hook {
    let steps = AtomicUsize::new(0);
    Arc::new(move || {
        if steps.fetch_add(1, Ordering::SeqCst) == n {
            Err(Error::outcome_unknown("simulated crash"))
        } else {
            Ok(())
        }
    })
}

#[test]
fn signed_database_drop_restarts_before_and_after_page_then_replays_after_recreation() -> Result<()>
{
    let dir = TempDir::new()?;
    let toast = "x".repeat(6144);
    let content = contracts::slab::ContentId::from_bytes(toast.as_bytes());
    let (mut e, id) = {
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let lease = acquire(&t, "first");
        let g = Gateway::new(&t);
        let (e, id) = g.populate(&lease)?;
        g.sql("CREATE TABLE blobs (id INT PRIMARY KEY, body TEXT)", None)
            .unwrap();
        g.sql(
            &format!("INSERT INTO blobs VALUES (10,'{toast}'), (11,'{toast}')"),
            None,
        )
        .unwrap();
        assert_eq!(node.fabric.cas_index().refcount_of(content), Some(2));
        for plan in [
            CREATE,
            r#"{"type":"dropDatabase"}"#,
            r#"{"type":"dropDatabase","deletionPolicy":"retain"}"#,
        ] {
            assert!(g.send(e.clone(), plan, None).is_err());
        }
        let mut bad = e.clone();
        bad.logical = "foreign".into();
        assert!(g.send(bad, DELETE, None).is_err());
        let mut bad = e.clone();
        bad.name = "postgres".into();
        assert!(g.send(bad, DELETE, None).is_err());
        let mut bad = e.clone();
        bad.expected_revision = Some(2);
        assert!(g.send(bad, DELETE, None).is_err());
        assert_eq!(count(&t, &db_row_prefix(id))?, 4);
        assert_eq!(count(&t, &db_index_prefix(id))?, 2);
        assert_eq!(node.fabric.cas_index().refcount_of(content), Some(2));
        let tx = g.sql("BEGIN", None).unwrap().tx_id.unwrap();
        g.sql("INSERT INTO items VALUES (3,'stale')", Some(tx))
            .unwrap();
        assert!(g.send(e.clone(), DELETE, Some(stop_at(1))).is_err());
        assert!(g.sql("COMMIT", Some(tx)).is_err());
        assert_eq!(count(&t, &db_row_prefix(id))?, 4);
        for stmt in [
            "CREATE TABLE late (id INT PRIMARY KEY)",
            "INSERT INTO items VALUES (4,'late')",
            "CREATE INDEX late ON items (id)",
            "TRUNCATE items",
            "DROP DATABASE orders",
            "CREATE DATABASE orders",
        ] {
            assert!(g.sql(stmt, None).is_err(), "{stmt}");
        }
        assert!(
            g.engine
                .catalog()
                .get_database("primary", "orders")
                .is_err()
        );
        (e, id)
    };
    {
        let node = Node::open(dir.path())?;
        let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
        let g = Gateway::new(&t);
        assert!(release(&t, &e.lease));
        let next = acquire(&t, "second");
        assert!(g.send(e.clone(), DELETE, None).is_err());
        e.lease = next;
        assert!(g.send(e.clone(), DELETE, Some(stop_at(1))).is_err());
        assert_eq!(count(&t, &db_row_prefix(id))?, 0);
        assert_eq!(count(&t, &db_index_prefix(id))?, 2);
        assert_eq!(count(&t, b"\x83rdb_sys/drop/")?, 1);
    }
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let g = Gateway::new(&t);
    let lost = g.send(e.clone(), DELETE, None)?;
    g.verify(id)?;
    assert_eq!(node.fabric.cas_index().refcount_of(content).unwrap_or(0), 0);
    assert_eq!(
        count(&t, contracts::slab::release_intent::RELEASE_INTENT_PREFIX)?,
        0
    );
    let mut create = evaluation(&e.lease, Kind::RdbDatabase).context;
    create.operation_id = "de".repeat(32);
    let replacement = g.send(create, CREATE, None)?;
    assert_ne!(lost, replacement);
    g.sql("CREATE TABLE keep (id INT PRIMARY KEY)", None)
        .unwrap();
    g.sql("INSERT INTO keep VALUES (7)", None).unwrap();
    assert_eq!(g.send(e.clone(), DELETE, None)?, lost);
    assert_eq!(node.fabric.cas_index().refcount_of(content).unwrap_or(0), 0);
    assert_eq!(g.sql("SELECT * FROM keep", None).unwrap().rows.len(), 1);
    e.operation_id = "ef".repeat(32);
    assert!(g.send(e, DELETE, None).is_err());
    Ok(())
}

#[test]
fn signed_database_drop_fences_live_writers_and_inflight_lease_loss() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = acquire(&t, "first");
    let g = Gateway::new(&t);
    let (mut request, id) = g.populate(&lease)?;
    let stale = g.sql("BEGIN", None).unwrap().tx_id.unwrap();
    // Stop an already challenged executor between the close and row page.
    // Run ordinary SQL against the same engine while that executor is live.
    let (at_page, ready) = std::sync::mpsc::channel();
    let (resume, waiting) = std::sync::mpsc::channel();
    let waiting = parking_lot::Mutex::new(waiting);
    let steps = AtomicUsize::new(0);
    let hook: Hook = Arc::new(move || {
        if steps.fetch_add(1, Ordering::SeqCst) == 1 {
            at_page.send(()).unwrap();
            waiting
                .lock()
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap();
        }
        Ok(())
    });
    let original = request.clone();
    std::thread::scope(|scope| {
        let attempt = scope.spawn(|| g.send(original, DELETE, Some(hook)));
        ready.recv().unwrap();
        for stmt in [
            "CREATE TABLE late (id INT PRIMARY KEY)",
            "CREATE DATABASE clone TEMPLATE orders",
            "INSERT INTO items VALUES (4,'late')",
            "CREATE INDEX late ON items (id)",
            "DROP TABLE items",
            "DROP DATABASE orders",
        ] {
            assert!(g.sql(stmt, None).is_err(), "{stmt}");
        }
        assert!(release(&t, &lease));
        request.lease = acquire(&t, "replacement");
        resume.send(()).unwrap();
        assert!(attempt.join().unwrap().is_err());
    });
    assert_eq!(count(&t, &db_row_prefix(id))?, 2);
    assert_eq!(count(&t, &db_index_prefix(id))?, 2);
    assert!(
        g.engine
            .catalog()
            .get_database("primary", "clone")
            .unwrap()
            .is_none()
    );
    let mut conflict = request.clone();
    conflict.expected_revision = Some(2);
    assert!(g.send(conflict, DELETE, None).is_err());
    g.send(request.clone(), DELETE, None)?;
    g.verify(id)?;
    let mut create = evaluation(&request.lease, Kind::RdbDatabase).context;
    create.operation_id = "de".repeat(32);
    g.send(create, CREATE, None)?;
    let ddl = "CREATE TABLE replacement (id INT PRIMARY KEY)";
    assert!(g.sql(ddl, Some(stale)).is_err());
    assert!(g.sql("COMMIT", Some(stale)).is_err());
    g.sql(ddl, None).unwrap();
    Ok(())
}

#[test]
fn signed_database_drop_promotion_fences_the_previous_executor() -> Result<()> {
    // Two terms of routed 2PC traffic share the primary journal. Use
    // medium lanes so this fixture does not need a maintenance GC cut.
    with_promotion_capacity(
        64 << 20,
        |t| {
            let lease = acquire(t, "original");
            let g = Gateway::new(t);
            let (e, id) = g.populate(&lease)?;
            assert!(g.send(e.clone(), DELETE, Some(stop_at(2))).is_err());
            assert_eq!(count(t, &db_row_prefix(id))?, 0);
            assert_eq!(count(t, &db_index_prefix(id))?, 2);
            Ok((e, id))
        },
        |t, (e, id)| {
            assert!(
                forward(
                    t,
                    evaluated(&e),
                    Effect::RdbChallenge {
                        admin: "postgres".into()
                    }
                )
                .is_err()
            );
            Ok((e, id))
        },
        |t, (mut e, id)| {
            let g = Gateway::new(t);
            assert!(release(t, &e.lease));
            e.lease = acquire(t, "promoted");
            assert_eq!(count(t, &db_row_prefix(id))?, 0);
            assert_eq!(count(t, &db_index_prefix(id))?, 2);
            // Even zero remaining physical keys do not constitute success.
            // Interrupt between retiring the checkpoint and catalog cleanup.
            assert!(g.send(e.clone(), DELETE, Some(stop_at(2))).is_err());
            assert_eq!(count(t, &db_index_prefix(id))?, 0);
            assert_eq!(count(t, b"\x83rdb_sys/drop/")?, 0);
            assert!(
                g.engine
                    .catalog()
                    .get_database("primary", "orders")
                    .is_err()
            );
            assert!(!g.engine.catalog().list_tables(id).unwrap().is_empty());
            let receipt = g.send(e.clone(), DELETE, None)?;
            assert_eq!(g.send(e, DELETE, None)?, receipt);
            g.verify(id)
        },
    )
}

#[test]
fn signed_database_drop_rechecks_admin_and_requires_a_receipt_for_an_absent_database() -> Result<()>
{
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = acquire(&t, "first");
    let g = Gateway::new(&t);
    let (request, id) = g.populate(&lease)?;
    let cat = g.engine.catalog();
    let admin = cat.get_role("primary", "postgres").unwrap().unwrap();
    let mut denied = admin.clone();
    denied.is_superuser = false;
    let engine = g.engine.clone();
    let revoke: Hook = Arc::new(move || {
        engine.catalog().put_role(&denied).unwrap();
        Ok(())
    });
    assert!(g.send(request.clone(), DELETE, Some(revoke)).is_err());
    assert!(
        !cat.get_role("primary", "postgres")
            .unwrap()
            .unwrap()
            .is_superuser
    );
    assert!(g.send(request.clone(), DELETE, None).is_err());
    assert_eq!(count(&t, &db_row_prefix(id))?, 2);
    assert_eq!(count(&t, &db_index_prefix(id))?, 2);
    assert_eq!(count(&t, b"\x83rdb_sys/drop/")?, 0);
    cat.put_role(&admin).unwrap();
    assert_eq!(g.sql("SELECT * FROM items", None).unwrap().rows.len(), 2);
    g.sql("DROP DATABASE orders", None).unwrap();
    assert!(cat.get_database("primary", "orders").unwrap().is_none());
    assert!(g.send(request, DELETE, None).is_err());
    Ok(())
}

#[test]
fn signed_database_drop_preserves_live_cow_children() -> Result<()> {
    let dir = TempDir::new()?;
    let node = Node::open(dir.path())?;
    let t = node.tables(Arc::new(EmbeddedTableIdCatalog));
    let lease = acquire(&t, "first");
    let g = Gateway::new(&t);
    let (request, id) = g.populate(&lease)?;
    g.sql("CREATE DATABASE child TEMPLATE orders", None)
        .unwrap();
    assert!(g.send(request.clone(), DELETE, None).is_err());
    assert_eq!(count(&t, &db_row_prefix(id))?, 2);
    g.sql("DROP DATABASE child", None).unwrap();

    assert_eq!(g.sql("SELECT * FROM items", None).unwrap().rows.len(), 2);
    Ok(())
}
