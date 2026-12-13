//! Independent vault clients route each partition to the same replicated engine.
use super::*;
use crate::{
    tables::VaultTables,
    tests::k4::{K4TableCluster, slab_live_extent_count},
};
use contracts::table::*;
use std::{path::Path, process::Command};
use table::engine::TableEngine;

const RECOVERY_DIR: &str = "JWKS_TEST_RECOVERY_DIR";

struct Router(Arc<K4TableCluster>);

impl Router {
    fn engine(&self, pk: &str) -> &TableEngine {
        &self.0.primary_engines[self.0.shard_for_pk(pk)]
    }

    fn string(value: &AttributeValue) -> &str {
        let AttributeValue::S(pk) = value else {
            panic!("expected string partition key")
        };
        pk
    }
}

impl TablePort for Router {
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let KeyScalar::String(pk) = &req.key.pk else {
            panic!("expected string partition key")
        };
        self.engine(pk).get_item(req)
    }

    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.engine(Self::string(&req.item["pk"])).put_item(req)
    }

    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.engine(Self::string(&req.key_condition.expr_attr_values[":pk"]))
            .query(req)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let mut partitions = req.items.iter().map(|action| {
            let TransactWriteAction::Put { item, .. } = action.as_ref() else {
                panic!("expected JWKS put")
            };
            Self::string(&item["pk"])
        });
        let pk = partitions.next().unwrap();
        assert!(partitions.all(|other| other == pk));
        self.engine(pk).transact_write(req)
    }

    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        unreachable!()
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        unreachable!()
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        unreachable!()
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        unreachable!()
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        unreachable!()
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        unreachable!()
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        unreachable!()
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        unreachable!()
    }
}

struct Client {
    store: VaultStore,
    keys: KeyHierarchy,
}

impl Client {
    fn new(cluster: &Arc<K4TableCluster>, ids: VaultTables) -> Result<Self> {
        let store = VaultStore::new(Arc::new(Router(cluster.clone())), ids);
        let keys = KeyHierarchy::new(
            store.clone(),
            Arc::new(StaticAutoUnseal::from_bytes([7; 32])),
        );
        keys.try_bootstrap_auto_unseal()?;
        Ok(Self { store, keys })
    }
}

fn race(a: &Client, b: &Client, rotate: bool) -> Result<Signer> {
    let first = snapshot(&a.store)?;
    let second = snapshot(&b.store)?;
    std::thread::scope(|scope| {
        let other = scope.spawn(move || publish(&a.store, &a.keys, first, rotate));
        let winner = publish(&b.store, &b.keys, second, rotate)?;
        assert!(other.join().unwrap()? == winner);
        Ok(winner)
    })
}

type ShardRows = Vec<(Vec<u8>, Vec<u8>)>;

fn storage(cluster: &K4TableCluster) -> Result<Vec<ShardRows>> {
    // These inline rows must leave no live slab references.
    assert_eq!(cluster.slab.cas_index().live_bytes(), 0);
    assert_eq!(cluster.slab.cas_index().total_bytes(), 0);
    assert_eq!(slab_live_extent_count(&cluster.slab), 0);
    cluster
        .primary_stores
        .iter()
        .chain(&cluster.follower_stores)
        .map(|store| {
            let page = store.scan(None, volume::SCAN_PAGE)?;
            assert!(page.next_cursor.is_none());
            Ok(page.entries.clone())
        })
        .collect()
}

fn check_abort(cluster: &K4TableCluster, client: &Client) -> Result<()> {
    let before = storage(cluster)?;
    let mut broken = snapshot(&client.store)?;
    // The pointer condition passes but retirement fails inside the transaction.
    broken.key.as_mut().unwrap().1.clear();
    assert!(matches!(
        publish(&client.store, &client.keys, broken, true),
        Err(Error::Conflict(_))
    ));
    assert!(
        storage(cluster)? == before,
        "abort changed persisted KV data"
    );
    Ok(())
}

#[tokio::test]
async fn publication_survives_abort_restart_and_follower_promotion() -> Result<()> {
    let h = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([1; 32]))).await?;
    let ids = h.svc.store.ids;
    if let Some(root) = std::env::var_os(RECOVERY_DIR) {
        return recover_and_promote(Path::new(&root), ids);
    }
    let cluster = Arc::new(K4TableCluster::new("jwks")?);
    assert!(cluster.shard_count() >= 4);
    for engine in &cluster.primary_engines {
        for id in [ids.idp_tokens, ids.vault_kms_audit] {
            engine.create_table(h.engine.get_table_schema(id)?.as_ref())?;
        }
    }
    let winner = {
        let a = Client::new(&cluster, ids)?;
        let b = Client::new(&cluster, ids)?;
        // Exercise every route with real tenant keys, leaving JWKS on one partition.
        for i in 0..64 {
            let tenant = format!("tenant-{i}");
            assert!(a.keys.tenant_dek(&tenant)? == b.keys.tenant_dek(&tenant)?);
            if cluster.primary_engines.iter().all(|engine| {
                engine
                    .table_metrics(ids.vault_kms_audit)
                    .unwrap()
                    .item_count
                    > 0
            }) {
                break;
            }
        }
        for engine in &cluster.primary_engines {
            assert!(engine.table_metrics(ids.vault_kms_audit)?.item_count > 0);
        }
        let original = race(&a, &b, false)?;
        assert_keys(&a.store, &a.keys, &original, 1)?;
        let winner = race(&a, &b, true)?;
        assert_ne!(winner.0, original.0);
        check_abort(&cluster, &a)?;
        for client in [&a, &b] {
            assert_keys(&client.store, &client.keys, &winner, 2)?;
        }
        winner
    };
    let committed = storage(&cluster)?;
    let (primaries, followers) = committed.split_at(cluster.shard_count());
    assert!(primaries == followers, "replicas diverged");
    // Drop every engine, store and slab before handing the images to a new process.
    let dir = Arc::into_inner(cluster).unwrap()._owned_dir.unwrap();
    save_expected(dir.path(), committed, winner)?;
    let module = module_path!().split_once("::").unwrap().1;
    for phase in ["recover", "promote", "verify"] {
        let status = Command::new(std::env::current_exe()?)
            .arg("--exact")
            .arg(format!(
                "{module}::publication_survives_abort_restart_and_follower_promotion"
            ))
            .env(RECOVERY_DIR, dir.path())
            .env("JWKS_TEST_PHASE", phase)
            .status()?;
        assert!(status.success(), "failed phase {phase}");
        // A stale test filter also exits successfully, but cannot produce this receipt.
        assert!(dir.path().join(phase).is_file());
    }
    Ok(())
}

fn recover_and_promote(root: &Path, ids: VaultTables) -> Result<()> {
    let phase = std::env::var("JWKS_TEST_PHASE").unwrap();
    assert!(matches!(phase.as_str(), "recover" | "promote" | "verify"));
    let expected = model::fs::read_bounded(&root.join("expected.json"), 1 << 20)?;
    let (committed, kid, digest): (Vec<ShardRows>, String, [u8; 32]) =
        serde_json::from_slice(&expected).unwrap();
    let cluster = Arc::new(K4TableCluster::open_at(
        "jwks",
        Some(root),
        phase != "recover",
    )?);
    assert_eq!(cluster.shard_count(), 4);
    assert!(storage(&cluster)? == committed);
    let winner = {
        let client = Client::new(&cluster, ids)?;
        let signer = ensure_signing_key(&client.store, &client.keys)?;
        assert_eq!(signer.0, kid);
        assert_eq!(blake3::hash(&signer.1).as_bytes(), &digest);
        assert_keys(
            &client.store,
            &client.keys,
            &signer,
            if phase == "verify" { 3 } else { 2 },
        )?;
        signer
    };
    if phase != "promote" {
        return model::fs::atomic_write(&root.join(phase), b"ok", Some(0o600));
    }
    let a = Client::new(&cluster, ids)?;
    let b = Client::new(&cluster, ids)?;
    for client in [&a, &b] {
        assert_keys(&client.store, &client.keys, &winner, 2)?;
    }
    let next = race(&a, &b, true)?;
    assert_ne!(next.0, winner.0);
    check_abort(&cluster, &b)?;
    for client in [&a, &b] {
        assert_keys(&client.store, &client.keys, &next, 3)?;
    }
    let after = storage(&cluster)?;
    let (primary, follower) = after.split_at(cluster.shard_count());
    assert!(primary == follower);
    save_expected(root, after, next)?;
    model::fs::atomic_write(&root.join(phase), b"ok", Some(0o600))
}

fn save_expected(root: &Path, committed: Vec<ShardRows>, winner: Signer) -> Result<()> {
    let expected =
        serde_json::to_vec(&(committed, winner.0, *blake3::hash(&winner.1).as_bytes())).unwrap();
    model::fs::atomic_write(&root.join("expected.json"), &expected, Some(0o600))
}
