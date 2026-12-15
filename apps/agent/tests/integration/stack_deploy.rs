use super::replicated_pair::{K4ReplicatedAgentPair, assert_zero_residual_storage, test_pki};
use contracts::table::{TableName, platform_specs::STACK_REGISTRY_TABLE};
use flate2::{Compression, write::GzEncoder};
use stack::{
    engine::*,
    lower::{MainTarget, lower},
    spec::{parse_toml, validate},
};
use stack_client::{
    StackRegistryClient,
    conformance::{addr, item, publish, replace},
};
use std::{io::Write, time::Duration};

const TTL: Duration = Duration::from_secs(120);

fn client(pair: &K4ReplicatedAgentPair, spec: &[u8]) -> model::Result<StackRegistryClient> {
    let pool = test_pki().cli_pool(pair.primary().rpc_addr())?;
    Ok(StackRegistryClient::new(pool, spec.to_vec()))
}

fn role_graph() -> ResourceGraph {
    let db = "d".repeat(128);
    let role = "r".repeat(128);
    let alias = "a".repeat(255);
    let mut source = String::from("apiVersion = 'stack.gamja.io/v1alpha1'\nname = 'roles'\n");
    for (database, user) in [
        ("a.b", "c"),
        ("a", "b.c"),
        (db.as_str(), &role),
        (&alias, &role),
    ] {
        source.push_str(&format!("[rdb.'{database}']\n"));
        if database == alias {
            source.push_str("name = 'short'\n");
        }
        source.push_str(&format!(
            "adminSecret = {{ secretArn = 'arn:gamja:secretsmanager:us-east-1:acme:secret:shop/db' }}\n[rdb.'{database}'.roles.'{user}']\n"
        ));
    }
    let stack = validate(&parse_toml(&source).unwrap()).unwrap();
    lower(
        &stack,
        &MainTarget {
            region: "us-east-1",
            account: "acme",
        },
    )
    .unwrap()
}

#[test]
fn lowering_preserves_dotted_and_maximum_role_components() {
    let graph = role_graph();
    assert_eq!(graph.len(), 8);
    for (database, role) in [
        ("a.b".to_owned(), "c".to_owned()),
        ("a".to_owned(), "b.c".to_owned()),
        ("d".repeat(128), "r".repeat(128)),
        ("a".repeat(255), "r".repeat(128)),
    ] {
        let key = ResourceAddr::new(ResourceKind::RdbRole, format!("{database}:{role}"));
        assert_eq!(
            graph.node(&key).unwrap().deps,
            [ResourceAddr::new(ResourceKind::RdbDatabase, database)]
        );
        assert_eq!(ResourceAddr::parse_key(&key.to_key()), Some(key));
    }
}

#[test]
fn dotted_and_maximum_roles_round_trip_over_gjrpc() -> Result<(), Box<dyn std::error::Error>> {
    let mut pair = K4ReplicatedAgentPair::start("roles", 81)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let s = client(&pair, &[])?;
    let t = StackTarget::new(
        "acme",
        "s".repeat(128),
        format!("branch/{}", "b".repeat(128)),
    );
    let (lease, expected) = rt.block_on(async {
        let lease = s
            .acquire_lease(&t, "admin", LeaseIntent::Apply, TTL)
            .await?;
        let mut expected = DeploymentRecord::default();
        for node in role_graph()
            .nodes()
            .values()
            .filter(|n| n.addr.kind == ResourceKind::RdbRole)
        {
            let entry = JournalEntry::Committed {
                context: Default::default(),
                adopted: false,
                addr: node.addr.clone(),
                id: node.addr.logical.clone().into(),
                physical: node.physical.clone(),
                digest: node.desired_digest.clone(),
                deletion: node.deletion,
                deps: node.deps.clone(),
                bindings: vec![],
            };
            expected.apply_journal(entry.clone())?;
            s.journal(&t, &lease, entry).await?;
        }
        for logical in [
            "a.b.c".into(),
            "a:b:c".into(),
            format!("a:{}", "r".repeat(129)),
            format!("{}:r", "a".repeat(256)),
        ] {
            let addr = ResourceAddr::new(ResourceKind::RdbRole, logical);
            assert!(matches!(
                s.journal(&t, &lease, JournalEntry::Removed { addr }).await,
                Err(StateError::Storage(_))
            ));
        }
        assert_eq!(expected.inventory().len(), 4);
        assert_eq!(s.load(&t).await?, expected);
        let addr = ResourceAddr::rdb_role(&"a".repeat(255), &"r".repeat(128)).unwrap();
        let replacement = JournalEntry::ReplacementCreated {
            old: expected.inventory()[&addr].clone(),
            item: item("x".repeat(1100)),
            addr,
        };
        expected.apply_journal(replacement.clone())?;
        s.journal(&t, &lease, replacement).await?;
        Ok::<_, StateError>((lease, expected))
    })?;
    drop(s);
    pair.restart(true)?;
    let s = client(&pair, &[])?;
    rt.block_on(async {
        assert_eq!(s.load(&t).await?, expected);
        for (addr, id) in expected.retiring().keys() {
            s.journal(
                &t,
                &lease,
                JournalEntry::Retired {
                    addr: addr.clone(),
                    id: id.clone(),
                },
            )
            .await?;
        }
        for addr in expected.inventory().keys() {
            s.journal(&t, &lease, JournalEntry::Removed { addr: addr.clone() })
                .await?;
        }
        s.release_lease(&t, &lease).await?;
        s.delete(&t).await?;
        assert_eq!(s.load(&t).await?, DeploymentRecord::default());
        Ok::<_, StateError>(())
    })?;
    drop(s);
    let name = TableName::parse(STACK_REGISTRY_TABLE)?;
    let id = pair
        .primary()
        .table_router()
        .unwrap()
        .get_table_schema_by_name(&name)?
        .id;
    pair.primary()
        .microstore_shard_for_key(&id.0.to_be_bytes())
        .runtime()
        .read_fence()?;
    for node in [pair.primary(), pair.follower()] {
        assert_zero_residual_storage(node, &[&table::keys::row_prefix(id)?])?;
    }
    pair.shutdown()?;
    Ok(())
}

#[test]
fn replacement_survives_four_shard_promotion_and_cleanup() -> Result<(), Box<dyn std::error::Error>>
{
    let mut pair = K4ReplicatedAgentPair::start("registry", 82)?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let mut gzip = GzEncoder::new(Vec::new(), Compression::fast());
    gzip.write_all(include_bytes!(
        "../../../../crates/stack/tests/fixtures/shop.toml"
    ))?;
    let spec = gzip.finish()?;
    let t = StackTarget::new("acme", "shop", "main");
    let s = client(&pair, &spec)?;
    let digest = Digest::from("shop-v1");
    let lease = rt.block_on(async {
        let lease = s
            .acquire_lease(&t, "first", LeaseIntent::Apply, TTL)
            .await?;
        s.journal(&t, &lease, publish(0, "old0")).await?;
        s.commit(&t, &lease, 1, &digest).await?;
        // ReplacementCreated commits both claims atomically. Generation 2
        // cannot be published until the old identity has been retired.
        s.journal(&t, &lease, replace(0)).await?;
        Ok::<_, StateError>(lease)
    })?;
    drop(s);
    let name = TableName::parse(STACK_REGISTRY_TABLE)?;
    let id = pair
        .primary()
        .table_router()
        .unwrap()
        .get_table_schema_by_name(&name)?
        .id;
    let prefix = table::keys::row_prefix(id)?;
    // Advance leader_commit before reading either replica's raw snapshots.
    let fence = |pair: &K4ReplicatedAgentPair| {
        pair.primary()
            .microstore_shard_for_key(&id.0.to_be_bytes())
            .runtime()
            .read_fence()
    };
    fence(&pair)?;
    // Verify the physical prefix against the committed rows before checking
    // its absence after delete. Header, spec, inventory, retirement, two claims.
    for node in [pair.primary(), pair.follower()] {
        let mut rows = 0;
        for shard in node.microstore_router().shards().iter() {
            rows += shard
                .snapshot()?
                .scan_prefix_iter(&prefix, volume::tree::MAX_SCAN)
                .count();
        }
        assert_eq!(rows, 6);
    }
    pair.restart(true)?;
    let s = client(&pair, &[])?;
    rt.block_on(async {
        let (summary, record, bytes) = s.get(&t).await?;
        assert_eq!(summary.generation, 1);
        assert_eq!(record.spec_digest, digest);
        assert_eq!(bytes, spec);
        assert_eq!(record.inventory().len(), 1);
        assert_eq!(record.inventory()[&addr(0)], item("new0"));
        assert_eq!(record.retiring().len(), 1);
        assert_eq!(
            record.retiring()[&(addr(0), "old0".into())].old,
            item("old0")
        );
        s.check_lease(&t, &lease).await?;
        assert!(matches!(
            s.acquire_lease(&t, "other", LeaseIntent::Apply, TTL).await,
            Err(StateError::StackBusy { .. })
        ));
        let other = StackTarget::new("acme", "other", "main");
        let rival = s
            .acquire_lease(&other, "other", LeaseIntent::Apply, TTL)
            .await?;
        for id in ["old0", "new0"] {
            assert_eq!(
                s.journal(&other, &rival, publish(1, id)).await,
                Err(StateError::OwnedByOther {
                    stack: t.stack.clone(),
                    target: t.target.clone()
                })
            );
        }
        s.release_lease(&other, &rival).await?;
        s.delete(&other).await?;
        s.release_lease(&t, &lease).await?;
        let next = s
            .acquire_lease(&t, "first", LeaseIntent::Apply, TTL)
            .await?;
        let retire = JournalEntry::Retired {
            addr: addr(0),
            id: "old0".into(),
        };
        assert!(matches!(
            s.journal(&t, &lease, retire.clone()).await,
            Err(StateError::LeaseLost { .. })
        ));
        s.journal(&t, &next, retire).await?;
        s.journal(&t, &next, JournalEntry::Removed { addr: addr(0) })
            .await?;
        s.release_lease(&t, &next).await?;
        s.delete(&t).await?;
        assert_eq!(s.load(&t).await?, DeploymentRecord::default());
        Ok::<_, StateError>(())
    })?;
    drop(s);
    fence(&pair)?;
    for node in [pair.primary(), pair.follower()] {
        assert_zero_residual_storage(node, &[&prefix])?;
    }
    pair.shutdown()?;
    Ok(())
}
