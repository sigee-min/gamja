//! Unit & boundary tests for `KvstoreControlStore` (`_gamja.kvstore.clusters` SSOT).

#[allow(dead_code)]
use crate::common;

use common::{InMemoryTablePort, MockClock};
use contracts::table::TableId;
use kvstore::{
    AWS_WIRE_ENGINE, CANONICAL_ENGINE, CLUSTER_STATUS_AVAILABLE, ClusterEndpoint,
    CreateClusterInput, DEFAULT_KVSTORE_PORT, KvstoreControlStore, MAX_CLUSTER_TAGS,
    ModifyClusterInput,
};
use model::ErrorKind;
use std::{collections::BTreeMap, sync::Arc};

fn make_store() -> model::Result<(KvstoreControlStore, Arc<InMemoryTablePort>)> {
    let table = Arc::new(InMemoryTablePort::default());
    let clock = Arc::new(MockClock::new(1_700_000_000_000));
    let store = KvstoreControlStore::new(
        TableId(42),
        table.clone(),
        clock,
        ClusterEndpoint::new("edge.example.test", DEFAULT_KVSTORE_PORT)?,
    );
    Ok((store, table))
}

#[test]
fn crud_and_conditional_semantics() {
    let (store, table) = make_store().unwrap();

    let created = store
        .create_cluster(CreateClusterInput {
            namespace: "acme".into(),
            cluster_id: "prod-cache".into(),
            engine: Some("valkey".into()),

            tls_enabled: true,
            tags: BTreeMap::from([("env".into(), "prod".into())]),
        })
        .expect("create cluster");
    assert_eq!(created.namespace, "acme");
    assert_eq!(created.cluster_id, "prod-cache");
    assert_eq!(created.status, CLUSTER_STATUS_AVAILABLE);
    assert_eq!(created.engine, CANONICAL_ENGINE);
    assert_eq!(created.aws_wire_engine(), AWS_WIRE_ENGINE);
    assert_eq!(created.endpoint_host, "edge.example.test");
    assert_eq!(created.endpoint_port, DEFAULT_KVSTORE_PORT);
    assert_eq!(created.created_at_secs, 1_700_000_000);
    assert!(created.tls_enabled);
    // The endpoint is projected from deployment configuration, not copied into
    // per-cluster rows where it could drift across pods or later deployments.
    let raw = table.get_raw_row("acme", "prod-cache").unwrap();
    assert!(!raw.contains_key("endpoint_host"));
    assert!(!raw.contains_key("endpoint_port"));

    // Duplicate create fails closed with AlreadyExists via attribute_not_exists(pk).
    let dup = store
        .create_cluster(CreateClusterInput {
            namespace: "acme".into(),
            cluster_id: "prod-cache".into(),
            engine: None,

            tls_enabled: true,
            tags: BTreeMap::new(),
        })
        .unwrap_err();
    assert_eq!(dup.kind(), ErrorKind::Conflict);

    // Tenant isolation: another namespace can create the same cluster_id independently.
    let other = store
        .create_cluster(CreateClusterInput {
            namespace: "beta".into(),
            cluster_id: "prod-cache".into(),
            engine: Some("kvstore".into()),

            tls_enabled: false,
            tags: BTreeMap::new(),
        })
        .expect("beta create");
    assert_eq!(other.namespace, "beta");
    assert_eq!(other.endpoint_host, created.endpoint_host);
    assert_eq!(other.endpoint_port, created.endpoint_port);

    assert_eq!(
        store
            .list_clusters("acme", None, None)
            .unwrap()
            .records
            .len(),
        1
    );
    assert_eq!(
        store
            .list_clusters("beta", None, None)
            .unwrap()
            .records
            .len(),
        1
    );

    // Modify existing cluster succeeds.
    let modified = store
        .modify_cluster(ModifyClusterInput {
            namespace: "acme".into(),
            cluster_id: "prod-cache".into(),

            tls_enabled: Some(false),
            tags: None,
        })
        .expect("modify");
    assert_eq!(modified.endpoint_host, created.endpoint_host);
    assert_eq!(modified.endpoint_port, created.endpoint_port);
    assert!(!modified.tls_enabled);
    assert_eq!(modified.tags.get("env").map(String::as_str), Some("prod"));

    // Tags add/list/remove.
    let tags = store
        .add_tags(
            "acme",
            "prod-cache",
            BTreeMap::from([("team".into(), "core".into())]),
        )
        .expect("add_tags");
    assert_eq!(tags.len(), 2);
    assert_eq!(store.list_tags("acme", "prod-cache").unwrap(), tags);

    let after_rm = store
        .remove_tags("acme", "prod-cache", &["env".to_owned()])
        .expect("remove_tags");
    assert_eq!(after_rm.len(), 1);
    assert_eq!(after_rm.get("team").map(String::as_str), Some("core"));

    // Delete returns old record and leaves zero residual rows for acme.
    let deleted = store.delete_cluster("acme", "prod-cache").expect("delete");
    assert_eq!(deleted.cluster_id, "prod-cache");
    assert!(store.get_cluster("acme", "prod-cache").unwrap().is_none());

    // Delete/modify/tags on missing cluster fail with NotFound.
    assert_eq!(
        store
            .delete_cluster("acme", "prod-cache")
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        store
            .modify_cluster(ModifyClusterInput {
                namespace: "acme".into(),
                cluster_id: "prod-cache".into(),
                ..Default::default()
            })
            .unwrap_err()
            .kind(),
        ErrorKind::NotFound
    );
    assert_eq!(
        store.list_tags("acme", "prod-cache").unwrap_err().kind(),
        ErrorKind::NotFound
    );

    // Delete beta too and verify exact zero residual rows in TablePort.
    store
        .delete_cluster("beta", "prod-cache")
        .expect("delete beta");
    assert_eq!(table.row_count(), 0);
}

#[test]
fn rejects_invalid_inputs_and_tag_overflow() {
    let (store, _) = make_store().unwrap();

    // Magic __ prefix smuggling rejected (Law 3).
    assert_eq!(
        store
            .create_cluster(CreateClusterInput {
                namespace: "acme".into(),
                cluster_id: "__internal".into(),
                engine: None,

                tls_enabled: true,
                tags: BTreeMap::new(),
            })
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );

    // Unsupported engine rejected.
    assert_eq!(
        store
            .create_cluster(CreateClusterInput {
                namespace: "acme".into(),
                cluster_id: "valid-1".into(),
                engine: Some("memcached".into()),

                tls_enabled: true,
                tags: BTreeMap::new(),
            })
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );

    // > 50 tags rejected on create and on add_tags.
    let mut too_many = BTreeMap::new();
    for i in 0..=MAX_CLUSTER_TAGS {
        too_many.insert(format!("k{i}"), "v".into());
    }
    assert_eq!(
        store
            .create_cluster(CreateClusterInput {
                namespace: "acme".into(),
                cluster_id: "valid-1".into(),
                engine: None,

                tls_enabled: true,
                tags: too_many,
            })
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );

    let mut exact = BTreeMap::new();
    for i in 0..MAX_CLUSTER_TAGS {
        exact.insert(format!("k{i}"), "v".into());
    }
    store
        .create_cluster(CreateClusterInput {
            namespace: "acme".into(),
            cluster_id: "valid-1".into(),
            engine: None,

            tls_enabled: true,
            tags: exact,
        })
        .expect("50 tags allowed");

    assert_eq!(
        store
            .add_tags(
                "acme",
                "valid-1",
                BTreeMap::from([("overflow".into(), "x".into())]),
            )
            .unwrap_err()
            .kind(),
        ErrorKind::InvalidArgument
    );
}

fn create(store: &KvstoreControlStore, namespace: &str, id: &str, tags: BTreeMap<String, String>) {
    assert!(
        store
            .create_cluster(CreateClusterInput {
                namespace: namespace.into(),
                cluster_id: id.into(),
                engine: None,

                tls_enabled: true,
                tags,
            })
            .is_ok()
    );
}

#[test]
fn interleaved_updates_retry_against_the_committed_version() {
    let (store, table) = make_store().unwrap();
    let peer = Arc::new(KvstoreControlStore::new(
        TableId(42),
        table.clone(),
        Arc::new(MockClock::new(1_700_000_000_000)),
        ClusterEndpoint::new("edge.example.test", DEFAULT_KVSTORE_PORT).unwrap(),
    ));
    create(
        &store,
        "acme",
        "c1",
        BTreeMap::from([("old".into(), "v".into())]),
    );

    // The hook runs after the outer operation reads, but before its conditional
    // write; a second gateway commits while that operation holds a stale snapshot.
    let other = peer.clone();
    table.set_before_write_hook(Box::new(move || {
        other
            .add_tags("acme", "c1", BTreeMap::from([("new".into(), "v".into())]))
            .unwrap();
    }));
    let modified = store
        .modify_cluster(ModifyClusterInput {
            namespace: "acme".into(),
            cluster_id: "c1".into(),
            tls_enabled: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert!(!modified.tls_enabled);
    assert_eq!(modified.tags.len(), 2);

    let other = peer.clone();
    table.set_before_write_hook(Box::new(move || {
        other.remove_tags("acme", "c1", &["old".into()]).unwrap();
    }));
    let tags = store
        .add_tags("acme", "c1", BTreeMap::from([("extra".into(), "x".into())]))
        .unwrap();
    assert_eq!(
        tags,
        BTreeMap::from([("extra".into(), "x".into()), ("new".into(), "v".into())])
    );

    table.set_before_write_hook(Box::new(move || {
        peer.modify_cluster(ModifyClusterInput {
            namespace: "acme".into(),
            cluster_id: "c1".into(),
            tls_enabled: Some(true),
            ..Default::default()
        })
        .unwrap();
    }));
    store.remove_tags("acme", "c1", &["extra".into()]).unwrap();
    let final_row = store.get_cluster("acme", "c1").unwrap().unwrap();
    assert!(final_row.tls_enabled);
    assert_eq!(final_row.tags, BTreeMap::from([("new".into(), "v".into())]));
}

#[test]
fn simultaneous_adds_cannot_exceed_tag_limit() {
    let (store, table) = make_store().unwrap();
    let peer = KvstoreControlStore::new(
        TableId(42),
        table.clone(),
        Arc::new(MockClock::new(0)),
        ClusterEndpoint::new("edge.example.test", DEFAULT_KVSTORE_PORT).unwrap(),
    );
    create(
        &store,
        "acme",
        "c1",
        (0..MAX_CLUSTER_TAGS - 1)
            .map(|i| (format!("k{i}"), "v".into()))
            .collect(),
    );
    table.set_before_write_hook(Box::new(move || {
        peer.add_tags(
            "acme",
            "c1",
            BTreeMap::from([("winner".into(), "v".into())]),
        )
        .unwrap();
    }));
    let err = store
        .add_tags("acme", "c1", BTreeMap::from([("loser".into(), "v".into())]))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidArgument);
    let tags = store.list_tags("acme", "c1").unwrap();
    assert_eq!(tags.len(), MAX_CLUSTER_TAGS);
    assert!(tags.contains_key("winner"));
    assert!(!tags.contains_key("loser"));
}

#[test]
fn stale_update_cannot_overwrite_a_recreated_cluster() {
    let (store, table) = make_store().unwrap();
    let peer = KvstoreControlStore::new(
        TableId(42),
        table.clone(),
        Arc::new(MockClock::new(1_700_000_000_000)),
        ClusterEndpoint::new("edge.example.test", DEFAULT_KVSTORE_PORT).unwrap(),
    );
    create(
        &store,
        "acme",
        "c1",
        BTreeMap::from([("old".into(), "v".into())]),
    );
    table.set_before_write_hook(Box::new(move || {
        assert!(peer.delete_cluster("acme", "c1").is_ok());
        // Recreation in the same second must still have a different version.
        create(
            &peer,
            "acme",
            "c1",
            BTreeMap::from([("replacement".into(), "v".into())]),
        );
    }));
    let result = store
        .modify_cluster(ModifyClusterInput {
            namespace: "acme".into(),
            cluster_id: "c1".into(),
            tls_enabled: Some(false),
            ..Default::default()
        })
        .unwrap();
    assert!(!result.tls_enabled);
    assert_eq!(
        result.tags,
        BTreeMap::from([("replacement".into(), "v".into())])
    );
}

fn contend_before_write(
    table: Arc<InMemoryTablePort>,
    peer: Arc<KvstoreControlStore>,
    remaining: usize,
) {
    let next_table = table.clone();
    table.set_before_write_hook(Box::new(move || {
        assert!(
            peer.add_tags(
                "acme",
                "c1",
                BTreeMap::from([("peer".into(), remaining.to_string())])
            )
            .is_ok()
        );
        if remaining > 1 {
            contend_before_write(next_table, peer, remaining - 1);
        }
    }));
}

#[test]
fn contention_exhaustion_does_not_commit_a_stale_write() {
    let (store, table) = make_store().unwrap();
    let peer = Arc::new(KvstoreControlStore::new(
        TableId(42),
        table.clone(),
        Arc::new(MockClock::new(0)),
        ClusterEndpoint::new("edge.example.test", DEFAULT_KVSTORE_PORT).unwrap(),
    ));
    create(&store, "acme", "c1", BTreeMap::new());
    contend_before_write(table.clone(), peer, 20);
    let error = store
        .add_tags("acme", "c1", BTreeMap::from([("stale".into(), "v".into())]))
        .unwrap_err();
    // Remove the unused next hook (and its captured Arcs).
    table.set_before_write_hook(Box::new(|| {}));
    assert_eq!(error.kind(), ErrorKind::ResourceExhausted);
    assert_eq!(
        table.put_calls.load(std::sync::atomic::Ordering::SeqCst),
        17
    );
    assert_eq!(
        store.list_tags("acme", "c1").unwrap(),
        BTreeMap::from([("peer".into(), "13".into())])
    );
}

#[test]
fn cluster_pages_resume_the_namespace_partition() {
    let (store, table) = make_store().unwrap();
    for i in 0..125 {
        create(&store, "acme", &format!("c{i:03}"), BTreeMap::new());
    }
    create(&store, "beta", "c101", BTreeMap::new());
    let first = store.list_clusters("acme", None, None).unwrap();
    assert_eq!(first.records.len(), 100);
    assert_eq!(first.next_token.as_deref(), Some("c099"));
    let second = store
        .list_clusters("acme", Some(10), first.next_token.as_deref())
        .unwrap();
    assert_eq!(second.records.len(), 10);
    assert_eq!(second.next_token.as_deref(), Some("c109"));
    let third = store
        .list_clusters("acme", None, second.next_token.as_deref())
        .unwrap();
    assert_eq!(third.records.len(), 15);
    assert_eq!(third.next_token, None);
    let ids = first
        .records
        .into_iter()
        .chain(second.records)
        .chain(third.records)
        .map(|record| {
            assert_eq!(record.namespace, "acme");
            record.cluster_id
        })
        .collect::<Vec<_>>();
    assert_eq!(
        ids,
        (0..125).map(|i| format!("c{i:03}")).collect::<Vec<_>>()
    );
    assert_eq!(
        table.query_calls.load(std::sync::atomic::Ordering::SeqCst),
        3
    );
    assert!(
        store
            .list_clusters("acme", None, Some("beta/c101"))
            .is_err()
    );
    assert!(store.list_clusters("acme", Some(101), None).is_err());
}
