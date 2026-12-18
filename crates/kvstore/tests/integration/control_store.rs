//! Unit & boundary tests for `KvstoreControlStore` (`_gamja.kvstore.clusters` SSOT).

#[allow(dead_code)]
use crate::common;

use common::{MockClock, RealKvTable};
use contracts::table::TableId;
use kvstore::{
    AWS_WIRE_ENGINE, CANONICAL_ENGINE, CLUSTER_STATUS_AVAILABLE, ClusterEndpoint,
    CreateClusterInput, DEFAULT_KVSTORE_PORT, KvstoreControlStore, MAX_CLUSTER_TAGS,
    ModifyClusterInput,
};
use model::ErrorKind;
use std::{collections::BTreeMap, sync::Arc};

fn make_store() -> model::Result<(KvstoreControlStore, Arc<RealKvTable>)> {
    let table = Arc::new(RealKvTable::default());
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

