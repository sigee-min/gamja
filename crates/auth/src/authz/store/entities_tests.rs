#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::authz::store::encode_json;
use crate::{
    authz::{
        Authorizer, AuthzRequest, DenialEmitter, UpsertNamespaceInput,
        types::{UpsertPolicyInput, UpsertRoleInput},
    },
    test_support::CountingMemTable,
};
use contracts::{
    QuarantineSet,
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, AuthzQuotas, Decision, DenyKind, Principal,
        PrincipalKind,
    },
    iam_actions::{s3, sts},
};
use std::{sync::Arc, time::Duration};

fn allow_policy(action: &str, resource: &str) -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{action}","Resource":"{resource}"}}]}}"#
    )
}

fn trust_policy() -> String {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Principal":"*","Action":"{}"}}]}}"#,
        sts::ASSUME_ROLE
    )
}

fn setup_store() -> (Arc<CountingMemTable>, AuthzStore) {
    let counting = Arc::new(CountingMemTable::default());
    let store = AuthzStore::new(counting.into_client(), AuthzQuotas::default()).unwrap();
    (counting, store)
}

#[test]
fn load_role_bundle_batches_multi_attachment_cross_namespace_role_with_boundary() -> Result<()> {
    let (counting, store) = setup_store();
    let root = ActorAuthority::root();

    for (ns, boundary) in [
        ("root", None),
        (
            "team-a",
            Some(allow_policy(s3::ALL, "arn:gamja:s3:::team-a-*")),
        ),
        (
            "team-b",
            Some(allow_policy(s3::GET_OBJECT, "arn:gamja:s3:::team-a-*")),
        ),
        (
            "team-c",
            Some(allow_policy(s3::PUT_OBJECT, "arn:gamja:s3:::team-c-*")),
        ),
    ] {
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: ns.to_owned(),
                display_name: None,
                description: None,
                boundary_policy_json: boundary,
            },
        )?;
    }

    let policy_specs = [
        (
            "team-b",
            "p-z",
            allow_policy(s3::GET_OBJECT, "arn:gamja:s3:::team-a-bucket/*"),
        ),
        (
            "root",
            "shared-a",
            allow_policy(s3::LIST_BUCKET, "arn:gamja:s3:::team-a-bucket"),
        ),
        (
            "team-a",
            "p-m",
            allow_policy(s3::PUT_OBJECT, "arn:gamja:s3:::team-a-bucket/*"),
        ),
        (
            "team-b",
            "p-a",
            allow_policy(s3::HEAD_OBJECT, "arn:gamja:s3:::team-a-bucket/*"),
        ),
        (
            "root",
            "shared-z",
            allow_policy(s3::GET_BUCKET_LOCATION, "arn:gamja:s3:::team-a-bucket"),
        ),
        (
            "team-a",
            "p-1",
            allow_policy(s3::DELETE_OBJECT, "arn:gamja:s3:::team-a-bucket/*"),
        ),
        // Permission boundary in a distinct namespace (only permits GetObject + ListBucket).
        (
            "team-c",
            "pb-read-only",
            format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["{}","{}"],"Resource":"arn:gamja:s3:::team-a-bucket*"}}]}}"#,
                s3::GET_OBJECT,
                s3::LIST_BUCKET
            ),
        ),
    ];
    for (ns, name, json) in &policy_specs {
        store.upsert_policy(
            &root,
            UpsertPolicyInput {
                namespace: (*ns).to_owned(),
                name: (*name).to_owned(),
                description: None,
                policy_json: json.clone(),
            },
        )?;
    }

    let expected_order = vec![
        "team-b/p-z".to_owned(),
        "root/shared-a".to_owned(),
        "team-a/p-m".to_owned(),
        "team-b/p-a".to_owned(),
        "root/shared-z".to_owned(),
        "team-a/p-1".to_owned(),
    ];
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "team-a".to_owned(),
            name: "multi-role".to_owned(),
            description: None,
            trust_policy_json: trust_policy(),
            inline_policy_json: None,
            attached_policies: expected_order.clone(),
            permission_boundary: Some("team-c/pb-read-only".to_owned()),
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    counting.reset_read_counts();
    let bundle = store
        .load_role_bundle("team-a", "multi-role")?
        .expect("role bundle should exist");

    // 1 GetItem (role) + 2 BatchGets (7 unique policies + 3 unique authoring namespaces).
    assert_eq!(counting.get_calls(), 1);
    assert_eq!(counting.batch_get_calls(), 2);
    assert_eq!(counting.batch_get_key_counts(), vec![7, 3]);
    assert_eq!(counting.last_batch_get_consistent(), Some(true));
    assert_eq!(
        counting.last_batch_get_projection().as_deref(),
        Some("full_key, val")
    );

    // Exact reference ordering preserved.
    let actual_order: Vec<String> = bundle
        .attached_policies
        .iter()
        .map(|p| format!("{}/{}", p.namespace, p.name))
        .collect();
    assert_eq!(actual_order, expected_order);

    // Permission boundary and cross-namespace provenance preserved.
    let pb = bundle
        .permission_boundary
        .as_ref()
        .expect("permission boundary present");
    assert_eq!(pb.namespace, "team-c");
    assert_eq!(pb.name, "pb-read-only");
    let boundary_keys: Vec<&str> = bundle
        .namespace_boundaries
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(boundary_keys, vec!["root", "team-a", "team-b"]);

    // Verify Authorizer cold effective-set cache miss uses batched reads and preserves decisions.
    let denials = Arc::new(DenialEmitter::new(Duration::from_secs(60), None));
    let authorizer = Authorizer::new(
        Arc::new(store),
        Arc::new(QuarantineSet::new()),
        denials,
        120_000,
        1 << 20,
    );
    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: "arn:gamja:sts::team-a:assumed-role/multi-role/sess-1".to_owned(),
        namespace: "team-a".to_owned(),
        userid: "u1".to_owned(),
        role_name: Some("multi-role".to_owned()),
        role_session_name: Some("sess-1".to_owned()),
        source_identity: None,
        issuer: Some("https://idp.test".to_owned()),
        sub: Some("u1".to_owned()),
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::SigV4,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;

    counting.reset_read_counts();
    let allow = authorizer.authorize(
        &principal,
        &AuthzRequest::new(s3::GET_OBJECT, "arn:gamja:s3:::team-a-bucket/file.txt"),
    )?;
    assert_eq!(allow, Decision::Allow);
    // Cold miss: 2 BatchGets (policies + namespaces), no per-policy serial GetItem loop.
    assert_eq!(counting.batch_get_calls(), 2);
    assert!(counting.get_calls() <= 4);

    // PutObject is allowed by team-a/p-m + team-a boundary, but denied by team-c/pb-read-only.
    counting.reset_read_counts();
    let deny_by_pb = authorizer.authorize(
        &principal,
        &AuthzRequest::new(s3::PUT_OBJECT, "arn:gamja:s3:::team-a-bucket/file.txt"),
    )?;
    assert_eq!(deny_by_pb.deny_kind(), Some(DenyKind::PermissionBoundary));
    assert!(deny_by_pb.trace().is_some());
    // Warm effective-set cache hit issues zero BatchGets and only epoch/resource checks.
    assert_eq!(counting.batch_get_calls(), 0);
    Ok(())
}

#[test]
fn load_role_bundle_deduplicates_shared_boundary_and_handles_missing_or_corrupt_records()
-> Result<()> {
    let (counting, store) = setup_store();
    let root = ActorAuthority::root();

    for ns in ["root", "alpha", "beta"] {
        store.upsert_namespace(
            &root,
            UpsertNamespaceInput {
                namespace: ns.to_owned(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
    }

    // Missing role returns Ok(None) with 1 GetItem and 0 BatchGets.
    counting.reset_read_counts();
    assert!(store.load_role_bundle("alpha", "does-not-exist")?.is_none());
    assert_eq!(counting.get_calls(), 1);
    assert_eq!(counting.batch_get_calls(), 0);

    // Role with zero attached policies and no boundary skips the policy batch entirely.
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "alpha".to_owned(),
            name: "empty-role".to_owned(),
            description: None,
            trust_policy_json: trust_policy(),
            inline_policy_json: None,
            attached_policies: Vec::new(),
            permission_boundary: None,
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;
    counting.reset_read_counts();
    let empty_bundle = store.load_role_bundle("alpha", "empty-role")?.unwrap();
    assert!(empty_bundle.attached_policies.is_empty());
    assert!(empty_bundle.permission_boundary.is_none());
    assert_eq!(empty_bundle.namespace_boundaries.len(), 1);
    assert_eq!(counting.get_calls(), 1);
    assert_eq!(counting.batch_get_calls(), 1);
    assert_eq!(counting.batch_get_key_counts(), vec![1]);

    // Permission boundary referencing the same policy as an attached policy is fetched once.
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "alpha".to_owned(),
            name: "shared-pb".to_owned(),
            description: None,
            policy_json: allow_policy(s3::GET_OBJECT, "arn:gamja:s3:::*"),
        },
    )?;
    store.upsert_policy(
        &root,
        UpsertPolicyInput {
            namespace: "beta".to_owned(),
            name: "deleted-later".to_owned(),
            description: None,
            policy_json: allow_policy(s3::LIST_BUCKET, "arn:gamja:s3:::*"),
        },
    )?;
    store.upsert_role(
        &root,
        UpsertRoleInput {
            namespace: "alpha".to_owned(),
            name: "overlap-role".to_owned(),
            description: None,
            trust_policy_json: trust_policy(),
            inline_policy_json: None,
            attached_policies: vec![
                "beta/deleted-later".to_owned(),
                "alpha/shared-pb".to_owned(),
            ],
            permission_boundary: Some("alpha/shared-pb".to_owned()),
            max_session_secs: 3600,
            allow_console_admin: false,
            enabled: true,
        },
    )?;

    counting.reset_read_counts();
    let overlap = store.load_role_bundle("alpha", "overlap-role")?.unwrap();
    assert_eq!(overlap.attached_policies.len(), 2);
    assert_eq!(
        overlap.permission_boundary.as_ref().unwrap().name,
        "shared-pb"
    );
    // 2 unique policy keys (beta/deleted-later + alpha/shared-pb deduplicated), 2 namespaces.
    assert_eq!(counting.batch_get_key_counts(), vec![2, 2]);

    // Deleting an attached policy omits it and its namespace without failing the bundle load.
    store.delete_policy(&root, "beta", "deleted-later")?;
    counting.reset_read_counts();
    let after_delete = store.load_role_bundle("alpha", "overlap-role")?.unwrap();
    assert_eq!(after_delete.attached_policies.len(), 1);
    assert_eq!(after_delete.attached_policies[0].name, "shared-pb");
    assert!(after_delete.namespace_boundaries.contains_key("alpha"));
    assert!(!after_delete.namespace_boundaries.contains_key("beta"));
    assert_eq!(counting.batch_get_key_counts(), vec![2, 1]);

    // Corrupt JSON in a referenced policy fails closed with Error::Corruption.
    store
        .authz
        .save(&policy_key("alpha", "shared-pb"), b"{not-json")?;
    assert!(matches!(
        store.load_role_bundle("alpha", "overlap-role"),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn two_warm_gateways_bind_event_owner_to_the_admitted_policy_revision() -> Result<()> {
    use contracts::s3_events::S3EventOwner;
    let (table, writer) = setup_store();
    let gateway = || -> Result<Authorizer> {
        Ok(Authorizer::new(
            Arc::new(AuthzStore::new(table.into_client(), Default::default())?),
            Arc::new(QuarantineSet::new()),
            Arc::new(DenialEmitter::new(Duration::from_secs(60), None)),
            120_000,
            1 << 20,
        ))
    };
    let gateways = [gateway()?, gateway()?];
    let access_key = "AKIAEXAMPLESNAPSHOT";
    let principal = Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::StaticKey,
        arn: format!("arn:gamja:iam::root:static/{access_key}"),
        namespace: "root".into(),
        userid: access_key.into(),
        role_name: None,
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
        aud: vec![],
        tags: Default::default(),
        transitive_tag_keys: vec![],
        claims: Default::default(),
        auth_method: AuthMethod::StaticKey,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: Some(access_key.into()),
        service_account_id: None,
        peer_node_id: None,
    })?;

    let bucket = "snapshot-bucket";
    let resource = "arn:gamja:s3:::snapshot-bucket/item";
    let root = ActorAuthority::root();
    let policy = |effect: &str| {
        format!(
            r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"{effect}","Principal":"*","Action":"{}","Resource":"{resource}"}}]}}"#,
            s3::PUT_OBJECT
        )
    };
    let first = writer
        .record_bucket_owner(bucket, "root", "7:1")?
        .active_instance(bucket)?;
    writer.write_bucket_policy(&root, bucket, first, None, Some(policy("Allow")))?;
    let mut req = AuthzRequest::new(s3::PUT_OBJECT, resource);
    req.bucket_instance = Some(first);
    let authorize = |gw: &Authorizer, request: &AuthzRequest<'_>| {
        gw.authorize_s3_publication(&principal, request)
    };
    let expected = |ns: &str, i: contracts::containers::BucketInstance| S3EventOwner::Verified {
        namespace: ns.into(),
        bucket_generation: format!("{}:{}", i.id(), i.owner_generation),
    };
    let observe = |gw: &Authorizer| -> Result<()> {
        let (p, r) = writer.epoch_pair()?;
        gw.store().local_epochs_handle().observe_pair(p, r);
        Ok(())
    };
    for gw in &gateways {
        observe(gw)?;
        table.reset_read_counts();
        let (decision, owner) = authorize(gw, &req)?;
        assert!(decision.is_allow(), "{decision:?}");
        assert_eq!(owner, expected("root", first));
        assert_eq!(table.batch_get_key_counts(), [2]);
        assert_eq!(table.last_batch_get_consistent(), Some(true));
    }
    table.reset_read_counts();
    for gw in &gateways {
        let (decision, owner) = authorize(gw, &req)?;
        assert!(decision.is_allow());
        assert_eq!(owner, expected("root", first));
    }
    assert_eq!(table.read_calls(), 0);
    // A cold credential must not populate the cache with a different
    // revision under a warm grant, even for the same bucket instance.
    let key = crate::authz::store::resource_s3_key(bucket);
    let mut row = writer.resource_policy_for(bucket, Some(first))?.unwrap();
    let original = encode_json(&row)?;
    row.revision += 1;
    writer.resources.save(&key, &encode_json(&row)?)?;
    let unrelated = allow_policy(s3::GET_OBJECT, resource);
    let mut racing = AuthzRequest::new(s3::PUT_OBJECT, resource).with_inline_policy(&unrelated);
    racing.bucket_instance = Some(first);
    assert!(matches!(
        authorize(&gateways[0], &racing),
        Err(Error::Unauthorized)
    ));
    writer.resources.save(&key, &original)?;

    let publish = |effect: &str| -> Result<()> {
        let write = || writer.write_bucket_policy(&root, bucket, first, None, Some(policy(effect)));
        let before = writer.epoch_pair()?;
        for gw in &gateways {
            assert!(matches!(write(), Err(Error::ResourceExhausted(_))));
            assert_eq!(writer.epoch_pair()?, before);
            gw.store().sync_publications()?;
        }
        write()?;
        Ok(())
    };
    publish("Deny")?;
    // Neither gateway has observed the new epoch. Retiring the outgoing
    // grant alone must already make its cached allow unreachable.
    for gw in &gateways {
        let (decision, owner) = authorize(gw, &req)?;
        assert!(!decision.is_allow());
        assert_eq!(owner, S3EventOwner::Unverified);
    }
    publish("Allow")?;
    for gw in &gateways {
        let (decision, owner) = authorize(gw, &req)?;
        assert!(decision.is_allow());
        assert_eq!(owner, expected("root", first));
    }
    // Commit a recreation after the read fence, before evaluating a cold
    // credential. A post-decision owner lookup would label the old grant
    // with team-b or lose its verified source.
    let replacement = AuthzStore::new(table.into_client(), Default::default())?;
    *table.after_snapshot.lock() = Some(Box::new(move || {
        let (generation, attempt) = replacement
            .mark_bucket_owner_deleting(bucket, &first.id(), None)
            .unwrap()
            .unwrap();
        replacement
            .finalize_delete_bucket_owner(bucket, &first.id(), generation, attempt)
            .unwrap();
        replacement
            .record_bucket_owner(bucket, "team-b", "7:2")
            .unwrap();
    }));
    let (decision, owner) = authorize(&gateways[0], &racing)?;
    assert!(decision.is_allow());
    assert_eq!(owner, expected("root", first));
    let second = writer
        .get_bucket_owner(bucket)?
        .unwrap()
        .active_instance(bucket)?;
    assert_ne!(first, second);
    req.bucket_instance = Some(second);
    // No epoch observation between recreation and the first access.
    for gw in &gateways {
        let (decision, owner) = authorize(gw, &req)?;
        assert!(!decision.is_allow());
        assert_eq!(owner, S3EventOwner::Unverified);
    }
    let inline = allow_policy(s3::PUT_OBJECT, resource);
    let req = req.with_inline_policy(&inline);
    for gw in &gateways {
        let (decision, owner) = authorize(gw, &req)?;
        assert!(decision.is_allow());
        assert_eq!(owner, expected("team-b", second));
    }
    assert!(writer.publication_snapshot(bucket, Some(first)).is_err());
    let all = allow_policy(s3::PUT_OBJECT, "arn:gamja:s3:::*");
    let mut missing = AuthzRequest::new(s3::PUT_OBJECT, "arn:gamja:s3:::missing-bucket/item")
        .with_inline_policy(&all);
    missing.bucket_instance = Some(first);
    let (decision, owner) = authorize(&gateways[0], &missing)?;
    assert!(decision.is_allow());
    assert_eq!(owner, S3EventOwner::Unverified);
    Ok(())
}

#[test]
fn primary_namespace_pages_decode_without_point_reads() -> Result<()> {
    let (counting, store) = setup_store();
    for ns in ["c", "a", "b"] {
        let raw = format!(r#"{{"namespace":"{ns}","created_at":1,"updated_at":2}}"#);
        store.authz.save(&ns_key(ns), raw.as_bytes())?;
    }
    let page = store.list_namespaces(None, 2)?;
    assert_eq!(
        page.items
            .iter()
            .map(|r| r.namespace.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    assert_eq!(page.next_cursor.as_deref(), Some("b"));
    let last = store.list_namespaces(page.next_cursor.as_deref(), 1)?;
    assert_eq!(last.items.len(), 1);
    assert_eq!(last.items[0].namespace, "c");
    assert!(last.next_cursor.is_none());
    assert_eq!(counting.read_calls(), 0);
    assert_eq!(counting.list_calls(), 2);

    for invalid in [
        b"{}".to_vec(),
        vec![b' '; crate::authz::types::MAX_AUTHZ_RECORD_BYTES + 1],
    ] {
        store.authz.save(&ns_key("d"), &invalid)?;
        assert!(matches!(
            store.list_namespaces(Some("c"), 1),
            Err(Error::Corruption(_))
        ));
    }
    assert_eq!(counting.read_calls(), 0);
    Ok(())
}
