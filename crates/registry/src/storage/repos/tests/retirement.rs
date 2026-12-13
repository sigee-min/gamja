use super::*;
use crate::manifest::{self, Orphan};
use contracts::slab::SlabPort;

fn registry(shard: &pool::MicroStoreShard) -> model::Result<State> {
    let (store, bridge) = shard.engine_composition_store();
    let engine = table::engine::TableEngine::with_bridge(
        store,
        bridge,
        shard.pool().blob().fabric().unwrap().clone(),
        shard.branch_frame_format.clone(),
    );
    let client = contracts::table::PlatformTableClient::from_unified(Arc::new(engine));
    let mut state = test_state();
    state.tables = storage::RegistryTables::ensure(client)?;
    state.objects = shard.user_objects();
    Ok(state)
}

fn push(state: &State, name: &str, bytes: &[u8]) -> manifest::Record {
    manifest::commit_manifest(state, name, wire::sha(bytes), bytes, None)
        .map_err(manifest::CommitError::into_wire)
        .unwrap()
}

fn payload(i: usize) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json",
        "manifests":[],"extra":"abcdefgh".repeat(12288),"sequence":i,
    }))
    .unwrap()
}

fn stage_interrupted_upload(state: &State, shard: usize) -> String {
    let name = "test/staging";
    let old = shard.is_multiple_of(2).then(|| legacy(state, name));
    let start = std::sync::Barrier::new(3);
    let upload = std::thread::scope(|scope| {
        let explicit = scope.spawn(|| {
            start.wait();
            create_repo(state, name, ImageTagMutability::Mutable)
        });
        let implicit = scope.spawn(|| {
            start.wait();
            upload::create(state, name, "writer").unwrap()
        });
        start.wait();
        let marker = match old {
            Some(item) => resolve(state, item).unwrap().unwrap().0,
            None => ensure_repo(state, name).unwrap(),
        };
        match explicit.join().unwrap() {
            Ok(created) => assert_eq!(created, marker),
            Err(RepoError::AlreadyExists) => {}
            result => panic!("unexpected create result {result:?}"),
        }
        if shard.is_multiple_of(2) {
            assert_eq!(marker.created_at_secs, 42);
        }
        let upload = implicit.join().unwrap();
        assert_eq!(upload.binding.incarnation, marker.incarnation);
        upload
    });
    let id = &upload.binding.id;
    let nonce = wire::id().unwrap();
    let intent = Intent {
        binding: upload.binding.clone(),
        key: format!("upload-data/{id}/{nonce}"),
        claimed: false,
        bytes: 0,
    };
    let entry = format!("intent/{:020}/{id}/{nonce}", upload.expires);
    storage::put_intent(state, &entry, &intent, upload.expires).unwrap();
    if shard >= 2 {
        state
            .objects
            .put_object_bytes(
                state.config.dataset,
                &intent.key,
                b"private",
                model::ObjectCondition::Missing,
                &[],
            )
            .unwrap();
    }
    wire::sha(&serde_json::to_vec(&(&upload, entry, intent)).unwrap())
}

fn check_interrupted_upload(state: &Arc<State>, shard: usize, proof: &str) {
    let entries = storage::cleanup_page(state, storage::CleanupQueue::Intent, 2).unwrap();
    let [entry] = entries.as_slice() else {
        panic!("missing or duplicate intent")
    };
    let (intent, _) = storage::load_upload_kv::<Intent>(state, entry)
        .unwrap()
        .unwrap();
    let key = upload::key(&intent.binding.id);
    let (upload, _) = storage::load_upload_kv::<Upload>(state, &key)
        .unwrap()
        .unwrap();
    assert_eq!(
        wire::sha(&serde_json::to_vec(&(&upload, entry, &intent)).unwrap()),
        proof
    );
    // No independent table TTL may race the registry's own expiry pass.
    let expiry = format!("expiry/{:020}/{}", upload.expires, upload.binding.id);
    for address in [entry, &key, &expiry] {
        let (kind, item) = address.split_once('/').unwrap();
        let row = state
            .tables
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: state.tables.uploads().unwrap(),
                key: TableKey {
                    pk: KeyScalar::String(kind.into()),
                    sk: Some(KeyScalar::String(item.into())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .unwrap()
            .item
            .unwrap();
        assert!(!row.contains_key("ttl_secs"));
    }
    assert_eq!(upload.binding, intent.binding);
    upload.binding.active(state).unwrap();
    let ds = state.config.dataset;
    if shard >= 2 {
        assert_eq!(state.objects.head_object(ds, &intent.key).unwrap().size, 7);
    } else {
        assert!(matches!(
            state.objects.head_object(ds, &intent.key),
            Err(model::Error::NotFound)
        ));
    }
    assert!(
        state
            .objects
            .list_objects(ds, &wire::repo_key(&upload.binding.repo), None, 10)
            .unwrap()
            .objects
            .is_empty()
    );
    upload::cleanup(state, 8).unwrap();
    assert!(
        storage::load_upload_kv::<Intent>(state, entry)
            .unwrap()
            .is_none()
    );
    assert!(
        storage::load_upload_kv::<Upload>(state, &key)
            .unwrap()
            .is_none()
    );
    assert!(
        storage::cleanup_page(state, storage::CleanupQueue::Expiry, 2)
            .unwrap()
            .is_empty()
    );
    assert_eq!(storage::counters(state).unwrap().uploads, 0);
    assert!(matches!(
        state.objects.head_object(ds, &intent.key),
        Err(model::Error::NotFound)
    ));
    delete_repo(
        state,
        &upload.binding.repo,
        false,
        Some(&upload.binding.incarnation),
        None,
    )
    .unwrap();
}

#[test]
fn interrupted_manifest_delete_survives_four_shard_promotion() -> model::Result<()> {
    const ROOT: &str = "REGISTRY_RETIREMENT_CRASH_ROOT";
    const EXIT: i32 = 73;
    if let Some(root) = std::env::var_os(ROOT) {
        let path = Path::new(&root);
        let backing =
            pool::Pool::create_image(path.join("fabric.img"), 64 << 20, volume::Limits::default())?;
        let fabric = backing.blob().fabric().unwrap().clone();
        let open = |n| Node::with_fabric(path, n, Some(fabric.clone()));
        let mut evidence = Vec::new();
        let primary = open(1)?;
        let follower = open(2)?;
        let coord = QuorumCoordinator::new(
            QuorumConfig::new(GROUP, ReplicaId([1; 16]), AuthorityTerm(1)),
            vec![QuorumPeer {
                replica: ReplicaId([2; 16]),
                node: "secondary".into(),
                client: follower.applier.clone(),
            }],
            primary.state.clone(),
            primary.applier.replicated_log().clone(),
        )?;
        primary.applier.attach_coordinator(&coord);
        primary.router.attach_quorum_all(&coord)?;
        follower.router.set_all_follower_mode();
        let workers = primary.start();
        for (i, shard) in primary.router.shards().iter().enumerate() {
            let mut state = registry(shard)?;
            state.config.upload_ttl = Duration::ZERO;
            let staged = stage_interrupted_upload(&state, i);
            let repo = ensure_repo(&state, "test/app").unwrap();
            let rec = push(&state, &repo.name, &payload(i));
            let (_, rev) = storage::load_manifest(&state, &repo.name, &rec.digest)
                .unwrap()
                .unwrap();
            let marker_rev = active_repo(&state, &repo.name, &repo.incarnation).unwrap();
            let (key, _) =
                storage::delete_manifest_tx(&state, (&repo, marker_rev), &rec, rev).unwrap();
            assert!(
                storage::load_manifest(&state, &repo.name, &rec.digest)
                    .unwrap()
                    .is_none()
            );
            let rows = storage::list_manifest_gc::<Orphan>(&state, 2, None).unwrap();
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].0, key);
            if i % 2 == 1 {
                state.objects.delete_object(
                    state.config.dataset,
                    &rec.key,
                    model::ObjectCondition::Any,
                )?;
            }
            assert_eq!(
                state
                    .objects
                    .head_object(state.config.dataset, &rec.key)
                    .is_ok(),
                i % 2 == 0
            );
            // Stop immediately after the conditional put. No gateway or
            // caller retains the generated operation ID across promotion.
            let pending = ensure_repo(&state, "test/pending").unwrap();
            if i % 2 == 0 {
                push(&state, &pending.name, &payload(i + 4));
            }
            let rev = active_repo(&state, &pending.name, &pending.incarnation).unwrap();
            deletion::fence(&state, pending, rev, false, None).unwrap();
            evidence.push((
                staged,
                wire::sha(
                    &serde_json::to_vec(&(&repo, &rows[0].0, &rows[0].1, rows[0].2.0)).unwrap(),
                ),
            ));
        }
        assert!(fabric.cas_index().live_bytes() > 0);
        let (_, order) = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
        primary.stop(workers)?;
        assert!(
            follower.router.shards().iter().all(|s| !s
                .runtime()
                .pending_status()
                .unwrap()
                .is_empty())
        );
        // Only assertion hashes and the quorum order leave this process.
        // Exit without checkpointing or running follower destructors.
        println!(
            "proof={}",
            serde_json::to_string(&(order, evidence)).unwrap()
        );
        std::process::exit(EXIT);
    }
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    const TEST: &str = "storage::repos::tests::retirement::interrupted_manifest_delete_survives_four_shard_promotion";
    let child = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", TEST, "--nocapture"])
        .env(ROOT, path)
        .env("TMPDIR", path)
        .output()?;
    assert_eq!(
        child.status.code(),
        Some(EXIT),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    let stdout = String::from_utf8(child.stdout).unwrap();
    let proof = stdout
        .split_once("proof=")
        .unwrap()
        .1
        .lines()
        .next()
        .unwrap();
    let (order, evidence): (u64, Vec<(String, String)>) = serde_json::from_str(proof).unwrap();
    let backing = pool::Pool::open(&[path.join("fabric.img")], volume::Limits::default())?;
    let fabric = backing.blob().fabric().unwrap().clone();
    assert!(fabric.cas_index().live_bytes() > 0);
    let open = |n| Node::with_fabric(path, n, Some(fabric.clone()));
    let initial_slabs = fabric.directory().list_slab_ids(None, usize::MAX);
    let mut objects = Vec::new();
    let promoted = open(2)?;
    assert_eq!(
        promoted.applier.promote_to_term(AuthorityTerm(2), order)?,
        order
    );
    let peer = open(1)?;
    peer.router.set_all_follower_mode();
    let coord = promoted.applier.assume_leadership(
        QuorumConfig::new(GROUP, ReplicaId([2; 16]), AuthorityTerm(2)),
        vec![QuorumPeer {
            replica: ReplicaId([1; 16]),
            node: "old-primary".into(),
            client: peer.applier.clone(),
        }],
    )?;
    promoted.router.attach_quorum_all(&coord)?;
    let workers = promoted.start();
    for (i, shard) in promoted.router.shards().iter().enumerate() {
        let state = Arc::new(registry(shard)?);
        check_interrupted_upload(&state, i, &evidence[i].0);
        let (repo, _) = load_repo(&state, "test/app").unwrap().unwrap();
        let digest = wire::sha(&payload(i));
        assert!(
            storage::load_manifest(&state, &repo.name, &digest)
                .unwrap()
                .is_none()
        );
        let rows = storage::list_manifest_gc::<Orphan>(&state, 2, None).unwrap();
        assert_eq!(rows.len(), 1);
        let (entry, task, task_rev) = &rows[0];
        assert_eq!(
            wire::sha(&serde_json::to_vec(&(&repo, entry, task, task_rev.0)).unwrap()),
            evidence[i].1
        );
        assert_eq!(task.digest, digest);
        objects.push(task.key.clone());
        // The promoted object service can still expose a key deleted
        // locally before step-down. Pending work must converge either way.
        if i % 2 == 0 {
            state.objects.head_object(state.config.dataset, &task.key)?;
        }
        manifest::cleanup(&state, 1).unwrap_or_else(|e| panic!("shard {i} {e:?}"));
        assert!(
            storage::list_manifest_gc::<Orphan>(&state, 2, None)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            state.objects.head_object(state.config.dataset, &task.key),
            Err(model::Error::NotFound)
        ));
        delete_repo(&state, &repo.name, false, Some(&repo.incarnation), None).unwrap();
        assert!(load_repo(&state, "test/pending").is_err());
        recover_deletes(&state, 16).unwrap();
        let recovered = load_repo(&state, "test/pending").unwrap();
        if i % 2 == 0 {
            let (pending, _) = recovered.unwrap();
            let bytes = payload(i + 4);
            let live = manifest::by_digest(&state, &pending.name, &wire::sha(&bytes)).unwrap();
            assert_eq!(manifest::read_bytes(&state, &live).unwrap(), bytes);
            delete_repo(
                &state,
                &pending.name,
                true,
                Some(&pending.incarnation),
                None,
            )
            .unwrap();
        } else {
            assert!(recovered.is_none());
        }
    }
    coord.planned_step_down(AuthorityTerm(2), Duration::from_secs(5))?;
    promoted.stop(workers)?;
    coord.shutdown();
    drop((coord, peer));
    for shard in promoted.router.shards().iter() {
        let rt = shard.runtime();
        while !rt.pending_status()?.is_empty() {
            rt.checkpoint(rt.checkpoint_batch_limit())?;
        }
        pool::gc::OnlineGcEngine::for_pool(shard.pool(), Default::default())?
            .run_once(Default::default())?;
    }
    fabric.seal_active_slab()?;
    fabric.compact()?;
    drop(promoted);
    let restarted = open(2)?;
    for (i, shard) in restarted.router.shards().iter().enumerate() {
        let snap = shard.snapshot()?;
        let state = registry(shard)?;
        assert!(matches!(
            state.objects.head_object(state.config.dataset, &objects[i]),
            Err(model::Error::NotFound)
        ));
        for tid in [
            state.tables.repos()?,
            state.tables.manifests()?,
            state.tables.tags()?,
            state.tables.gc()?,
        ] {
            for prefix in [
                table::keys::row_prefix(tid)?,
                table::keys::gsi_table_prefix(tid)?,
            ] {
                assert_eq!(
                    snap.scan_prefix_iter(&prefix, volume::tree::MAX_SCAN)
                        .count(),
                    0
                );
            }
        }
        for prefix in [b"\x80pool/blob/v1/m", b"\x80pool/blob/v1/n"] {
            assert_eq!(
                snap.scan_prefix_iter(prefix, volume::tree::MAX_SCAN)
                    .count(),
                0
            );
        }
    }
    let cas = fabric.cas_index();
    assert_eq!(cas.live_bytes(), 0);
    for id in initial_slabs
        .into_iter()
        .chain(fabric.directory().list_slab_ids(None, usize::MAX))
    {
        assert_eq!(cas.slab_live_extents(id).unwrap_or_default(), 0);
    }
    Ok(())
}

#[test]
fn competing_workers_cannot_reclaim_a_same_digest_repush() {
    let mut state = test_state();
    state.objects = Arc::new(contracts::test_support::MemObjects::new());
    let name = "repush/test";
    let bytes = payload(7);
    let old = push(&state, name, &bytes);
    let (repo, marker_rev) = load_repo(&state, name).unwrap().unwrap();
    let (_, rev) = storage::load_manifest(&state, name, &old.digest)
        .unwrap()
        .unwrap();
    let (entry, task_rev) =
        storage::delete_manifest_tx(&state, (&repo, marker_rev), &old, rev).unwrap();
    let new = push(&state, name, &bytes);
    assert_ne!(new.key, old.key);
    assert!(
        storage::put_manifest_bundle(
            &state,
            &repo,
            Some("stale"),
            &old,
            storage::Publication::Existing(rev)
        )
        .is_err()
    );
    let worker =
        || manifest::reclaim(&state, &entry, Orphan::deletion(name, &old), task_rev).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(worker);
        worker();
    });
    assert!(
        storage::list_manifest_gc::<Orphan>(&state, 1, None)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        state.objects.head_object(state.config.dataset, &old.key),
        Err(model::Error::NotFound)
    ));
    assert_eq!(manifest::read_bytes(&state, &new).unwrap(), bytes);
    manifest::remove(&state, name, &new.digest, None).unwrap();
    assert!(
        storage::list_manifest_gc::<Orphan>(&state, 1, None)
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        state.objects.head_object(state.config.dataset, &new.key),
        Err(model::Error::NotFound)
    ));
}

fn gateways() -> (State, State) {
    let mut a = test_state();
    a.objects = Arc::new(contracts::test_support::MemObjects::new());
    let mut b = test_state();
    b.objects = a.objects.clone();
    b.tables = a.tables.clone();
    (a, b)
}

#[test]
fn empty_delete_excludes_publication_until_marker_removal() {
    let (a, b) = gateways();
    let repo = "race/empty";
    ensure_repo(&a, repo).unwrap();
    *a.tables.before_delete.lock() = Some(Box::new(move || {
        assert!(manifest::commit_manifest(&b, repo, "latest".into(), &payload(1), None).is_err());
    }));
    delete_repo(&a, repo, false, None, None).unwrap();
    let rec = push(&a, repo, &payload(2));
    assert!(matches!(
        delete_repo(&a, repo, false, None, None),
        Err(RepoError::NotEmpty)
    ));
    assert!(repo_exists(&a, repo).unwrap());
    assert_eq!(manifest::read_bytes(&a, &rec).unwrap(), payload(2));
}

#[test]
fn force_delete_during_stage_keeps_evidence_for_delayed_put() {
    let (mut a, b) = gateways();
    a.config.upload_ttl = Duration::ZERO;
    let repo = "race/stage";
    *a.tables.before_stage.lock() = Some(Box::new(move || {
        delete_repo(&b, repo, true, None, None).unwrap();
        manifest::cleanup(&b, 16).unwrap();
        assert_eq!(
            storage::list_manifest_gc::<Orphan>(&b, 2, None)
                .unwrap()
                .len(),
            1
        );
    }));
    assert!(manifest::commit_manifest(&a, repo, "latest".into(), &payload(3), None).is_err());
    let rows = storage::list_manifest_gc::<Orphan>(&a, 2, None).unwrap();
    assert_eq!(rows.len(), 1);
    let key = &rows[0].1.key;
    a.objects.head_object(a.config.dataset, key).unwrap();
    manifest::cleanup(&a, 16).unwrap();
    assert!(matches!(
        a.objects.head_object(a.config.dataset, key),
        Err(model::Error::NotFound)
    ));
    assert!(
        storage::list_manifest_gc::<Orphan>(&a, 2, None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn mismatched_staging_addresses_cannot_move_ownership() {
    let state = test_state();
    let name = "group/sub/one";
    let mut value = upload::create(&state, name, "writer").unwrap();
    let sibling = upload::create(&state, "group/sub/one-more", "writer").unwrap();
    let id = &value.binding.id;
    let other = &sibling.binding.id;
    let (_, rev) = upload::get(&state, name, id, "writer").unwrap();
    let nonce = wire::id().unwrap();
    let intent = Intent {
        binding: value.binding.clone(),
        key: format!("upload-data/{id}/{nonce}"),
        claimed: false,
        bytes: 1,
    };
    let entry = format!("intent/{:020}/{id}/{nonce}", value.expires);
    let wrong = format!("intent/{:020}/{other}/{nonce}", value.expires);
    assert!(storage::put_intent(&state, &wrong, &intent, value.expires).is_err());
    let ir = storage::put_intent(&state, &entry, &intent, value.expires).unwrap();
    let part = upload::Part {
        binding: value.binding.clone(),
        key: intent.key.clone(),
        bytes: 1,
        object_version: "01".repeat(32),
        sha256: wire::sha(b"x"),
    };
    value.parts = 1;
    value.bytes = 1;
    let commit = |pk: &str| {
        storage::commit_append_part(
            &state,
            &storage::AppendPartCommit {
                upload_k: &upload::key(id),
                upload_rev: rev,
                next: &value,
                part_k: pk,
                part: &part,
                intent_k: &entry,
                intent_rev: ir,
            },
        )
    };
    for pk in [upload::part_key(other, 0), upload::part_key(id, 1)] {
        assert!(commit(&pk).is_err());
        assert!(
            storage::load_upload_kv::<upload::Part>(&state, &pk)
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(upload::get(&state, name, id, "writer").unwrap().1, rev);
    assert_eq!(
        storage::load_upload_kv::<Intent>(&state, &entry)
            .unwrap()
            .unwrap()
            .1,
        ir
    );
    assert!(upload::get(&state, &sibling.binding.repo, other, "writer").is_ok());
}
