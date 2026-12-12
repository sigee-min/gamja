use super::*;
use crate::manifest::{self, Orphan};
use contracts::slab::SlabPort;

const KEY: &[u8] = b"\x82tbl/registry/manifest-task";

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

#[test]
fn interrupted_manifest_delete_survives_four_shard_promotion() -> model::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path();
    let backing =
        pool::Pool::create_image(path.join("fabric.img"), 64 << 20, volume::Limits::default())?;
    let fabric = backing.blob().fabric().unwrap().clone();
    let open = |n| Node::with_fabric(path, n, Some(fabric.clone()));
    let mut objects = Vec::new();
    let order = {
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
            let mut state = test_state();
            state.objects = shard.user_objects();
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
            // Mirror the committed platform row through the same replicated
            // KV fixture as the repository marker promotion test.
            let bytes = serde_json::to_vec(&(key, &rows[0].1)).unwrap();
            let ops = encode_tkv1_ops([KvBatchOp::Put(KEY, &bytes)], 4096)?;
            assert!(shard.runtime().commit_kv_ops(i as u64, &ops)?);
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
            objects.push(rec.key);
        }
        assert!(fabric.cas_index().live_bytes() > 0);
        let (_, order) = coord.planned_step_down(AuthorityTerm(1), Duration::from_secs(5))?;
        primary.stop(workers)?;
        for shard in follower.router.shards().iter() {
            let rt = shard.runtime();
            while !rt.pending_status()?.is_empty() {
                rt.checkpoint(rt.checkpoint_batch_limit())?;
            }
        }
        coord.shutdown();
        order
    };
    let promoted = open(2)?;
    assert_eq!(
        promoted.applier.promote_to_term(AuthorityTerm(2), order)?,
        order
    );
    let workers = promoted.start();
    for (i, shard) in promoted.router.shards().iter().enumerate() {
        let mut state = test_state();
        state.objects = shard.user_objects();
        let bytes = shard.snapshot()?.get(KEY)?.unwrap();
        let (key, task): (String, Orphan) = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(task.key, objects[i]);
        storage::put_manifest_gc(&state, &key, &storage::encoded(&task).unwrap(), None).unwrap();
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
        let ops = encode_tkv1_ops([KvBatchOp::Delete(KEY)], 4096)?;
        assert!(shard.runtime().commit_kv_ops(i as u64, &ops)?);
    }
    promoted.stop(workers)?;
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
    for shard in restarted.router.shards().iter() {
        let snap = shard.snapshot()?;
        assert!(snap.get(KEY)?.is_none());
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
    for id in fabric.directory().list_slab_ids(None, usize::MAX) {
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
