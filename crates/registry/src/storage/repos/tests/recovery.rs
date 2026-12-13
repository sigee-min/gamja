use super::*;
use crate::console::tests::{CountingTables, seed_manifest_record, seed_tag_record};

fn restart(state: State) -> State {
    let mut restarted = test_state();
    restarted.tables = storage::RegistryTables::ensure(state.tables.client.clone()).unwrap();
    restarted
}

#[test]
fn failed_rollback_retries_only_the_matching_non_force_operation() {
    let tables = Arc::new(CountingTables::default());
    let mut state = test_state();
    state.tables = storage::RegistryTables::ensure(tables.client()).unwrap();
    let name = "garden/occupied";
    let original = create_repo(&state, name, ImageTagMutability::Immutable).unwrap();
    let digest = wire::sha(b"live");
    seed_manifest_record(&tables, name, &digest, "live");
    let op = wire::id().unwrap();
    let id = Some(original.incarnation.as_str());
    *tables.fail_write_after.lock() = Some(1);
    assert!(matches!(
        delete_repo(&state, name, false, id, Some(&op)),
        Err(RepoError::Storage(_))
    ));
    let state = restart(state);
    let snapshot = lifecycle::read_marker(&state, name).unwrap().unwrap();
    assert!(load_repo(&state, name).is_err());
    assert!(delete_repo(&state, name, true, id, Some(&op)).is_err());
    assert!(delete_repo(&state, name, false, id, Some(&wire::id().unwrap())).is_err());
    assert!(delete_repo(&state, name, false, id, None).is_err());
    assert!(delete_repo(&state, name, false, Some(&wire::id().unwrap()), Some(&op)).is_err());
    assert_eq!(
        lifecycle::read_marker(&state, name).unwrap().unwrap(),
        snapshot
    );
    assert!(matches!(
        delete_repo(&state, name, false, id, Some(&op)),
        Err(RepoError::NotEmpty)
    ));
    assert_eq!(ensure_repo(&state, name).unwrap(), original);
    assert!(
        storage::load_manifest(&state, name, &digest)
            .unwrap()
            .is_some()
    );
    // A second attempt with the same caller ID must not accept stale rollback.
    let (old, rev) = resolve(&state, snapshot).unwrap().unwrap();
    let (active, active_rev) = load_repo(&state, name).unwrap().unwrap();
    let (_, next) = deletion::fence(&state, active, active_rev, false, Some(&op)).unwrap();
    assert_ne!(rev, next);
    assert!(matches!(
        deletion::finish_delete(&state, old, rev),
        Err(RepoError::Storage(_))
    ));
    assert!(load_repo(&state, name).is_err());
    recover_deletes(&state, 16).unwrap();
    assert_eq!(ensure_repo(&state, name).unwrap(), original);
}

#[test]
fn failed_final_delete_can_resume_without_a_client_id_and_never_crosses_recreation() {
    let tables = Arc::new(CountingTables::default());
    let mut state = test_state();
    state.tables = storage::RegistryTables::ensure(tables.client()).unwrap();
    let name = "garden/empty";
    let original = ensure_repo(&state, name).unwrap();
    *tables.fail_write_after.lock() = Some(1);
    assert!(matches!(
        delete_repo(&state, name, false, None, None),
        Err(RepoError::Storage(_))
    ));
    let state = restart(state);
    let snapshot = lifecycle::read_marker(&state, name).unwrap().unwrap();
    let (old, rev) = resolve(&state, snapshot).unwrap().unwrap();
    assert!(load_repo(&state, name).is_err());
    let deleted = delete_repo(&state, name, false, None, None).unwrap();
    assert_eq!(deleted, old);
    assert!(lifecycle::read_marker(&state, name).unwrap().is_none());
    let replacement = ensure_repo(&state, name).unwrap();
    assert_ne!(original.incarnation, replacement.incarnation);
    assert!(delete_repo(&state, name, false, Some(&original.incarnation), None).is_err());
    assert!(deletion::finish_delete(&state, old.clone(), rev).is_err());
    seed_manifest_record(&tables, name, &wire::sha(b"new"), "new");
    assert!(matches!(
        deletion::finish_delete(&state, old, rev),
        Err(RepoError::Storage(_))
    ));
    assert_eq!(ensure_repo(&state, name).unwrap(), replacement);
}

#[test]
fn maintenance_skips_ambiguous_legacy_markers_and_invalid_force_revisions_across_pages() {
    let state = test_state();
    let op = wire::id().unwrap();
    let previous = ensure_repo(&state, "ccc").unwrap();
    for name in ["aaa", "bbb", "ccc"] {
        let repo = ensure_repo(&state, name).unwrap();
        let rev = active_repo(&state, name, &repo.incarnation).unwrap();
        let (mut pending, _) =
            deletion::fence(&state, repo, rev, name != "ccc", Some(&op)).unwrap();
        if name == "bbb" {
            let mut item = repo_record_item(&pending).unwrap();
            item.insert("rev".into(), AttributeValue::B(vec![0; 32]));
            put(&state, item);
        }
        if name == "aaa" {
            pending.delete_operation = Some(DeleteOperation::Legacy(op.clone()));
            put(&state, repo_record_item(&pending).unwrap());
            for force in [false, true] {
                assert!(
                    delete_repo(&state, name, force, Some(&pending.incarnation), Some(&op))
                        .is_err()
                );
            }
        }
    }
    let state = restart(state);
    for _ in 0..3 {
        recover_deletes(&state, 1).unwrap();
    }
    assert!(load_repo(&state, "aaa").is_err());
    assert!(load_repo(&state, "bbb").is_err());
    assert!(lifecycle::read_marker(&state, "ccc").unwrap().is_none());
    let replacement = ensure_repo(&state, "ccc").unwrap();
    assert!(delete_repo(&state, "ccc", false, Some(&previous.incarnation), Some(&op)).is_err());
    assert_eq!(ensure_repo(&state, "ccc").unwrap(), replacement);
}

#[test]
fn matching_force_retry_after_restart_cannot_sweep_a_replacement() {
    let tables = Arc::new(CountingTables::default());
    let mut state = test_state();
    state.tables = storage::RegistryTables::ensure(tables.client()).unwrap();
    let name = "garden/retry";
    let repo = ensure_repo(&state, name).unwrap();
    let rev = active_repo(&state, name, &repo.incarnation).unwrap();
    let op = wire::id().unwrap();
    let digest = wire::sha(b"image");
    seed_manifest_record(&tables, name, &digest, "first");
    seed_tag_record(&tables, name, "latest", &digest, "first");
    let (pending, fence_rev) = deletion::fence(&state, repo, rev, true, Some(&op)).unwrap();
    let state = restart(state);
    let id = Some(pending.incarnation.as_str());
    assert!(load_repo(&state, name).is_err());
    assert!(delete_repo(&state, name, false, id, Some(&op)).is_err());
    assert!(delete_repo(&state, name, true, id, None).is_err());
    assert!(delete_repo(&state, name, true, id, Some(&wire::id().unwrap())).is_err());
    assert!(delete_repo(&state, name, true, Some(&wire::id().unwrap()), Some(&op)).is_err());
    assert!(deletion::finish_delete(&state, pending.clone(), rev).is_err());
    assert!(storage::load_tag(&state, name, "latest").unwrap().is_some());
    assert_eq!(
        delete_repo(&state, name, true, id, Some(&op)).unwrap(),
        pending
    );
    assert!(storage::load_tag(&state, name, "latest").unwrap().is_none());
    assert!(
        storage::load_manifest(&state, name, &digest)
            .unwrap()
            .is_none()
    );

    // A second gateway already holding the old fence resumes after recreation.
    let replacement = ensure_repo(&state, name).unwrap();
    assert_ne!(replacement.incarnation, pending.incarnation);
    seed_manifest_record(&tables, name, &digest, "second");
    seed_tag_record(&tables, name, "latest", &digest, "second");
    assert!(delete_repo(&state, name, true, id, Some(&op)).is_err());
    assert!(deletion::finish_delete(&state, pending, fence_rev).is_err());
    assert_eq!(
        storage::load_tag(&state, name, "latest")
            .unwrap()
            .unwrap()
            .0
            .incarnation,
        "second"
    );
    assert_eq!(
        storage::load_manifest(&state, name, &digest)
            .unwrap()
            .unwrap()
            .0
            .incarnation,
        "second"
    );
    assert_eq!(ensure_repo(&state, name).unwrap(), replacement);
}

#[test]
fn maintenance_resumes_generated_force_attempt_after_partial_cleanup() {
    let tables = Arc::new(CountingTables::default());
    let mut state = test_state();
    state.tables = storage::RegistryTables::ensure(tables.client()).unwrap();
    let name = "garden/partial";
    ensure_repo(&state, name).unwrap();
    for tag in ["first", "second"] {
        let digest = wire::sha(tag.as_bytes());
        seed_manifest_record(&tables, name, &digest, tag);
        seed_tag_record(&tables, name, tag, &digest, tag);
    }
    // The fence succeeds. Fail the first GC acknowledgement after the tag
    // batch and one manifest retirement transaction have committed.
    *tables.fail_write_after.lock() = Some(1);
    assert!(matches!(
        delete_repo(&state, name, true, None, None),
        Err(RepoError::Storage(_))
    ));
    let state = restart(state);
    assert!(load_repo(&state, name).is_err());
    assert!(
        storage::list_tags(&state, name, None, 10)
            .unwrap()
            .0
            .is_empty()
    );
    assert_eq!(
        storage::list_manifests(&state, name, None, 10)
            .unwrap()
            .0
            .len(),
        1
    );
    assert_eq!(
        storage::list_manifest_gc::<Orphan>(&state, 10, None)
            .unwrap()
            .len(),
        1
    );
    recover_deletes(&state, 1).unwrap();
    assert!(lifecycle::read_marker(&state, name).unwrap().is_none());
    assert!(
        storage::list_manifests(&state, name, None, 10)
            .unwrap()
            .0
            .is_empty()
    );
    assert!(
        storage::list_manifest_gc::<Orphan>(&state, 10, None)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn generated_force_attempt_resumes_only_without_a_client_operation() {
    let state = test_state();
    let name = "garden/generated";
    let repo = ensure_repo(&state, name).unwrap();
    let rev = active_repo(&state, name, &repo.incarnation).unwrap();
    let (pending, _) = deletion::fence(&state, repo, rev, true, None).unwrap();
    let state = restart(state);
    let Some(DeleteOperation::Force {
        force,
        client_operation: None,
        ..
    }) = &pending.delete_operation
    else {
        panic!("missing generated force attempt");
    };
    assert!(wire::valid_id(force));
    assert!(delete_repo(&state, name, true, Some(&pending.incarnation), Some(force)).is_err());
    assert_eq!(
        delete_repo(&state, name, true, None, None).unwrap(),
        pending
    );
    assert!(lifecycle::read_marker(&state, name).unwrap().is_none());
}
