use super::*;
use crate::console::tests::{CountingTables, seed_manifest_record};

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
        deletion::finish_if_empty(&state, old, rev),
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
    assert!(deletion::finish_if_empty(&state, old.clone(), rev).is_err());
    seed_manifest_record(&tables, name, &wire::sha(b"new"), "new");
    assert!(matches!(
        deletion::finish_if_empty(&state, old, rev),
        Err(RepoError::Storage(_))
    ));
    assert_eq!(ensure_repo(&state, name).unwrap(), replacement);
}

#[test]
fn maintenance_skips_force_and_rejects_invalid_revisions_across_pages() {
    let state = test_state();
    let op = wire::id().unwrap();
    let previous = ensure_repo(&state, "ccc").unwrap();
    for name in ["aaa", "bbb", "ccc"] {
        let repo = ensure_repo(&state, name).unwrap();
        let rev = active_repo(&state, name, &repo.incarnation).unwrap();
        let (pending, _) = deletion::fence(&state, repo, rev, name == "aaa", Some(&op)).unwrap();
        if name == "bbb" {
            let mut item = repo_record_item(&pending).unwrap();
            item.insert("rev".into(), AttributeValue::B(vec![0; 32]));
            put(&state, item);
        }
        if name == "aaa" {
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
