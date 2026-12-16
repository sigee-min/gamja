use super::*;
use crate::up::spec::StackProfile;
use std::{cell::RefCell, fs::FileTimes, os::unix::fs::MetadataExt};
use tempfile::TempDir;

const TRIPLET: [&str; 3] = [
    "secrets/direct-tls/ca.crt",
    "secrets/direct-tls/tls.crt",
    "secrets/direct-tls/tls.key",
];
const STOPPED: &str = "injected crash at owned-files boundary";

struct Injection {
    stop_at: Option<usize>,
    trace: Vec<&'static str>,
}

thread_local! {
    static INJECTION: RefCell<Option<Injection>> = const { RefCell::new(None) };
}

pub(super) fn checkpoint(step: &'static str) -> Result<()> {
    INJECTION.with_borrow_mut(|active| {
        if let Some(injection) = active {
            let index = injection.trace.len();
            injection.trace.push(step);
            if injection.stop_at == Some(index) {
                return Err(Error::backend_message(STOPPED));
            }
        }
        Ok(())
    })
}

fn inject<T>(stop_at: Option<usize>, run: impl FnOnce() -> Result<T>) -> Vec<&'static str> {
    INJECTION.set(Some(Injection {
        stop_at,
        trace: Vec::new(),
    }));
    let result = run();
    let Some(injection) = INJECTION.take() else {
        panic!("crash injection was not installed");
    };
    let trace = injection.trace;
    if let Some(index) = stop_at {
        assert_eq!(trace.len(), index + 1, "{trace:?}");
        assert!(
            matches!(result, Err(error) if error.to_string().contains(STOPPED)),
            "{trace:?}"
        );
    } else if let Err(error) = result {
        panic!("operation failed at {trace:?}: {error}");
    }
    trace
}

struct Fixture {
    dir: TempDir,
    stack: StackState,
}

impl Fixture {
    fn new() -> Result<Self> {
        let dir = TempDir::new()?;
        let stack = StackState {
            owner_id: "0123456789abcdef0123456789abcdef".to_owned(),
            profile: StackProfile::Direct,
            with: Vec::new(),
            compose_dir: dir.path().to_path_buf(),
            project: "owned-files-crashes".to_owned(),
            owned_files: TRIPLET.into_iter().map(str::to_owned).collect(),
            pending_direct_tls_files: BTreeSet::new(),
            node_ids: Default::default(),
            pending_owner_override_sha256: None,
            staging: None,
        };
        fs::create_dir_all(dir.path().join("secrets/direct-tls"))?;
        for rel in TRIPLET {
            model::fs::atomic_write(&dir.path().join(rel), b"original", None)?;
        }
        stack.save(dir.path())?;
        Ok(Self { dir, stack })
    }

    fn replace_key(&mut self) -> Result<()> {
        self.replace_leaf(TRIPLET[2])
    }

    fn replace_leaf(&mut self, rel: &str) -> Result<()> {
        let dir = self.dir.path();
        replace_staged_file(
            dir,
            &mut self.stack,
            &dir.join(rel),
            b"new key",
            ENV_FILE_MODE,
            &mut |_, _, _| Ok(()),
        )
    }

    fn crash_at(&mut self, boundary: &str, rel: &str) -> Result<()> {
        let trace = inject(None, || Self::new()?.replace_leaf(rel));
        let Some(index) = trace.iter().position(|step| *step == boundary) else {
            panic!("missing crash boundary {boundary}");
        };
        inject(Some(index), || self.replace_leaf(rel));
        self.reload()
    }

    fn edit_journal(&mut self, edit: impl FnOnce(&mut serde_json::Value)) -> Result<()> {
        let state = self.dir.path().join(STATE_FILE_NAME);
        let raw = model::fs::read_bounded(&state, MAX_CONFIG_BYTES)?;
        let mut value: serde_json::Value = serde_json::from_slice(&raw).map_err(Error::backend)?;
        edit(&mut value["staging"]);
        model::fs::atomic_write(
            &state,
            &serde_json::to_vec(&value).map_err(Error::backend)?,
            Some(ENV_FILE_MODE),
        )?;
        self.reload()
    }

    fn recover_or_purge(&mut self, purge: bool) -> Result<Option<StagingOwnershipLost>> {
        let dir = self.dir.path();
        if purge {
            let (_, warning) = purge_state_dir_reporting_staging(dir, &self.stack)?;
            assert!(StackState::load(dir)?.is_none());
            Ok(warning)
        } else {
            let warning = discard_staged_file_reporting(dir, &mut self.stack)?;
            self.reload()?;
            assert!(self.stack.staging.is_none());
            Ok(warning)
        }
    }

    fn staged_dir(&self) -> PathBuf {
        let Some(journal) = &self.stack.staging else {
            panic!("missing staging journal");
        };
        self.dir.path().join(&journal.dir)
    }

    fn reload(&mut self) -> Result<()> {
        self.stack = StackState::load(self.dir.path())?
            .ok_or_else(|| Error::backend_message("expected durable stack state"))?;
        Ok(())
    }

    fn purge(&self) -> Result<()> {
        let (_, warning) = purge_state_dir_reporting_staging(self.dir.path(), &self.stack)?;
        assert_eq!(warning, None);
        Ok(())
    }

    fn recover(&mut self) -> Result<()> {
        let warning = discard_staged_file_reporting(self.dir.path(), &mut self.stack)?;
        assert_eq!(warning, None);
        Ok(())
    }

    fn finish_purge(&self) -> Result<()> {
        let dir = self.dir.path();
        if let Some(stack) = StackState::load(dir)? {
            let (_, warning) = purge_state_dir_reporting_staging(dir, &stack)?;
            assert_eq!(warning, None);
        }
        assert!(StackState::load(dir)?.is_none());
        for rel in TRIPLET {
            assert!(!dir.join(rel).exists(), "{rel} survived purge");
        }
        assert!(
            !dir.join("secrets").exists(),
            "purge left staging or TLS directories"
        );
        assert!(!dir.join(OWNER_OVERRIDE_FILE_NAME).exists());
        Ok(())
    }
}

fn all_boundaries(
    operation: impl Fn(&mut Fixture) -> Result<()>,
    setup: impl Fn() -> Result<Fixture>,
    finish: impl Fn(Fixture) -> Result<()>,
) -> Result<()> {
    let mut complete = setup()?;
    let trace = inject(None, || operation(&mut complete));
    assert!(!trace.is_empty());
    for (index, step) in trace.into_iter().enumerate() {
        let mut fixture = setup()?;
        let crash = inject(Some(index), || operation(&mut fixture));
        assert_eq!(crash[index], step);
        finish(fixture)?;
    }
    Ok(())
}

fn published_with_journal() -> Result<Fixture> {
    let mut fixture = Fixture::new()?;
    fixture.crash_at("rename applied", TRIPLET[0])?;
    Ok(fixture)
}

fn unexecuted_rename() -> Result<Fixture> {
    let mut fixture = Fixture::new()?;
    fixture.crash_at("rename intent", TRIPLET[2])?;
    Ok(fixture)
}

#[test]
fn purge_restarts_at_every_boundary_with_a_published_tls_rename() {
    all_boundaries(
        |fixture| fixture.purge(),
        published_with_journal,
        |fixture| fixture.finish_purge(),
    )
    .unwrap();
}

#[test]
fn f1_purge_resumes_after_unlinking_published_tls_with_state_present() {
    let complete = published_with_journal().unwrap();
    let trace = inject(None, || complete.purge());
    let published_tls_unlink = trace
        .iter()
        .position(|step| *step == "purge file unlinked")
        .unwrap();
    let fixture = published_with_journal().unwrap();
    inject(Some(published_tls_unlink), || fixture.purge());
    assert!(StackState::load(fixture.dir.path()).unwrap().is_some());
    assert!(!fixture.dir.path().join(TRIPLET[0]).exists());
    assert!(fixture.dir.path().join(TRIPLET[2]).exists());
    fixture.finish_purge().unwrap();
}

#[test]
fn rollback_recovery_restarts_at_every_boundary() {
    all_boundaries(Fixture::recover, unexecuted_rename, |fixture| {
        fixture.finish_purge()
    })
    .unwrap();
    all_boundaries(Fixture::recover, unexecuted_rename, |mut fixture| {
        fixture.reload().unwrap();
        fixture.recover().unwrap();
        assert_eq!(
            model::fs::read_bounded(&fixture.dir.path().join(TRIPLET[2]), 32).unwrap(),
            b"original"
        );
        fixture.finish_purge()
    })
    .unwrap();
}

#[test]
fn f2_recovery_resumes_after_unlinking_an_unexecuted_rename() {
    let mut complete = unexecuted_rename().unwrap();
    let trace = inject(None, || complete.recover());
    let unlink = trace
        .iter()
        .position(|step| *step == "staged unlinked")
        .unwrap();
    let mut fixture = unexecuted_rename().unwrap();
    inject(Some(unlink), || fixture.recover());
    fixture.reload().unwrap();
    let staged_dir = fixture
        .dir
        .path()
        .join(&fixture.stack.staging.as_ref().unwrap().dir);
    assert!(!staged_dir.join("staged").exists());
    fixture.recover().unwrap();
    assert!(!staged_dir.exists());
    fixture.finish_purge().unwrap();
}

#[test]
fn tls_rename_publication_restarts_at_every_boundary() {
    all_boundaries(Fixture::replace_key, Fixture::new, |fixture| {
        fixture.finish_purge()
    })
    .unwrap();
    all_boundaries(Fixture::replace_key, Fixture::new, |mut fixture| {
        fixture.reload().unwrap();
        fixture.replace_key().unwrap();
        assert_eq!(
            model::fs::read_bounded(&fixture.dir.path().join(TRIPLET[2]), 32).unwrap(),
            b"new key"
        );
        fixture.finish_purge()
    })
    .unwrap();
}

#[test]
fn override_create_only_publication_restarts_at_every_boundary() {
    let publish = |fixture: &mut Fixture| {
        publish_owner_override(fixture.dir.path(), &mut fixture.stack, "services: {}\n").map(drop)
    };
    all_boundaries(publish, Fixture::new, |fixture| fixture.finish_purge()).unwrap();
    all_boundaries(publish, Fixture::new, |mut fixture| {
        fixture.reload().unwrap();
        publish(&mut fixture).unwrap();
        fixture.finish_purge()
    })
    .unwrap();
}

#[test]
fn purge_intent_preserves_a_replacement() {
    let complete = published_with_journal().unwrap();
    let trace = inject(None, || complete.purge());
    let after_unlink = trace
        .iter()
        .position(|step| *step == "purge file unlinked")
        .unwrap();
    let fixture = published_with_journal().unwrap();
    inject(Some(after_unlink), || fixture.purge());
    let path = fixture.dir.path().join(TRIPLET[0]);
    model::fs::atomic_write(&path, b"unrelated", None).unwrap();
    let saved = StackState::load(fixture.dir.path()).unwrap().unwrap();
    purge_state_dir_reporting_staging(fixture.dir.path(), &saved).unwrap();
    assert_eq!(model::fs::read_bounded(&path, 32).unwrap(), b"unrelated");
    assert!(StackState::load(fixture.dir.path()).unwrap().is_none());
}

#[test]
fn staging_intent_precedes_creation_and_never_claims_an_unstamped_entry() {
    for purge in [false, true] {
        let mut fixture = Fixture::new().unwrap();
        fixture.crash_at("staging intent", TRIPLET[2]).unwrap();
        let dir = fixture.staged_dir();
        assert!(!dir.exists());
        fixture
            .edit_journal(|journal| {
                for name in ["directory", "marker", "staged"] {
                    assert_eq!(journal["proof"][name]["nonce"].as_str().unwrap().len(), 32);
                    assert!(journal["proof"][name].get("identity").is_none());
                }
            })
            .unwrap();
        fs::create_dir(&dir).unwrap();
        let loss = fixture.recover_or_purge(purge).unwrap().unwrap();
        assert_eq!(loss.reason, StagingOwnershipLossReason::DirectoryReplaced);
        assert!(dir.exists());

        let mut fixture = Fixture::new().unwrap();
        fixture
            .crash_at("staging marker tagged", TRIPLET[2])
            .unwrap();
        let file = fixture.staged_dir().join("staged");
        assert!(!file.exists());
        model::fs::atomic_write(&file, b"untagged", None).unwrap();
        let loss = fixture.recover_or_purge(purge).unwrap().unwrap();
        assert_eq!(
            loss.reason,
            StagingOwnershipLossReason::StagedEntryMissingOrReplaced
        );
        assert_eq!(model::fs::read_bounded(&file, 32).unwrap(), b"untagged");
    }
}

fn same_metadata_replacement(path: &Path, bytes: &[u8]) -> Result<serde_json::Value> {
    let original = fs::metadata(path)?;
    let modified = original.modified()?;
    assert_eq!(original.len(), bytes.len() as u64);
    fs::remove_file(path)?;
    model::fs::atomic_write(path, bytes, None)?;
    fs::File::open(path)?.set_times(FileTimes::new().set_modified(modified))?;
    let foreign = fs::metadata(path)?;
    assert_eq!(foreign.modified()?, modified);
    // Substitute the new inode numbers in the fixture so only the inode-bound nonce can differ.
    Ok(serde_json::json!({ "dev": foreign.dev(), "ino": foreign.ino() }))
}

#[test]
fn retry_and_purge_preserve_a_recycled_staged_inode_in_the_original_directory() {
    for purge in [false, true] {
        let mut fixture = Fixture::new().unwrap();
        fixture
            .crash_at("staged contents synced", TRIPLET[2])
            .unwrap();
        let file = fixture.staged_dir().join("staged");
        let foreign = b"foreign";
        let recycled = same_metadata_replacement(&file, foreign).unwrap();
        fixture
            .edit_journal(|journal| journal["proof"]["staged"]["identity"] = recycled)
            .unwrap();
        let loss = fixture.recover_or_purge(purge).unwrap().unwrap();
        assert_eq!(
            loss.reason,
            StagingOwnershipLossReason::StagedEntryMissingOrReplaced
        );
        assert_eq!(model::fs::read_bounded(&file, 32).unwrap(), foreign);
    }
}

#[test]
fn retry_and_purge_remove_a_matching_staged_entry() {
    for purge in [false, true] {
        let mut fixture = Fixture::new().unwrap();
        fixture
            .crash_at("staged contents synced", TRIPLET[2])
            .unwrap();
        let dir = fixture.staged_dir();
        assert!(dir.join("staged").exists());
        assert_eq!(fixture.recover_or_purge(purge).unwrap(), None);
        assert!(!dir.exists());
    }
}

#[test]
fn retry_and_purge_keep_a_recycled_published_inode() {
    for purge in [false, true] {
        let mut fixture = published_with_journal().unwrap();
        let file = fixture.dir.path().join(TRIPLET[0]);
        let foreign = b"foreign";
        let recycled = same_metadata_replacement(&file, foreign).unwrap();
        fixture
            .edit_journal(|journal| journal["proof"]["staged"]["identity"] = recycled)
            .unwrap();
        let loss = fixture.recover_or_purge(purge).unwrap().unwrap();
        assert_eq!(
            loss.reason,
            StagingOwnershipLossReason::PublishedEntryReplaced
        );
        assert_eq!(model::fs::read_bounded(&file, 32).unwrap(), foreign);
        if !purge {
            let saved = StackState::load(fixture.dir.path()).unwrap().unwrap();
            assert!(!saved.owned_files.contains(TRIPLET[0]));
        }
    }
}

#[test]
fn purge_replay_requires_the_published_stage_proof() {
    let complete = published_with_journal().unwrap();
    let trace = inject(None, || complete.purge());
    let index = trace
        .iter()
        .position(|step| *step == "purge plan saved")
        .unwrap();
    let mut fixture = published_with_journal().unwrap();
    inject(Some(index), || fixture.purge());
    let file = fixture.dir.path().join(TRIPLET[0]);
    let foreign = b"foreign";
    let recycled = same_metadata_replacement(&file, foreign).unwrap();
    fixture
        .edit_journal(|journal| {
            let entry = &mut journal["phase"]["purging"]["files"][0];
            assert_eq!(entry["path"], TRIPLET[0]);
            entry["proof"]["staged"]["identity"] = recycled;
        })
        .unwrap();
    fixture.recover_or_purge(true).unwrap();
    assert_eq!(model::fs::read_bounded(&file, 32).unwrap(), foreign);
}

#[test]
fn legacy_staging_journal_never_authorizes_removal() {
    for purge in [false, true] {
        let mut fixture = Fixture::new().unwrap();
        fixture
            .crash_at("staged contents synced", TRIPLET[2])
            .unwrap();
        let dir = fixture.staged_dir();
        let marker = dir.join(".gamja-staging-marker");
        let staged = dir.join("staged");
        fixture
            .edit_journal(|journal| {
                let proof = journal.as_object_mut().unwrap().remove("proof").unwrap();
                journal["entries"] = serde_json::json!({
                    "directory": proof["directory"]["identity"],
                    "marker": proof["marker"]["identity"],
                    "staged": proof["staged"]["identity"],
                });
            })
            .unwrap();
        let loss = fixture.recover_or_purge(purge).unwrap().unwrap();
        assert_eq!(loss.reason, StagingOwnershipLossReason::MissingEntryProof);
        let warning = loss.to_string();
        assert!(warning.contains(dir.file_name().unwrap().to_str().unwrap()));
        assert!(warning.contains("staged"));
        assert!(warning.contains(".gamja-staging-marker"));
        assert!(marker.exists());
        assert_eq!(model::fs::read_bounded(&staged, 32).unwrap(), b"new key");
    }
}

#[test]
fn purge_rejects_missing_proof_and_preserves_entries_with_null_proof() {
    let complete = published_with_journal().unwrap();
    let trace = inject(None, || complete.purge());
    let index = trace
        .iter()
        .position(|step| *step == "purge plan saved")
        .unwrap();
    let mut invalid = published_with_journal().unwrap();
    inject(Some(index), || invalid.purge());
    invalid
        .edit_journal(|journal| {
            let plan = &mut journal["phase"]["purging"];
            let decoded: PurgePlan = serde_json::from_value(plan.clone()).unwrap();
            assert_eq!(serde_json::to_value(decoded).unwrap(), *plan);
            plan["files"][0]
                .as_object_mut()
                .unwrap()
                .remove("proof")
                .unwrap();
        })
        .unwrap_err();
    assert!(invalid.dir.path().join(STATE_FILE_NAME).is_file());
    for rel in TRIPLET {
        assert!(invalid.dir.path().join(rel).is_file());
    }

    let mut fixture = published_with_journal().unwrap();
    inject(Some(index), || fixture.purge());
    fixture
        .edit_journal(|journal| {
            let plan = &mut journal["phase"]["purging"];
            for list in ["files", "directories"] {
                for entry in plan[list].as_array_mut().unwrap() {
                    entry["proof"] = serde_json::Value::Null;
                }
            }
        })
        .unwrap();
    fixture.recover_or_purge(true).unwrap();
    for rel in TRIPLET {
        assert!(fixture.dir.path().join(rel).is_file());
    }
}

#[test]
fn rollback_intent_preserves_a_replaced_destination() {
    let fixture = unexecuted_rename().unwrap();
    let path = fixture.dir.path().join(TRIPLET[2]);
    model::fs::atomic_write(&path, b"unrelated destination", None).unwrap();
    assert!(fixture.purge().is_err());
    assert_eq!(
        model::fs::read_bounded(&path, 32).unwrap(),
        b"unrelated destination"
    );
}

#[test]
fn retry_without_tls_parent_relinquishes_target_before_purging_replacement() -> Result<()> {
    for pending in [false, true] {
        let mut fixture = Fixture::new()?;
        let rel = TRIPLET[0];
        if pending {
            fixture.stack.owned_files.remove(rel);
            fixture
                .stack
                .pending_direct_tls_files
                .insert(rel.to_owned());
            fs::remove_file(fixture.dir.path().join(rel))?;
        }
        fixture.crash_at("rename applied", rel)?;
        let parent = fixture.dir.path().join("secrets/direct-tls");
        let moved = fixture.dir.path().join("moved");
        fs::rename(&parent, &moved)?;
        let warning = fixture.recover_or_purge(false)?;
        assert_eq!(
            warning.map(|w| w.reason),
            Some(StagingOwnershipLossReason::Missing)
        );

        fs::create_dir(&parent)?;
        let replacement = fixture.dir.path().join(rel);
        model::fs::atomic_write(&replacement, b"foreign", None)?;
        fixture.purge()?;
        assert_eq!(model::fs::read_bounded(&replacement, 32)?, b"foreign");
        assert_eq!(
            model::fs::read_bounded(&moved.join("ca.crt"), 32)?,
            b"new key"
        );
    }
    Ok(())
}

#[test]
fn purge_after_rollback_with_missing_marker_removes_only_owned_destination() -> Result<()> {
    let mut fixture = unexecuted_rename()?;
    let staging = fixture.staged_dir();
    fs::remove_file(staging.join(".gamja-staging-marker"))?;
    let warning = fixture.recover_or_purge(true)?;
    assert_eq!(
        warning.map(|w| w.reason),
        Some(StagingOwnershipLossReason::MarkerMissingOrUnreadable)
    );
    assert!(!fixture.dir.path().join(TRIPLET[2]).exists());
    assert_eq!(
        model::fs::read_bounded(&staging.join("staged"), 32)?,
        b"new key"
    );
    Ok(())
}
