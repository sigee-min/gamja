use super::{Record, revision};
use crate::{
    server::{Gateway, State},
    storage,
    wire::{self, Error, Reply, Result},
};
use model::ChunkId;
use serde::{Deserialize, Serialize};

pub(super) struct DeleteManifestCommand {
    pub(super) repo: String,
    pub(super) reference: String,
}

impl DeleteManifestCommand {
    pub(super) async fn execute(self, gateway: &Gateway) -> Result<Reply> {
        let repo = self.repo;
        let reference = self.reference;
        gateway
            .work(move |state| remove(&state, &repo, &reference, None))
            .await?;
        Ok(wire::empty(202))
    }
}

pub(crate) fn remove(
    state: &State,
    repo: &str,
    reference: &str,
    expected: Option<&str>,
) -> Result<()> {
    let _guard = state.lock_repository(repo);
    if wire::tag(reference) {
        return remove_tag(state, repo, reference, expected);
    }
    remove_digest(state, repo, reference, expected)
}

fn remove_tag(state: &State, repo: &str, tag_name: &str, expected: Option<&str>) -> Result<()> {
    let (_, rev) = storage::load_tag(state, repo, tag_name)?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "tag unknown"))?;
    if expected.is_some_and(|e| e != revision(rev)) {
        return Err(Error::new(412, "UNKNOWN", "tag changed"));
    }
    storage::delete_tag_if_rev(state, repo, tag_name, rev)?;
    Ok(())
}

fn remove_digest(state: &State, repo: &str, digest: &str, expected: Option<&str>) -> Result<()> {
    wire::digest(digest)?;
    let (marker, marker_rev) = storage::load_repo(state, repo)?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "repository unknown"))?;
    let (record, rev) = storage::load_manifest(state, repo, digest)?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest unknown"))?;
    if expected.is_some_and(|e| e != revision(rev)) {
        return Err(Error::new(412, "UNKNOWN", "manifest changed"));
    }
    retire(state, (&marker, marker_rev), &record, rev)
}

pub(crate) fn retire(
    state: &State,
    (repo, marker_rev): (&storage::RepoRecord, ChunkId),
    record: &Record,
    rev: ChunkId,
) -> Result<()> {
    let (entry, task_rev) = storage::delete_manifest_tx(state, (repo, marker_rev), record, rev)?;
    reclaim(
        state,
        &entry,
        Orphan::deletion(&repo.name, record),
        task_rev,
    )
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Orphan {
    pub(crate) repo: String,
    pub(crate) digest: String,
    pub(crate) key: String,
    #[serde(default)]
    pub(crate) claimed: bool,
}

impl Orphan {
    /// Only an incarnation-specific key can belong to a delayed staging PUT.
    pub(crate) fn owns_staging_key(&self) -> bool {
        self.key.rsplit_once('/').is_some_and(|(base, id)| {
            wire::valid_id(id) && base == wire::manifest_key(&self.repo, &self.digest)
        })
    }

    pub(crate) fn deletion(repo: &str, record: &Record) -> Self {
        Self {
            repo: repo.into(),
            digest: record.digest.clone(),
            key: record.key.clone(),
            claimed: true,
        }
    }
}

pub(crate) fn cleanup(state: &State, limit: usize) -> Result<()> {
    // The durable queue is authoritative. A volatile seek position gives busy
    // or failing entries a retry on wrap without starving later repositories.
    let after = state.tables.gc_after.lock().clone();
    let page = storage::list_manifest_gc::<Orphan>(state, limit, after.as_deref())?;
    *state.tables.gc_after.lock() = if page.len() == limit {
        page.last().map(|x| x.0.clone())
    } else {
        None
    };
    let mut result = Ok(());
    for (entry, orphan, rev) in page {
        let expires = entry
            .split('/')
            .nth(1)
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid manifest cleanup index"))?;
        if expires > storage::now() {
            *state.tables.gc_after.lock() = None;
            break;
        }
        let Some(_guard) = state.try_lock_repository(&orphan.repo) else {
            continue;
        };
        if let Err(e) = reclaim(state, &entry, orphan, rev) {
            result = Err(e)
        }
    }
    result
}

pub(crate) fn reclaim(
    state: &State,
    entry: &str,
    mut orphan: Orphan,
    mut rev: ChunkId,
) -> Result<()> {
    if !orphan.claimed {
        // Publication must consume the original marker revision. Claiming it
        // first prevents a concurrent commit from publishing a reclaimed key.
        if storage::load_manifest(state, &orphan.repo, &orphan.digest)?
            .is_some_and(|(live, _)| live.key == orphan.key)
        {
            return storage::delete_manifest_gc(state, entry, rev);
        }
        // Expiry cannot prove the single Missing PUT has finished. Keep
        // the evidence until its unique object has actually appeared.
        match state.objects.head_object(state.config.dataset, &orphan.key) {
            Ok(_) => (),
            Err(model::Error::NotFound) => return Ok(()),
            Err(e) => return Err(e.into()),
        }
        orphan.claimed = true;
        rev = storage::put_manifest_gc(state, entry, &storage::encoded(&orphan)?, Some(rev))?;
    }
    delete_orphan_object(state, &orphan.key)?;
    storage::delete_manifest_gc(state, entry, rev)
}

fn delete_orphan_object(state: &State, object_key: &str) -> Result<()> {
    match state.objects.delete_object(
        state.config.dataset,
        object_key,
        model::ObjectCondition::Any,
    ) {
        Ok(()) | Err(model::Error::NotFound) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_manifest_cleanup_skips_locked_repo_without_blocking_worker() {
        let mut state = crate::server::test_state();
        state.objects = std::sync::Arc::new(contracts::test_support::MemObjects::new());
        let entry = format!("manifest-gc/{:020}/orphan-1", 0u64);
        let orphan = Orphan {
            repo: "shared".into(),
            claimed: false,
            digest: format!("sha256:{}", "a".repeat(64)),
            key: "r/shared/manifests/orphan".into(),
        };
        state
            .objects
            .put_object_bytes(
                state.config.dataset,
                &orphan.key,
                b"staged",
                model::ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        storage::put_manifest_gc(&state, &entry, &storage::encoded(&orphan).unwrap(), None)
            .unwrap();

        let guard = state.lock_repository("shared");
        cleanup(&state, 16).unwrap();
        assert_eq!(
            storage::list_manifest_gc::<Orphan>(&state, 16, None)
                .unwrap()
                .len(),
            1
        );

        drop(guard);
        cleanup(&state, 16).unwrap();
        assert!(
            storage::list_manifest_gc::<Orphan>(&state, 16, None)
                .unwrap()
                .is_empty()
        );
    }
}
