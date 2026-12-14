//! One overlay generation, captured under the caller's branch stripe. Both
//! service writers publish the returned entries in their own atomic batch.

use super::{
    effective_latest_gen, needs_overlay_history, read_branch_state_snap,
    stored_branch_from_snapshot,
};
use crate::{
    codec::{State, encode_branch_rewrite},
    keys,
};
use contracts::branch::{BranchFrameFormat, BranchId, BranchRef, BranchStatus};
use model::{Error, Result};
use std::{collections::HashSet, hash::Hash};
use volume::Snapshot;

pub struct OverlayWrite<'a, K> {
    snap: &'a Snapshot,
    meta: BranchRef,
    stored: BranchFrameFormat,
    format: BranchFrameFormat,
    state: State,
    history: bool,
    seen: HashSet<K>,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
}

impl<'a, K: AsRef<[u8]> + Eq + Hash> OverlayWrite<'a, K> {
    pub fn open(
        snap: &'a Snapshot,
        id: &BranchId,
        format: BranchFrameFormat,
        inactive: impl FnOnce() -> Error,
    ) -> Result<Self> {
        let (meta, stored) = stored_branch_from_snapshot(snap, id)?;
        if &meta.branch_id != id {
            return Err(Error::Corruption("branch catalog identity mismatch".into()));
        }
        if meta.status != BranchStatus::Active {
            return Err(inactive());
        }
        let mut state = read_branch_state_snap(snap, id, meta.base_generation)?.unwrap_or_default();
        state.last_overlay_gen = contracts::branch_cow::next_history_generation(
            effective_latest_gen(snap)?,
            state.last_overlay_gen,
        )?;
        Ok(Self {
            snap,
            meta,
            stored,
            format,
            state,
            history: needs_overlay_history(snap, id)?,
            seen: HashSet::new(),
            entries: Vec::new(),
        })
    }

    pub fn retains_history(&self) -> bool {
        self.history
    }

    /// The overlay key count is fixed width, so this also sizes the final rewrite.
    pub fn catalog_bytes(&self) -> Result<usize> {
        Ok(keys::branch_meta_key(&self.meta.branch_id).len()
            + encode_branch_rewrite(&self.meta, self.stored, self.format)?.len()
            + keys::branch_state_key(&self.meta.branch_id).len()
            + State::ENCODED_BYTES)
    }

    pub fn stage(&mut self, key: K, value: Option<&[u8]>) -> Result<()> {
        let id = &self.meta.branch_id;
        let overlay = keys::branch_overlay_key(id, key.as_ref())?;
        if !self.seen.contains(&key) {
            let exists = if self.history {
                let previous = self.snap.get_with(&overlay, |raw| {
                    keys::decode_overlay_value(raw)?;
                    Ok(raw.to_vec())
                })?;
                let exists = previous.is_some();
                self.entries.push((
                    keys::branch_ohist_key(id, key.as_ref(), self.state.last_overlay_gen)?,
                    previous.unwrap_or_else(|| keys::encode_absent().to_vec()),
                ));
                exists
            } else {
                self.snap.get_with(&overlay, |_| Ok(()))?.is_some()
            };
            if !exists {
                self.meta.overlay_key_count = self.meta.overlay_key_count.saturating_add(1);
            }
            self.seen.insert(key);
        }
        let encoded = match value {
            Some(v) => keys::encode_live_value(v)?,
            None => keys::encode_tombstone().to_vec(),
        };
        self.entries.push((overlay, encoded));
        Ok(())
    }

    pub fn finish(mut self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.entries.push((
            keys::branch_meta_key(&self.meta.branch_id),
            encode_branch_rewrite(&self.meta, self.stored, self.format)?,
        ));
        self.entries.push((
            keys::branch_state_key(&self.meta.branch_id),
            self.state.encode().to_vec(),
        ));
        Ok(self.entries)
    }
}
