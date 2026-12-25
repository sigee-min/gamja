//! One-time recovery of rows that refer into the approval journal.
//!
//! Checkpoints used to store a reference to the sector bytes in the journal, which the journal
//! may only reuse once no row does. Every row is rewritten with the bytes themselves, in
//! bounded transactions that an interrupted run resumes by simply running again.

use super::SECTOR_BYTES;
use super::approval::{ApprovedSector, ROOT_PREFIX, checkpointed_reference};
use branch::keys::{self, OverlayHistoryEntry};
use model::{Error, Result};
use std::time::Duration;
use volume::{Snapshot, Store, tree::Growth};

/// Rows examined per page, which bounds both one transaction and the memory it holds.
const PAGE: usize = 64;
const WAIT: Duration = Duration::from_secs(10);
/// Every keyspace that can hold a Block sector value: main, its preimages, branch overlays and
/// their history.
const KEYSPACES: [&[u8]; 4] = [ROOT_PREFIX, keys::HIST, keys::OVERLAY, keys::OHIST];

/// The reference a row holds, if it is a Block sector row that still points into the journal.
fn reference(keyspace: &[u8], key: &[u8], value: &[u8]) -> Result<Option<ApprovedSector>> {
    if keyspace == ROOT_PREFIX {
        return decode(key, value);
    }
    let sector_key = if keyspace == keys::HIST {
        keys::decode_branch_hist_key(key)?.0
    } else if keyspace == keys::OVERLAY {
        keys::decode_branch_overlay_key(key)?.1.to_vec()
    } else {
        keys::decode_branch_ohist_key(key)?.1
    };
    match keys::decode_overlay_history_value(value)? {
        OverlayHistoryEntry::Live(bytes) => decode(&sector_key, bytes),
        OverlayHistoryEntry::Tombstone | OverlayHistoryEntry::Absent => Ok(None),
    }
}

fn decode(sector_key: &[u8], value: &[u8]) -> Result<Option<ApprovedSector>> {
    match checkpointed_reference(sector_key, value)? {
        Some(_) => ApprovedSector::decode(value),
        None => Ok(None),
    }
}

/// Visit the referring rows of every keyspace, one page at a time.
fn visit_pages(
    store: &Store,
    mut page: impl FnMut(&Snapshot, &[u8], Vec<(Vec<u8>, ApprovedSector)>) -> Result<()>,
) -> Result<()> {
    for keyspace in KEYSPACES {
        let mut after: Option<Vec<u8>> = None;
        loop {
            let view = store.snapshot()?;
            let rows = view.scan_prefix(keyspace, after.as_deref(), PAGE)?;
            let Some((last, _)) = rows.entries.last() else {
                break;
            };
            after = Some(last.to_vec());
            let mut found = Vec::new();
            for (key, value) in &rows.entries {
                if let Some(reference) = reference(keyspace, key, value)? {
                    found.push((key.to_vec(), reference));
                }
            }
            if !found.is_empty() {
                page(&view, keyspace, found)?;
            }
        }
    }
    Ok(())
}

fn stored_value(keyspace: &[u8], sector: &[u8; SECTOR_BYTES]) -> Result<Vec<u8>> {
    if keyspace == ROOT_PREFIX {
        Ok(sector.to_vec())
    } else {
        keys::encode_live_value(sector)
    }
}

fn corrupt() -> Error {
    Error::Corruption("Block journal recovery did not hold".into())
}

/// Read and check every referring row, changing nothing. Returns the tree pages that
/// rewriting them takes.
pub(crate) fn prove_journal_references(store: &Store) -> Result<u64> {
    let mut pages = Growth::default();
    volume::journal::approval::RecordPages::add_cursors(&mut pages);
    visit_pages(store, |view, keyspace, found| {
        let value = stored_value(keyspace, &[0; SECTOR_BYTES])?.len();
        for (key, reference) in found {
            pages.add(key.len(), Some(value), 1);
            reference.read(view, &mut [0; SECTOR_BYTES])?;
        }
        Ok(())
    })?;
    store.growth_pages(&pages)
}

/// Rewrite every referring row and prove that none is left. Returns how many were rewritten.
/// Any failure leaves the rows readable and the caller must not mark the journal reusable.
pub(crate) fn materialize_journal_references(store: &Store) -> Result<u64> {
    let mut rewritten = 0u64;
    visit_pages(store, |view, keyspace, found| {
        let mut values = Vec::with_capacity(found.len());
        for (key, reference) in found {
            let mut sector = [0; SECTOR_BYTES];
            // Verifies the digest recorded with the reference before the bytes move.
            reference.read(view, &mut sector)?;
            values.push((key, stored_value(keyspace, &sector)?));
        }
        // Admitted like any write: a Store without room keeps the pages reserved for removals.
        let mut tx = store.begin_write_wait(WAIT)?;
        for (key, value) in &values {
            tx.put(key, value)?;
        }
        tx.commit()?;
        let committed = store.snapshot()?;
        for (key, value) in &values {
            if committed.get(key)?.as_deref() != Some(value.as_slice()) {
                return Err(corrupt());
            }
        }
        rewritten += values.len() as u64;
        Ok(())
    })?;
    visit_pages(store, |_, _, _| Err(corrupt()))?;
    Ok(rewritten)
}
