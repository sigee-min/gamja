//! Atomic COW branch pre-image capture inside authoritative [`MetadataStore`] write transactions.
//!
//! Single Source of Truth for object-layer `\x82branch_hist/`, `\x82branch_main/last_write_gen`,
//! `\x82branch_hgen/`, and `\x82branch_ts/` updates: every `MetadataStore` object mutation (put, prepared put,
//! clone, compose, idempotent publication, delete, rename, and checkpoint materialization)
//! records the serialized previous `OBJECTS` entry in the exact same WAL/CoW transaction.

use crate::{MetadataStore, format::OperationRecord};
use contracts::branch_cow::{
    BRANCH_MAIN_LAST_GEN, BRANCH_PIN_PREFIX, BRANCH_TS_PREFIX, FORK_TS, HistoryChangeKind,
    branch_hist_pair_keys, branch_obj_key, branch_ts_key, encode_live_object_preimage,
    fork_write_timestamp_key, pins,
};
use model::{DatasetId, Error, PreparedReceipt, Result, binary, time::now_ms};

/// Pre-mutation object state captured inside a serialized write transaction.
#[derive(Clone, Debug)]
pub(crate) struct ObjectPreimage {
    dataset: DatasetId,
    key: String,
    previous: Option<(PreparedReceipt, Vec<u8>)>,
    change: HistoryChangeKind,
}

impl ObjectPreimage {
    /// Decode the pre-mutation `(PreparedReceipt, application_metadata)` from a raw `OBJECTS` row.
    pub(crate) fn from_raw(
        dataset: DatasetId,
        key: &str,
        raw: Option<&[u8]>,
        change: HistoryChangeKind,
    ) -> Result<Self> {
        let previous = match raw {
            None => None,
            Some(bytes) => {
                let record = OperationRecord::decode(bytes)?;
                let committed = record.committed_object()?;
                Some((committed.receipt, record.application_metadata))
            }
        };
        Ok(Self {
            dataset,
            key: key.to_owned(),
            previous,
            change,
        })
    }
}

const HISTORY_FAMILY: &[u8] = b"\x82branch_";

/// Check whether live pins or recorded timestamps require native object COW.
pub(crate) fn has_branch_history_demand_snapshot(snapshot: &volume::Snapshot) -> Result<bool> {
    // One seek from just before branch_pin/ covers branch_ts/ and
    // branch_ts_pin/ too, even when the prefix filter saturates. Other
    // branch state may intervene, so only an empty suffix proves absence.
    if snapshot.may_contain_prefix(BRANCH_PIN_PREFIX) {
        let lower = &BRANCH_PIN_PREFIX[..BRANCH_PIN_PREFIX.len() - 1];
        let first = snapshot.scan_prefix(HISTORY_FAMILY, Some(lower), 1)?;
        let Some((key, _)) = first.entries.first() else {
            return Ok(false);
        };
        if key.starts_with(BRANCH_PIN_PREFIX) || key.starts_with(BRANCH_TS_PREFIX) {
            return Ok(true);
        }
    }
    if snapshot.may_contain_prefix(BRANCH_TS_PREFIX)
        && !snapshot
            .scan_prefix(BRANCH_TS_PREFIX, None, 1)?
            .entries
            .is_empty()
    {
        return Ok(true);
    }
    if !snapshot.may_contain_prefix(pins::PREFIX) {
        return Ok(false);
    }
    let now_ms = now_ms();
    use std::ops::ControlFlow;
    let result =
        volume::PageCursorIter::from_fetcher(pins::PREFIX, 64, |after: Option<&[u8]>, limit| {
            snapshot.scan_prefix(pins::PREFIX, after, limit)
        })
        .visit_until(|key, value| {
            Ok(if pins::decode(key, value)?.kind.active(now_ms) {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        })?;
    Ok(result.is_some())
}

pub(crate) fn has_branch_history_demand_raw(raw: &mut dyn kv::RawKv) -> Result<bool> {
    Ok(has_raw_prefix(raw, BRANCH_TS_PREFIX)? || has_active_pin_raw(raw)?)
}

fn has_raw_prefix(raw: &mut dyn kv::RawKv, prefix: &[u8]) -> Result<bool> {
    Ok(raw
        .scan_raw(Some(prefix), 1)?
        .entries
        .first()
        .is_some_and(|(key, _)| key.starts_with(prefix)))
}

fn has_active_pin_raw(raw: &mut dyn kv::RawKv) -> Result<bool> {
    if has_raw_prefix(raw, BRANCH_PIN_PREFIX)? {
        return Ok(true);
    }
    let mut cursor = pins::PREFIX.to_vec();
    let now_ms = now_ms();
    loop {
        let page = raw.scan_raw(Some(&cursor), 64)?;
        for (key, value) in &page.entries {
            if !key.starts_with(pins::PREFIX) {
                return Ok(false);
            }
            if pins::decode(key, value)?.kind.active(now_ms) {
                return Ok(true);
            }
        }
        let Some((last, _)) = page.entries.last() else {
            return Ok(false);
        };
        cursor = last.clone();
    }
}

impl MetadataStore {
    /// Start a serialized write transaction for an object mutation.
    ///
    /// Without history demand, returns a dataset-sharded overlay transaction
    /// (`capture_cow = false`). If a pin or timestamp exists when the write begins,
    /// upgrades to an exclusive
    /// native `volume::Transaction` (`capture_cow = true`) serialized with `BranchStore` so the
    /// object mutation, history pre-image, and change index commit atomically at one generation.
    pub(crate) fn begin_object_mutation_tx(
        &self,
        dataset: DatasetId,
    ) -> Result<(kv::WriteTransaction<'_>, bool)> {
        // Check once under the overlay guard. A pre-lock snapshot would require
        // probing every history prefix again to exclude a concurrent pin.
        let (tx, history) = self
            .database
            .begin_write_for_with_snapshot(dataset.0, has_branch_history_demand_snapshot)?;
        if !history {
            Self::check_active(&tx, dataset)?;
            return Ok((tx, false));
        }
        drop(tx);
        let tx = self.database.begin_native_write()?;
        Self::check_active(&tx, dataset)?;
        Ok((tx, true))
    }

    /// Stage COW pre-images for one or more object mutations inside the active write transaction.
    ///
    /// Re-checks history demand inside the transaction before staging side rows.
    pub(crate) fn stage_cow_preimages(
        &self,
        tx: &kv::WriteTransaction<'_>,
        preimages: &[ObjectPreimage],
    ) -> Result<()> {
        if preimages.is_empty() {
            return Ok(());
        }
        tx.with_raw_kv(|raw| {
            let has_timestamps = has_raw_prefix(raw, BRANCH_TS_PREFIX)?;
            if !has_timestamps && !has_active_pin_raw(raw)? {
                return Ok(());
            }
            let last_main_gen = match raw.get(BRANCH_MAIN_LAST_GEN)? {
                Some(bytes) => {
                    if bytes.len() != 8 {
                        return Err(Error::corruption("invalid branch main_last_write_gen"));
                    }
                    binary::read_u64_be(&bytes)?
                }
                None => 0,
            };
            let write_gen = contracts::branch_cow::next_history_generation(
                raw.store_generation(),
                last_main_gen,
            )?;

            for preimage in preimages {
                let obj_key = branch_obj_key(preimage.dataset, &preimage.key)?;
                let (hist_key, gen_key) = branch_hist_pair_keys(&obj_key, write_gen)?;
                let encoded = encode_live_object_preimage(
                    preimage
                        .previous
                        .as_ref()
                        .map(|(receipt, meta)| (receipt, meta.as_slice())),
                    volume::tree::MAX_VALUE_BYTES,
                )?;
                raw.put(&hist_key, &encoded)?;
                raw.put(&gen_key, &preimage.change.encode())?;
                #[cfg(test)]
                fault::check_injected_fault()?;
            }

            let gen_bytes = write_gen.to_be_bytes();
            raw.put(BRANCH_MAIN_LAST_GEN, &gen_bytes)?;
            if has_timestamps {
                let ts_key = branch_ts_key(now_ms(), write_gen);
                raw.put(&ts_key, &gen_bytes)?;
            } else if has_raw_prefix(raw, FORK_TS)? {
                // Keep the write discoverable without seeding shared retention.
                raw.put(&fork_write_timestamp_key(now_ms(), write_gen), &[])?;
            }
            Ok(())
        })
    }
}

#[test]
fn history_probe_includes_all_demand_prefixes() {
    for prefix in [BRANCH_PIN_PREFIX, BRANCH_TS_PREFIX, pins::PREFIX] {
        assert!(prefix.starts_with(HISTORY_FAMILY));
        assert!(prefix >= BRANCH_PIN_PREFIX);
    }
}

#[cfg(test)]
pub(crate) use fault::{arm_next_history_stage_failure, disarm_history_stage_failure};

#[cfg(test)]
mod fault {
    use model::{Error, Result};
    use std::cell::Cell;

    thread_local! {
        static FAIL_NEXT_HISTORY_STAGE: Cell<bool> = const { Cell::new(false) };
    }

    pub(super) fn check_injected_fault() -> Result<()> {
        if FAIL_NEXT_HISTORY_STAGE.replace(false) {
            return Err(Error::Io(std::io::Error::other(
                "injected COW history staging failure",
            )));
        }
        Ok(())
    }

    pub(crate) fn arm_next_history_stage_failure() {
        FAIL_NEXT_HISTORY_STAGE.set(true);
    }

    pub(crate) fn disarm_history_stage_failure() {
        FAIL_NEXT_HISTORY_STAGE.set(false);
    }
}
