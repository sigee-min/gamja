#![forbid(unsafe_code)]
//! Streaming k-way overlay, COW pre-image history, and base snapshot range scanners.

mod history;
mod overlay;
mod range;

pub use history::HistoryIter;
pub use overlay::{BaseRangeScanner, HeadEntry, RangeScanner};
pub use range::ScanRange;

use crate::keys::HIST;
use contracts::branch::BranchId;
use model::Result;
use volume::Snapshot;

enum MergeLayer<'a> {
    Overlay(RangeScanner<'a>),
    History(HistoryIter<'a>),
    Base(BaseRangeScanner<'a>),
}

impl MergeLayer<'_> {
    fn head_key(&self) -> Option<&[u8]> {
        match self {
            Self::Overlay(s) => s.head_key(),
            Self::History(s) => s.head_key(),
            Self::Base(s) => s.head_key(),
        }
    }

    fn head_entry(&self) -> Result<Option<HeadEntry<'_>>> {
        match self {
            Self::Overlay(s) => s.head_entry(),
            Self::History(s) => Ok(s.head_entry()),
            Self::Base(s) => Ok(s.head_entry()),
        }
    }

    fn discard_head(&mut self) {
        match self {
            Self::Overlay(s) => s.discard_head(),
            Self::History(s) => s.discard_head(),
            Self::Base(s) => s.discard_head(),
        }
    }
}

/// Execute a k-way merged scan across `chain` overlays (respecting `overlay_cutoffs`),
/// optional `as_of_gen` history, and base snapshot.
pub(crate) fn scan_merged_layers(
    snap: &Snapshot,
    base_snapshot: Option<&Snapshot>,
    chain: &[BranchId],
    overlay_cutoffs: &[Option<u64>],
    as_of_gen: u64,
    range: ScanRange<'_>,
    mut visit: impl FnMut(&[u8], &[u8]) -> Result<bool>,
) -> Result<()> {
    if range.is_empty() {
        return Ok(());
    }

    let mut layers = overlay_layers(snap, chain, overlay_cutoffs, range)?;
    let pinned_base = match base_snapshot {
        Some(base) if crate::view::effective_latest_gen(base)? == as_of_gen => Some(base),
        _ => None,
    };
    if pinned_base.is_none() && snap.may_contain_prefix(HIST) {
        let history = HistoryIter::new(snap, as_of_gen, range)?;
        if !history.is_exhausted() {
            layers.push(MergeLayer::History(history));
        }
    }
    let base_snap = pinned_base.unwrap_or(snap);
    let base = BaseRangeScanner::new(base_snap, range)?;
    if !base.is_exhausted() {
        layers.push(MergeLayer::Base(base));
    }

    merge_layers(layers, range.forward, |key, value| match value {
        Some(value) => visit(key, value),
        None => Ok(true),
    })
}

/// Stream only the resolved overlay chain, preserving explicit deletions.
pub fn scan_delta(
    snap: &Snapshot,
    view: &crate::View,
    range: ScanRange<'_>,
    visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<bool>,
) -> Result<()> {
    if range.is_empty() {
        return Ok(());
    }
    let layers = overlay_layers(snap, &view.chain, &view.overlay_cutoffs, range)?;
    merge_layers(layers, range.forward, visit)
}

fn choose_head<'a>(
    best: Option<(usize, &'a [u8])>,
    candidate: (usize, &'a [u8]),
    forward: bool,
) -> Option<(usize, &'a [u8])> {
    let Some((idx, key)) = best else {
        return Some(candidate);
    };
    let (next_idx, next) = candidate;
    let order = if forward {
        next.cmp(key)
    } else {
        key.cmp(next)
    };
    if order.then(next_idx.cmp(&idx)).is_lt() {
        Some(candidate)
    } else {
        best
    }
}

fn merge_layers(
    mut layers: Vec<MergeLayer<'_>>,
    forward: bool,
    mut visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<bool>,
) -> Result<()> {
    loop {
        // Defer history until the closest overlay/base key is known. Keep the
        // original layer index as the tie-breaker even though history runs last.
        let mut history = None;
        let mut best = None;
        for (idx, layer) in layers.iter_mut().enumerate() {
            match layer {
                MergeLayer::History(iter) => {
                    history = Some((idx, iter));
                    continue;
                }
                MergeLayer::Overlay(iter) => iter.ensure_buffered()?,
                MergeLayer::Base(iter) => iter.ensure_buffered()?,
            }
            if let Some(key) = layer.head_key() {
                best = choose_head(best, (idx, key), forward);
            }
        }
        if let Some((idx, iter)) = history {
            iter.ensure_through(best.map(|(_, key)| key))?;
            if let Some(key) = iter.head_key() {
                best = choose_head(best, (idx, key), forward);
            }
        }
        let Some((chosen_idx, _)) = best else {
            break;
        };
        let (left, right) = layers.split_at_mut(chosen_idx + 1);
        let chosen = &mut left[chosen_idx];
        let should_continue = {
            let Some((chosen_key, resolved_val)) = chosen.head_entry()? else {
                break;
            };
            for layer in right {
                if layer.head_key() == Some(chosen_key) {
                    layer.discard_head();
                }
            }
            visit(chosen_key, resolved_val)?
        };
        chosen.discard_head();
        if !should_continue {
            break;
        }
    }
    Ok(())
}

fn overlay_layers<'a>(
    snap: &'a Snapshot,
    chain: &[BranchId],
    overlay_cutoffs: &[Option<u64>],
    range: ScanRange<'a>,
) -> Result<Vec<MergeLayer<'a>>> {
    // Ordered from highest precedence (`chain[0]`) to lowest (`base`).
    let mut layers: Vec<MergeLayer<'_>> = Vec::with_capacity(chain.len() + 2);
    for (idx, bid) in chain.iter().enumerate() {
        let cutoff = overlay_cutoffs.get(idx).copied().flatten();
        let scanner = RangeScanner::new_at(snap, bid, cutoff, range)?;
        if !scanner.is_exhausted() {
            layers.push(MergeLayer::Overlay(scanner));
        }
    }

    Ok(layers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{View, keys, view::OverlaySnapshot};
    use contracts::branch::AsOfPoint;
    use std::time::Duration;
    use volume::{Limits, Store, device::Group};

    type Row = (Vec<u8>, Vec<u8>);

    fn scan(
        view: &View,
        snap: &Snapshot,
        forward: bool,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Vec<Row> {
        let mut rows = Vec::new();
        view.scan_merged_range(snap, b"k/", Some(b"k0"), after, forward, |k, v| {
            rows.push((k.to_vec(), v.to_vec()));
            Ok(rows.len() < limit)
        })
        .unwrap();
        rows
    }

    fn check_pages(store: &Store, cut: AsOfPoint, forward: bool, expected: &[Row]) -> usize {
        let pinned = OverlaySnapshot::open(store, &BranchId::main(), Some(cut)).unwrap();
        let snap = pinned.store_snapshot();
        let view = View::open_branch(snap, &BranchId::main(), Some(cut)).unwrap();
        let all = scan(&view, snap, forward, None, usize::MAX);
        assert_eq!(all, expected);
        history::VERSION_VISITS.set(0);
        let mut after = None;
        for row in &all {
            let page = if forward {
                pinned.scan_merged(b"k/", after, 1).unwrap()
            } else {
                scan(&view, snap, forward, after, 1)
            };
            assert_eq!(page, std::slice::from_ref(row));
            after = Some(row.0.as_slice());
        }
        assert!(scan(&view, snap, forward, after, 1).is_empty());
        history::VERSION_VISITS.get()
    }

    #[test]
    fn one_row_pages_bound_history_visits_at_latest_and_older_cuts() {
        for n in [64, 128] {
            let dir = tempfile::tempdir().unwrap();
            let group = Group::create_image(dir.path().join("paging.img"), 32 << 20).unwrap();
            let store = Store::new(
                group,
                Limits {
                    max_write_operations: 1024,
                    ..Limits::default()
                },
            )
            .unwrap();
            let mut latest = Vec::new();
            let mut older = Vec::new();
            store
                .transaction_wait(Duration::from_secs(5), |tx| {
                    tx.put(keys::HIST_GEN_MARKER, &keys::HIST_GEN_MARKER_VALUE)?;
                    tx.put(keys::MAIN_LAST_GEN, &3_u64.to_be_bytes())?;
                    for i in 0..n {
                        let key = format!("k/{i:03}").into_bytes();
                        let last = match i % 8 {
                            0 | 2 => 3,
                            1 => 2,
                            _ => 1,
                        };
                        for generation in 1..=last {
                            let change = if (i % 8 == 0 && generation == 3)
                                || (i % 8 == 1 && generation == 1)
                            {
                                keys::HistoryChangeKind::Delete
                            } else {
                                keys::HistoryChangeKind::Put
                            };
                            tx.put(
                                &keys::branch_hist_gen_key(generation, &key)?,
                                &change.encode(),
                            )?;
                        }
                        tx.put(
                            &keys::branch_hist_key(&key, 1)?,
                            &keys::encode_live_value(b"stale")?,
                        )?;
                        // Include history-only keys, suppressed base keys and multiple
                        // post-cut versions spanning the first reverse refill.
                        if i % 8 != 0 {
                            tx.put(&key, b"base")?;
                            latest.push((key.clone(), b"base".to_vec()));
                        }
                        match i % 8 {
                            0 | 2 => {
                                for (generation, value) in [(2, b"old"), (3, b"new")] {
                                    tx.put(
                                        &keys::branch_hist_key(&key, generation)?,
                                        &keys::encode_live_value(value)?,
                                    )?;
                                }
                                older.push((key, b"old".to_vec()));
                            }
                            1 => {
                                tx.put(&keys::branch_hist_key(&key, 2)?, &keys::encode_tombstone())?
                            }
                            _ => older.push((key, b"base".to_vec())),
                        }
                    }
                    Ok(())
                })
                .unwrap();
            for forward in [true, false] {
                let old_visits = check_pages(&store, AsOfPoint::Latest, forward, &latest);
                let mixed_visits = check_pages(&store, AsOfPoint::Generation(1), forward, &older);
                eprintln!("n={n} forward={forward} all_old={old_visits} mixed={mixed_visits}");
                // One initial row and two growing refills (1 + 2 + 4)
                // cover the lookahead for this repeating eight-key fixture.
                assert!(old_visits <= 7 * n);
                assert!(mixed_visits <= 7 * n);
                latest.reverse();
                older.reverse();
            }
        }
    }
}
