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

