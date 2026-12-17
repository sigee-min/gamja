//! Prefix and full-range scan execution merging persisted B-tree cursors with delta overlays.

use std::ops::Bound;

use super::{
    ALLOCATION_OVERHEAD, Scan,
    cursor::{
        PrefixScanState, finalize_scan, is_bounded_range_empty, materialize_candidate,
        merge_scan_rows, next_row, next_row_where, prefix_overlay_iter, push_scan_row,
        reserve_scan_lease, retain_row, validate_scan_bounds,
    },
};
use crate::{
    Result,
    budget::Class,
    page::PageRead,
    transaction::{Inner, Row, delta_overlay::OverlaySnapshot, read::Snapshot},
    tree::{self, Tree},
};

pub(in crate::transaction) fn collect_scan_prefix(
    snapshot: &Snapshot,
    prefix: &[u8],
    cursor: Option<&[u8]>,
    opposite: Bound<&[u8]>,
    reverse: bool,
    limit: usize,
) -> Result<Scan> {
    let filter = &snapshot.filter;
    let overlay = &snapshot.overlay;
    let inner = &snapshot.inner;
    validate_scan_bounds(
        prefix,
        cursor,
        opposite,
        limit,
        "raw scan must contain 1..=128 entries",
    )?;
    let tree_may_have = if prefix.is_empty() {
        !filter.is_empty()
    } else {
        filter.may_contain_prefix(prefix)
    };
    let empty_range = is_bounded_range_empty(prefix, cursor, opposite, reverse);
    if empty_range || (!overlay.has_live_prefix(prefix) && !tree_may_have) {
        let lease = inner.reserve(ALLOCATION_OVERHEAD, Class::General)?;
        return Ok(Scan {
            page: tree::ScanPage {
                entries: Vec::new(),
                next_cursor: None,
            },
            _lease: lease,
        });
    }

    let mut lease = reserve_scan_lease(inner, limit)?;
    let mut entries = Vec::with_capacity(limit);
    let max_result_bytes = inner.budget.limits().max_result_bytes;
    let mut state = PrefixScanState {
        prefix,
        cursor,
        opposite,
        reverse,
        limit,
        max_result_bytes,
        lease: &mut lease,
        entries: &mut entries,
    };

    let more = if !tree_may_have {
        scan_prefix_overlay_only(inner, overlay, &mut state)?
    } else if overlay.is_empty() {
        scan_prefix_tree_only(snapshot, &mut state)?
    } else {
        scan_prefix_merged(snapshot, &mut state)?
    };

    finalize_scan(lease, entries, more, max_result_bytes)
}

fn scan_prefix_overlay_only(
    inner: &Inner,
    overlay: &OverlaySnapshot,
    state: &mut PrefixScanState<'_>,
) -> Result<bool> {
    let mut overlay_iter = prefix_overlay_iter(
        overlay,
        state.prefix,
        state.cursor,
        state.opposite,
        state.reverse,
    );
    while state.entries.len() < state.limit {
        let Some((key, value)) = overlay_iter.next() else {
            break;
        };
        let row = retain_row(inner, key, value)?;
        push_scan_row(state.lease, state.entries, row, state.max_result_bytes)?;
    }
    Ok(state.entries.len() == state.limit && overlay_iter.next().is_some())
}

fn scan_prefix_tree_only(snapshot: &Snapshot, state: &mut PrefixScanState<'_>) -> Result<bool> {
    let mut cursor = if state.reverse {
        snapshot
            .tree
            .cursor_prefix_reverse(state.prefix, state.cursor)?
    } else {
        snapshot.tree.cursor_prefix(state.prefix, state.cursor)?
    };
    while state.entries.len() < state.limit {
        let Some(candidate) =
            cursor
                .next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |_| true)?
        else {
            break;
        };
        let row = materialize_candidate(snapshot, &snapshot.inner, candidate)?;
        push_scan_row(state.lease, state.entries, row, state.max_result_bytes)?;
    }
    Ok(state.entries.len() == state.limit
        && cursor
            .next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |_| true)?
            .is_some())
}

fn scan_prefix_merged(snapshot: &Snapshot, state: &mut PrefixScanState<'_>) -> Result<bool> {
    let overlay = &snapshot.overlay;
    let inner = &snapshot.inner;
    let mut cursor = if state.reverse {
        snapshot
            .tree
            .cursor_prefix_reverse(state.prefix, state.cursor)?
    } else {
        snapshot.tree.cursor_prefix(state.prefix, state.cursor)?
    };
    let overlay_iter = prefix_overlay_iter(
        overlay,
        state.prefix,
        state.cursor,
        state.opposite,
        state.reverse,
    );
    let next_stored = |cur: &mut tree::Cursor| -> Result<Option<tree::RowCandidate>> {
        cur.next_bounded_candidate_where(snapshot, state.prefix, state.opposite, |key| {
            !overlay.contains_key(key)
        })
    };
    let already_more = merge_scan_rows(
        inner,
        overlay_iter,
        || next_stored(&mut cursor),
        |c| c.key.as_slice(),
        |c| materialize_candidate(snapshot, inner, c),
        state.reverse,
        state.limit,
        state.max_result_bytes,
        state.lease,
        state.entries,
    )?;
    Ok(already_more || (state.entries.len() == state.limit && next_stored(&mut cursor)?.is_some()))
}

pub(in crate::transaction) fn collect_scan(
    tree: &Tree,
    overlay: &OverlaySnapshot,
    reader: &impl PageRead,
    inner: &Inner,
    after: Option<&[u8]>,
    limit: usize,
    reverse: bool,
) -> Result<Scan> {
    validate_scan_bounds(
        &[],
        after,
        Bound::Unbounded,
        limit,
        "raw scan must contain 1..=128 entries",
    )?;
    let max_result_bytes = inner.budget.limits().max_result_bytes;
    let mut lease = reserve_scan_lease(inner, limit)?;
    let mut entries = Vec::with_capacity(limit);
    let mut cursor = if reverse {
        tree.cursor_reverse(after)?
    } else {
        tree.cursor(after)?
    };
    let more = if overlay.is_empty() {
        while entries.len() < limit {
            let Some(row) = next_row(reader, inner, &mut cursor)? else {
                break;
            };
            push_scan_row(&mut lease, &mut entries, row, max_result_bytes)?;
        }
        entries.len() == limit && next_row(reader, inner, &mut cursor)?.is_some()
    } else {
        let already_more = merge_scan_rows(
            inner,
            overlay.range_scan(after, reverse),
            || next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key)),
            Row::key,
            Ok,
            reverse,
            limit,
            max_result_bytes,
            &mut lease,
            &mut entries,
        )?;
        already_more
            || (entries.len() == limit
                && next_row_where(reader, inner, &mut cursor, |key| !overlay.contains_key(key))?
                    .is_some())
    };
    finalize_scan(lease, entries, more, max_result_bytes)
}
