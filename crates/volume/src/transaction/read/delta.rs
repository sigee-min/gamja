//! Prefix delta diffing between two pinned [`Snapshot`] views.

use std::{cmp::Ordering, sync::Arc};

use super::{Snapshot, get_value_with, reserve_cursor};
use crate::{Error, Result, transaction::Inner, tree};

impl Snapshot {
    /// Stream changed and removed rows strictly below a prefix, using immutable
    /// page addresses and value descriptors to skip shared subtrees and unchanged
    /// payloads. Both views must be pinned in this Store. Callback slices remain
    /// valid only during the call.
    pub fn visit_prefix_changes(
        &self,
        previous: &Self,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        self.check_pin()?;
        previous.check_pin()?;
        if !Arc::ptr_eq(&self.inner, &previous.inner) || previous.generation() > self.generation() {
            return Err(Error::InvalidArgument(
                "delta needs ordered snapshots of the same Store".into(),
            ));
        }
        if prefix.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("tree key exceeds 8192 bytes".into()));
        }
        let _old_cursor = reserve_cursor(&self.inner)?;
        let _new_cursor = reserve_cursor(&self.inner)?;
        let _row = self.reserve_memory(tree::MAX_VALUE_BYTES)?;
        if previous.overlay.is_empty() && self.overlay.is_empty() {
            return previous
                .tree
                .visit_prefix_changes(previous, &self.tree, self, prefix, visit);
        }
        self.visit_prefix_changes_with_overlay(previous, prefix, &mut visit)
    }

    fn visit_prefix_changes_with_overlay(
        &self,
        previous: &Self,
        prefix: &[u8],
        visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let mut overlay_deltas = self
            .overlay
            .prefix_deltas_after(&previous.overlay, prefix)
            .peekable();
        if previous.root() != self.root() {
            previous.tree.visit_prefix_changes(
                previous,
                &self.tree,
                self,
                prefix,
                |tree_key, tree_curr_val| {
                    while let Some(&(ov_key, _, _)) = overlay_deltas.peek() {
                        match ov_key.cmp(tree_key) {
                            Ordering::Less => {
                                let Some((key, prev_ov, curr_ov)) = overlay_deltas.next() else {
                                    break;
                                };
                                emit_overlay_delta(
                                    self, previous, None, key, prev_ov, curr_ov, visit,
                                )?;
                            }
                            Ordering::Equal => {
                                if let Some((key, prev_ov, curr_ov)) = overlay_deltas.next() {
                                    return emit_overlay_delta(
                                        self,
                                        previous,
                                        Some(tree_curr_val),
                                        key,
                                        prev_ov,
                                        curr_ov,
                                        visit,
                                    );
                                }
                                break;
                            }
                            Ordering::Greater => break,
                        }
                    }
                    visit(tree_key, tree_curr_val)
                },
            )?;
        }
        for (key, prev_ov, curr_ov) in overlay_deltas {
            emit_overlay_delta(self, previous, None, key, prev_ov, curr_ov, visit)?;
        }
        Ok(())
    }
}

fn emit_overlay_delta(
    curr_snap: &Snapshot,
    prev_snap: &Snapshot,
    tree_curr_val: Option<Option<&[u8]>>,
    key: &[u8],
    prev_ov: Option<Option<&[u8]>>,
    curr_ov: Option<Option<&[u8]>>,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    match (prev_ov, curr_ov) {
        (Some(prev_val), Some(curr_val)) => {
            if prev_val != curr_val {
                visit(key, curr_val)?;
            }
            Ok(())
        }
        (None, Some(curr_val)) => {
            emit_diff_against_prev_tree(prev_snap, &curr_snap.inner, key, curr_val, visit)
        }
        (Some(prev_val), None) => match tree_curr_val {
            Some(curr_val) => {
                if prev_val != curr_val {
                    visit(key, curr_val)?;
                }
                Ok(())
            }
            None => emit_diff_against_curr_tree(curr_snap, key, prev_val, visit),
        },
        (None, None) => Ok(()),
    }
}

fn emit_diff_against_prev_tree(
    prev_snap: &Snapshot,
    inner: &Inner,
    key: &[u8],
    curr_val: Option<&[u8]>,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    let changed = match get_value_with(&prev_snap.tree, prev_snap, inner, key, |prev_bytes| {
        Ok(curr_val != Some(prev_bytes))
    })? {
        Some(differs) => differs,
        None => curr_val.is_some(),
    };
    if changed {
        visit(key, curr_val)?;
    }
    Ok(())
}

fn emit_diff_against_curr_tree(
    curr_snap: &Snapshot,
    key: &[u8],
    prev_val: Option<&[u8]>,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    let mut found_in_tree = false;
    get_value_with(
        &curr_snap.tree,
        curr_snap,
        &curr_snap.inner,
        key,
        |curr_bytes| {
            found_in_tree = true;
            if prev_val != Some(curr_bytes) {
                visit(key, Some(curr_bytes))?;
            }
            Ok(())
        },
    )?;
    if !found_in_tree && prev_val.is_some() {
        visit(key, None)?;
    }
    Ok(())
}
