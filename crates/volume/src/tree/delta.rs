//! Merge immutable row descriptors from two roots of the same address space.
use super::{
    Cursor, Tree,
    node::{Entry, Key, Value},
    validate_key,
};
use crate::{Result, page::PageRead};
use std::cmp::Ordering;

impl Tree {
    /// Visit the descendants of a prefix that changed between two pinned roots.
    /// The prefix key itself is excluded. Addresses must have the same identity across readers.
    pub(crate) fn visit_prefix_changes<A: PageRead + ?Sized, B: PageRead + ?Sized>(
        &self,
        before: &A,
        next: &Self,
        after: &B,
        prefix: &[u8],
        mut visit: impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        validate_key(prefix)?;
        if self.root() == next.root() {
            return Ok(());
        }
        let mut old = self.cursor(Some(prefix))?;
        let mut new = next.cursor(Some(prefix))?;
        let mut left = next_row(&mut old, before, prefix)?;
        let mut right = next_row(&mut new, after, prefix)?;
        let mut pending_unverified: Vec<Key> = Vec::new();
        loop {
            match (left.take(), right.take()) {
                (None, None) => break,
                (Some(mut row), None) => {
                    if !verify_pending(&mut pending_unverified, after, prefix)?
                        || !row.check_prefix(before, prefix)?
                    {
                        break;
                    }
                    let key = row.key_bytes(before)?;
                    visit(key, None)?;
                    left = next_row(&mut old, before, prefix)?;
                }
                (None, Some(mut row)) => {
                    if !verify_pending(&mut pending_unverified, after, prefix)?
                        || !row.check_prefix(after, prefix)?
                    {
                        break;
                    }
                    row.visit_value(after, &mut visit)?;
                    right = next_row(&mut new, after, prefix)?;
                }
                (Some(mut left_row), Some(mut right_row)) => {
                    if left_row.entry.key == right_row.entry.key {
                        let proven_in_prefix = left_row.in_prefix || right_row.in_prefix;
                        if proven_in_prefix {
                            pending_unverified.clear();
                            left_row.in_prefix = true;
                            right_row.in_prefix = true;
                        }
                        if left_row.entry.value != right_row.entry.value {
                            if !verify_pending(&mut pending_unverified, after, prefix)? {
                                break;
                            }
                            if left_row.in_prefix && left_row.resolved.is_some() {
                                if let Some(key) = left_row.resolved.as_deref() {
                                    visit_value(after, key, &right_row.entry.value, &mut visit)?;
                                }
                            } else {
                                if !right_row.check_prefix(after, prefix)? {
                                    break;
                                }
                                right_row.visit_value(after, &mut visit)?;
                            }
                        } else if !proven_in_prefix {
                            if old.at_end() && new.at_end() {
                                break;
                            }
                            if old.leaf_is_empty() || new.leaf_is_empty() {
                                if !verify_pending(&mut pending_unverified, after, prefix)?
                                    || !right_row.check_prefix(after, prefix)?
                                {
                                    break;
                                }
                            } else {
                                pending_unverified.push(right_row.entry.key);
                                left = next_row(&mut old, before, prefix)?;
                                right = next_row(&mut new, after, prefix)?;
                                continue;
                            }
                        }
                        old.skip_shared(before, &mut new, after)?;
                        left = next_row(&mut old, before, prefix)?;
                        right = next_row(&mut new, after, prefix)?;
                        continue;
                    }
                    if !verify_pending(&mut pending_unverified, after, prefix)? {
                        break;
                    }
                    let left_ok = left_row.check_prefix(before, prefix)?;
                    let right_ok = right_row.check_prefix(after, prefix)?;
                    match (left_ok, right_ok) {
                        (false, false) => break,
                        (true, false) => {
                            let key = left_row.key_bytes(before)?;
                            visit(key, None)?;
                            left = next_row(&mut old, before, prefix)?;
                        }
                        (false, true) => {
                            right_row.visit_value(after, &mut visit)?;
                            right = next_row(&mut new, after, prefix)?;
                        }
                        (true, true) => {
                            let ordering =
                                left_row.key_bytes(before)?.cmp(right_row.key_bytes(after)?);
                            match ordering {
                                Ordering::Less => {
                                    let key = left_row.key_bytes(before)?;
                                    visit(key, None)?;
                                    right = Some(right_row);
                                    left = next_row(&mut old, before, prefix)?;
                                }
                                Ordering::Greater => {
                                    right_row.visit_value(after, &mut visit)?;
                                    left = Some(left_row);
                                    right = next_row(&mut new, after, prefix)?;
                                }
                                Ordering::Equal => {
                                    if left_row.entry.value != right_row.entry.value {
                                        right_row.visit_value(after, &mut visit)?;
                                    }
                                    old.skip_shared(before, &mut new, after)?;
                                    left = next_row(&mut old, before, prefix)?;
                                    right = next_row(&mut new, after, prefix)?;
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

struct PendingRow {
    entry: Entry,
    resolved: Option<Vec<u8>>,
    in_prefix: bool,
}

impl PendingRow {
    fn from_entry(entry: Entry, prefix: &[u8], proven_in_prefix: bool) -> Option<Self> {
        let in_prefix = match &entry.key {
            Key::Inline(bytes) => {
                if !bytes.as_slice().starts_with(prefix) {
                    return None;
                }
                true
            }
            Key::External { .. } => proven_in_prefix || prefix.is_empty(),
        };
        Some(Self {
            entry,
            resolved: None,
            in_prefix,
        })
    }

    fn key_bytes<R: PageRead + ?Sized>(&mut self, reader: &R) -> Result<&[u8]> {
        resolve_key(&self.entry.key, &mut self.resolved, reader)
    }

    fn check_prefix<R: PageRead + ?Sized>(&mut self, reader: &R, prefix: &[u8]) -> Result<bool> {
        if self.in_prefix {
            return Ok(true);
        }
        let matches = self.key_bytes(reader)?.starts_with(prefix);
        self.in_prefix = matches;
        Ok(matches)
    }

    fn visit_value<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let key = resolve_key(&self.entry.key, &mut self.resolved, reader)?;
        visit_value(reader, key, &self.entry.value, visit)
    }
}

fn resolve_key<'a, R: PageRead + ?Sized>(
    key: &'a Key,
    slot: &'a mut Option<Vec<u8>>,
    reader: &R,
) -> Result<&'a [u8]> {
    match key {
        Key::Inline(bytes) => Ok(bytes.as_slice()),
        external => match slot {
            Some(bytes) => Ok(bytes.as_slice()),
            None => Ok(slot.insert(external.read(reader)?).as_slice()),
        },
    }
}

fn visit_value<R: PageRead + ?Sized>(
    reader: &R,
    key: &[u8],
    value: &Value,
    visit: &mut impl FnMut(&[u8], Option<&[u8]>) -> Result<()>,
) -> Result<()> {
    match value {
        Value::Inline(bytes) => visit(key, Some(bytes.as_slice())),
        external => visit(key, Some(&external.read(reader)?)),
    }
}

fn verify_pending<R: PageRead + ?Sized>(
    pending: &mut Vec<Key>,
    reader: &R,
    prefix: &[u8],
) -> Result<bool> {
    for key in pending.drain(..) {
        if !key.read(reader)?.starts_with(prefix) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn next_row<R: PageRead + ?Sized>(
    cursor: &mut Cursor,
    reader: &R,
    prefix: &[u8],
) -> Result<Option<PendingRow>> {
    let Some(entry) = cursor.next_entry(reader)? else {
        return Ok(None);
    };
    let proven = cursor.last_entry_prefix_state(prefix);
    if proven == Some(false) {
        return Ok(None);
    }
    Ok(PendingRow::from_entry(entry, prefix, proven == Some(true)))
}

