//! Borrowed-key RHS equijoin lookup table with duplicate chains and memory-budget accounting.

use crate::exec::transaction::StatementSession;
use contracts::rdb::{RdbColumnType, RdbResult, RdbValue};
use std::{
    collections::{
        HashMap,
        hash_map::{Entry, RandomState},
    },
    hash::BuildHasher,
    mem::size_of,
};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) enum JoinKey<'a> {
    Bool(bool),
    Int(i64),
    Text(&'a str),
    Bytea(&'a [u8]),
    Uuid(&'a [u8; 16]),
    Timestamp(i64),
}

struct MultiEntry {
    hash: u64,
    head: u32,
    tail: u32,
}

#[derive(Clone, Copy)]
struct LookupBudget {
    base_bytes: usize,
    max_rows: usize,
    max_bytes: usize,
}

struct MultiKeyMap<'a> {
    key_width: usize,
    hasher: RandomState,
    keys: Vec<JoinKey<'a>>,
    entries: Vec<MultiEntry>,
    slots: Vec<u32>,
}

impl<'a> MultiKeyMap<'a> {
    fn new(key_width: usize) -> Self {
        Self {
            key_width,
            hasher: RandomState::new(),
            keys: Vec::new(),
            entries: Vec::new(),
            slots: Vec::new(),
        }
    }

    fn allocated_bytes(&self) -> usize {
        self.keys
            .capacity()
            .saturating_mul(size_of::<JoinKey<'a>>())
            .saturating_add(
                self.entries
                    .capacity()
                    .saturating_mul(size_of::<MultiEntry>()),
            )
            .saturating_add(self.slots.capacity().saturating_mul(size_of::<u32>()))
    }

    fn key_at(&self, idx: usize) -> &[JoinKey<'a>] {
        let start = idx * self.key_width;
        &self.keys[start..start + self.key_width]
    }

    fn find_empty_slot(&self, hash: u64) -> usize {
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        while self.slots[pos] != u32::MAX {
            pos = (pos + 1) & mask;
        }
        pos
    }

    fn probe(&self, hash: u64, key: &[JoinKey<'_>]) -> (usize, Option<u32>) {
        let mask = self.slots.len() - 1;
        let mut pos = (hash as usize) & mask;
        loop {
            let idx = self.slots[pos];
            if idx == u32::MAX {
                return (pos, None);
            }
            if self.entries[idx as usize].hash == hash && self.key_at(idx as usize) == key {
                return (pos, Some(idx));
            }
            pos = (pos + 1) & mask;
        }
    }

    fn head(&self, key: &[JoinKey<'_>]) -> Option<u32> {
        if key.len() != self.key_width || self.slots.is_empty() {
            return None;
        }
        let hash = self.hasher.hash_one(key);
        self.probe(hash, key)
            .1
            .map(|idx| self.entries[idx as usize].head)
    }

    fn grow_for_insert(&mut self, budget: LookupBudget) -> Option<bool> {
        let next_len = self.entries.len() + 1;
        let next_keys_len = self.keys.len().checked_add(self.key_width)?;
        let need_entries = next_len > self.entries.capacity();
        let need_keys = next_keys_len > self.keys.capacity();
        let need_slots = next_len.checked_mul(2).is_none_or(|n| n > self.slots.len());
        if !need_entries && !need_keys && !need_slots {
            return Some(false);
        }

        let entries_cap = if need_entries {
            self.entries
                .capacity()
                .saturating_mul(2)
                .clamp(budget.max_rows.min(16), budget.max_rows)
                .max(next_len)
        } else {
            self.entries.capacity()
        };
        let keys_cap = if need_keys {
            entries_cap.checked_mul(self.key_width)?
        } else {
            self.keys.capacity()
        };
        let slots_cap = if need_slots {
            entries_cap
                .checked_mul(2)
                .and_then(usize::checked_next_power_of_two)?
        } else {
            self.slots.capacity()
        };

        let projected = budget
            .base_bytes
            .checked_add(keys_cap.checked_mul(size_of::<JoinKey<'a>>())?)?
            .checked_add(entries_cap.checked_mul(size_of::<MultiEntry>())?)?
            .checked_add(slots_cap.checked_mul(size_of::<u32>())?)?;
        if projected > budget.max_bytes {
            return None;
        }

        if need_keys {
            self.keys
                .try_reserve_exact(keys_cap.saturating_sub(self.keys.len()))
                .ok()?;
        }
        if need_entries {
            self.entries
                .try_reserve_exact(entries_cap.saturating_sub(self.entries.len()))
                .ok()?;
        }
        if need_slots {
            // Release old slots first so peak matches the projected table size.
            self.slots = Vec::new();
            let mut slots = Vec::new();
            slots.try_reserve_exact(slots_cap).ok()?;
            slots.resize(slots_cap, u32::MAX);
            self.slots = slots;
            for (idx, entry) in self.entries.iter().enumerate() {
                let pos = self.find_empty_slot(entry.hash);
                self.slots[pos] = idx as u32;
            }
        }
        budget
            .base_bytes
            .checked_add(self.allocated_bytes())
            .is_some_and(|b| b <= budget.max_bytes)
            .then_some(need_slots)
    }

    fn insert(
        &mut self,
        key: &[JoinKey<'a>],
        ri: u32,
        next: &mut [u32],
        budget: LookupBudget,
    ) -> bool {
        debug_assert_eq!(key.len(), self.key_width);
        let hash = self.hasher.hash_one(key);
        let mut slot_pos = 0;
        if !self.slots.is_empty() {
            let (pos, existing) = self.probe(hash, key);
            if let Some(idx) = existing {
                let entry = &mut self.entries[idx as usize];
                next[entry.tail as usize] = ri;
                entry.tail = ri;
                return true;
            }
            slot_pos = pos;
        }
        let Some(rebuilt) = self.grow_for_insert(budget) else {
            return false;
        };
        if rebuilt {
            slot_pos = self.find_empty_slot(hash);
        }
        let idx = self.entries.len() as u32;
        self.keys.extend_from_slice(key);
        self.entries.push(MultiEntry {
            hash,
            head: ri,
            tail: ri,
        });
        self.slots[slot_pos] = idx;
        true
    }
}

enum RhsKeyMap<'a> {
    Single(HashMap<JoinKey<'a>, (u32, u32)>),
    Multi(MultiKeyMap<'a>),
}

pub(super) struct RhsLookup<'a> {
    pub(super) pairs: Vec<(usize, usize)>,
    map: RhsKeyMap<'a>,
    pub(super) next: Vec<u32>,
}

impl RhsLookup<'_> {
    pub(super) fn head(&self, key: &[JoinKey<'_>]) -> Option<u32> {
        match &self.map {
            RhsKeyMap::Single(m) => m.get(key.first()?).map(|&(h, _)| h),
            RhsKeyMap::Multi(m) => m.head(key),
        }
    }
}

pub(super) fn extract_row_key<'a, 'b>(
    row: &'a [RdbValue],
    col_types: &[RdbColumnType],
    pairs: &[(usize, usize)],
    use_lhs: bool,
    buf: &'b mut Vec<JoinKey<'a>>,
) -> Result<Option<&'b [JoinKey<'a>]>, ()> {
    use RdbColumnType as T;
    use RdbValue as V;
    buf.clear();
    for &(l, r) in pairs {
        let idx = if use_lhs { l } else { r };
        let key = match (row.get(idx).ok_or(())?, col_types.get(idx).ok_or(())?) {
            (V::Null, _) => return Ok(None),
            (V::Bool(b), T::Bool) => JoinKey::Bool(*b),
            (V::Int2(n), T::Int2 | T::Int4 | T::Int8) => JoinKey::Int(i64::from(*n)),
            (V::Int4(n), T::Int2 | T::Int4 | T::Int8) => JoinKey::Int(i64::from(*n)),
            (V::Int8(n), T::Int2 | T::Int4 | T::Int8) => JoinKey::Int(*n),
            (V::Text(s), T::Text) => JoinKey::Text(s),
            (V::Bytea(b), T::Bytea) => JoinKey::Bytea(b),
            (V::Uuid(u), T::Uuid) => JoinKey::Uuid(u),
            (V::Timestamp(u) | V::Timestamptz(u), T::Timestamp | T::Timestamptz) => {
                JoinKey::Timestamp(*u)
            }
            _ => return Err(()),
        };
        buf.push(key);
    }
    Ok(Some(buf.as_slice()))
}

pub(super) fn build_rhs_lookup<'a>(
    rhs_rows: &'a [Vec<RdbValue>],
    rhs_col_types: &[RdbColumnType],
    pairs: Vec<(usize, usize)>,
    has_right_flags: bool,
    max_query_bytes: usize,
    session: &StatementSession<'_>,
) -> RdbResult<Option<RhsLookup<'a>>> {
    if rhs_rows.len() >= u32::MAX as usize {
        return Ok(None);
    }
    let right_flag_bytes = rhs_rows.len().saturating_mul(usize::from(has_right_flags));
    let base_bytes_for = |next_len: usize, key_len: usize| {
        next_len
            .checked_mul(size_of::<u32>())?
            .checked_add(right_flag_bytes)?
            .checked_add(key_len.checked_mul(size_of::<JoinKey<'a>>())?)
            .filter(|&b| b <= max_query_bytes)
    };
    if base_bytes_for(rhs_rows.len(), pairs.len()).is_none() {
        return Ok(None);
    }
    let mut next = Vec::new();
    if next.try_reserve_exact(rhs_rows.len()).is_err() {
        return Ok(None);
    }
    next.resize(rhs_rows.len(), u32::MAX);
    let mut key_buf = Vec::new();
    if key_buf.try_reserve_exact(pairs.len()).is_err() {
        return Ok(None);
    }
    let Some(base_bytes) = base_bytes_for(next.capacity(), key_buf.capacity()) else {
        return Ok(None);
    };
    let entry_bytes = size_of::<(JoinKey<'a>, (u32, u32))>().saturating_mul(2);
    let mut used = base_bytes;
    let budget = LookupBudget {
        base_bytes,
        max_rows: rhs_rows.len(),
        max_bytes: max_query_bytes,
    };
    let mut map = if pairs.len() == 1 {
        RhsKeyMap::Single(HashMap::new())
    } else {
        RhsKeyMap::Multi(MultiKeyMap::new(pairs.len()))
    };

    for (ri, rrow) in rhs_rows.iter().enumerate() {
        session.check_timeout()?;
        let Ok(key_opt) = extract_row_key(rrow, rhs_col_types, &pairs, false, &mut key_buf) else {
            return Ok(None);
        };
        let Some(key_slice) = key_opt else {
            continue;
        };
        let ri = ri as u32;
        match &mut map {
            RhsKeyMap::Single(m) => match m.entry(key_slice[0]) {
                Entry::Occupied(mut e) => {
                    let (_, tail) = e.get_mut();
                    next[*tail as usize] = ri;
                    *tail = ri;
                }
                Entry::Vacant(e) => {
                    used = used.saturating_add(entry_bytes);
                    if used > max_query_bytes {
                        return Ok(None);
                    }
                    e.insert((ri, ri));
                }
            },
            RhsKeyMap::Multi(m) => {
                if !m.insert(key_slice, ri, &mut next, budget) {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(RhsLookup { pairs, map, next }))
}
