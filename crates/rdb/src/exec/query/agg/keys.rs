//! Dynamically growing open-addressed SQL key index for `GROUP BY` and `DISTINCT`.

use crate::expr::{cast::hash_sql_key, probe_slots};
use contracts::rdb::RdbValue;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};

/// Collision-safe index mapping SQL key hashes to stable row/group positions.
pub(in crate::exec::query) struct KeyIndex {
    hasher: RandomState,
    slots: Vec<(u64, usize)>,
    len: usize,
}

impl KeyIndex {
    pub(in crate::exec::query) fn new() -> Self {
        Self {
            hasher: RandomState::new(),
            slots: Vec::new(),
            len: 0,
        }
    }

    pub(in crate::exec::query) fn hash<'a>(
        &self,
        vals: impl ExactSizeIterator<Item = &'a RdbValue>,
    ) -> u64 {
        let mut h = self.hasher.build_hasher();
        vals.len().hash(&mut h);
        for v in vals {
            hash_sql_key(v, &mut h);
        }
        h.finish()
    }

    pub(in crate::exec::query) fn probe(
        &mut self,
        hash: u64,
        mut matches: impl FnMut(usize) -> bool,
    ) -> Result<usize, usize> {
        if self.len * 2 >= self.slots.len() {
            let cap = (self.slots.len() * 2).max(16);
            let mut grown = vec![(0, usize::MAX); cap];
            for &(h, idx) in &self.slots {
                if idx != usize::MAX {
                    let (s, ()) =
                        probe_slots(&grown, h, |slot| (slot.1 == usize::MAX).then_some(()));
                    grown[s] = (h, idx);
                }
            }
            self.slots = grown;
        }
        let (pos, found) = probe_slots(&self.slots, hash, |&(h, idx)| {
            if idx == usize::MAX {
                Some(None)
            } else {
                (h == hash && matches(idx)).then_some(Some(idx))
            }
        });
        found.ok_or(pos)
    }

    pub(in crate::exec::query) fn insert(&mut self, slot: usize, hash: u64, idx: usize) {
        self.slots[slot] = (hash, idx);
        self.len += 1;
    }
}
