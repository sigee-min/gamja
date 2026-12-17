use parking_lot::{Condvar, Mutex};
use std::collections::HashMap;

#[derive(Default)]
struct KeySlot {
    locked: bool,
    waiters: usize,
}

/// Exact per-key mutual-exclusion table without cross-key hash-stripe collisions.
///
/// Entries exist only while locked or waited on, bounding memory to active
/// concurrent callers (`<= storage_workers`).
#[derive(Default)]
pub(crate) struct KeyedLockTable {
    state: Mutex<HashMap<String, KeySlot>>,
    changed: Condvar,
}

pub(crate) struct KeyedLockGuard<'a> {
    table: &'a KeyedLockTable,
    key: String,
}

impl KeyedLockTable {
    pub(crate) fn lock(&self, key: &str) -> KeyedLockGuard<'_> {
        let mut map = self.state.lock();
        loop {
            if let Some(slot) = map.get_mut(key) {
                if !slot.locked {
                    slot.locked = true;
                    return KeyedLockGuard {
                        table: self,
                        key: key.to_owned(),
                    };
                }
                slot.waiters += 1;
                self.changed.wait(&mut map);
                if let Some(slot) = map.get_mut(key) {
                    slot.waiters -= 1;
                    if !slot.locked {
                        slot.locked = true;
                        return KeyedLockGuard {
                            table: self,
                            key: key.to_owned(),
                        };
                    }
                }
            } else {
                map.insert(
                    key.to_owned(),
                    KeySlot {
                        locked: true,
                        waiters: 0,
                    },
                );
                return KeyedLockGuard {
                    table: self,
                    key: key.to_owned(),
                };
            }
        }
    }

    pub(crate) fn try_lock(&self, key: &str) -> Option<KeyedLockGuard<'_>> {
        let mut map = self.state.lock();
        if let Some(slot) = map.get_mut(key) {
            if slot.locked {
                return None;
            }
            slot.locked = true;
            return Some(KeyedLockGuard {
                table: self,
                key: key.to_owned(),
            });
        }
        map.insert(
            key.to_owned(),
            KeySlot {
                locked: true,
                waiters: 0,
            },
        );
        Some(KeyedLockGuard {
            table: self,
            key: key.to_owned(),
        })
    }

}

impl Drop for KeyedLockGuard<'_> {
    fn drop(&mut self) {
        let mut map = self.table.state.lock();
        if let Some(slot) = map.get_mut(&self.key) {
            slot.locked = false;
            if slot.waiters == 0 {
                map.remove(&self.key);
            } else {
                self.table.changed.notify_all();
            }
        }
    }
}

