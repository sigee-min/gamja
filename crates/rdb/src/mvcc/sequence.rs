//! Recovery and allocation of the MVCC commit sequence and store NUMERIC key-format admission.
use super::TxManager;
use crate::storage::{
    branch_io::read_persisted_commit_seq_snap, key_format::check_store_numeric_key_format,
};
use contracts::rdb::{RdbError, RdbResult};
use parking_lot::{Condvar, Mutex, RwLock};
use std::{
    collections::HashMap,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
};
use volume::Store;

const OBSERVED_STORES_PRUNE_MIN: usize = 1024;

struct StoreAdmissionEntry {
    store: Weak<Store>,
    state: Arc<AdmissionState>,
}

#[derive(Default)]
struct AdmissionFlight {
    approved: bool,
    in_flight: bool,
    last_error: Option<RdbError>,
}

struct AdmissionState {
    approved: AtomicBool,
    flight: Mutex<AdmissionFlight>,
    cv: Condvar,
}

impl AdmissionState {
    fn new() -> Self {
        Self {
            approved: AtomicBool::new(false),
            flight: Mutex::new(AdmissionFlight::default()),
            cv: Condvar::new(),
        }
    }
}

struct ObservedStoresInner {
    entries: HashMap<usize, StoreAdmissionEntry>,
    next_prune: usize,
}

/// Live-store admission registry keyed by `Arc<Store>` address and guarded by `Weak<Store>`.
///
/// While a `Weak<Store>` remains in `entries`, the allocator cannot reuse that `Arc`'s address,
/// so a newly allocated store can never alias a dropped store's approval. Live entries are never
/// evicted; only dropped entries (`strong_count() == 0`) are pruned lazily. No strong reference
/// pins any `Store`, and no table lock is held across disk I/O.
pub(super) struct ObservedStores {
    inner: RwLock<ObservedStoresInner>,
}

impl ObservedStores {
    pub(super) fn new() -> Self {
        Self {
            inner: RwLock::new(ObservedStoresInner {
                entries: HashMap::new(),
                next_prune: OBSERVED_STORES_PRUNE_MIN,
            }),
        }
    }

    fn get_or_insert(&self, store: &Arc<Store>) -> Option<Arc<AdmissionState>> {
        let ptr_key = Arc::as_ptr(store) as usize;
        {
            let table = self.inner.read();
            if let Some(entry) = table.entries.get(&ptr_key)
                && entry.store.strong_count() > 0
            {
                if entry.state.approved.load(Ordering::Acquire) {
                    return None;
                }
                return Some(Arc::clone(&entry.state));
            }
        }
        let mut table = self.inner.write();
        if let Some(entry) = table.entries.get(&ptr_key)
            && entry.store.strong_count() > 0
        {
            if entry.state.approved.load(Ordering::Acquire) {
                return None;
            }
            return Some(Arc::clone(&entry.state));
        }
        if table.entries.len() >= table.next_prune {
            table.entries.retain(|_, e| e.store.strong_count() > 0);
            table.next_prune = table
                .entries
                .len()
                .saturating_mul(2)
                .max(OBSERVED_STORES_PRUNE_MIN);
        }
        let state = Arc::new(AdmissionState::new());
        table.entries.insert(
            ptr_key,
            StoreAdmissionEntry {
                store: Arc::downgrade(store),
                state: Arc::clone(&state),
            },
        );
        Some(state)
    }
}

struct FlightGuard<'a> {
    state: &'a AdmissionState,
    result: Option<RdbResult<()>>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        let mut flight = self.state.flight.lock();
        flight.in_flight = false;
        match self.result.take() {
            Some(Ok(())) => {
                flight.approved = true;
                flight.last_error = None;
                self.state.approved.store(true, Ordering::Release);
            }
            Some(Err(err)) => {
                flight.last_error = Some(err);
            }
            None => {
                flight.last_error = None;
            }
        }
        self.state.cv.notify_all();
    }
}

impl TxManager {
    // The shard can acquire a stack frontier after MVCC recovery. Re-read it
    // under the store commit lock before reserving a sequence for a writer.
    pub(super) fn history_floor(store: &Store) -> RdbResult<u64> {
        store
            .snapshot()
            .and_then(|snap| crate::storage::branch_io::read_main_last_gen_snap(&snap))
            .map_err(RdbError::from_model_error)
    }

    pub(super) fn allocate_commit_seq(&self, floor: u64) -> RdbResult<u64> {
        let previous = self
            .commit_seq
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                current.max(floor).checked_add(1)
            })
            .map_err(|_| {
                RdbError::from_model_error(model::Error::ResourceExhausted(
                    "RDB commit sequence exhausted".into(),
                ))
            })?;
        Ok(previous.max(floor) + 1)
    }

    /// Monotonically recover `commit_seq` and verify `NUMERIC` key format across `stores`.
    pub(crate) fn recover_from_stores(&self, stores: &[Arc<Store>]) -> RdbResult<u64> {
        for store in stores {
            self.ensure_store_seq_recovered(store)?;
        }
        Ok(self.current_commit_seq())
    }

    /// Admit `store` once via the single key-format check and monotonic `commit_seq` recovery.
    /// Concurrent first callers share the single in-flight scan for that live `store`; failed
    /// admission never updates `commit_seq`, never caches success, and re-runs on retry.
    pub(crate) fn ensure_store_seq_recovered(&self, store: &Arc<Store>) -> RdbResult<()> {
        let Some(state) = self.observed_stores.get_or_insert(store) else {
            return Ok(());
        };
        let mut guard = loop {
            let mut flight = state.flight.lock();
            if flight.approved {
                return Ok(());
            }
            if flight.in_flight {
                state.cv.wait(&mut flight);
                if flight.approved {
                    return Ok(());
                }
                if let Some(err) = &flight.last_error {
                    return Err(err.clone());
                }
                continue;
            }
            flight.in_flight = true;
            flight.last_error = None;
            break FlightGuard {
                state: &state,
                result: None,
            };
        };
        let res = (|| {
            let snap = store.snapshot().map_err(RdbError::from_model_error)?;
            check_store_numeric_key_format(&snap)?;
            let persisted =
                read_persisted_commit_seq_snap(&snap).map_err(RdbError::from_model_error)?;
            if persisted > 0 {
                self.commit_seq.fetch_max(persisted, Ordering::AcqRel);
            }
            Ok(())
        })();
        guard.result = Some(res.clone());
        res
    }
}
