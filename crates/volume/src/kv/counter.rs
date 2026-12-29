//! Guarded `u64` counter delta staging and deterministic failure injection for atomic KV commits.

use super::{Error, RawKv, Result};
use model::OrderedMutex;
use std::sync::{
    LazyLock,
    atomic::{AtomicUsize, Ordering},
};

struct ArmedCounterFailure {
    store_id: [u8; 16],
    key: Vec<u8>,
}

static ARMED_FAILURES: LazyLock<OrderedMutex<255, Vec<ArmedCounterFailure>>> =
    LazyLock::new(|| OrderedMutex::new(Vec::new()));
static ARMED_FAILURE_COUNT: AtomicUsize = AtomicUsize::new(0);

#[doc(hidden)]
pub fn inject_next_guarded_counter_failure(store_id: [u8; 16], key: &[u8]) {
    let mut armed = ARMED_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    armed.push(ArmedCounterFailure {
        store_id,
        key: key.to_vec(),
    });
    ARMED_FAILURE_COUNT.store(armed.len(), Ordering::Release);
}

#[doc(hidden)]
pub fn clear_guarded_counter_failures(store_id: [u8; 16]) {
    let mut armed = ARMED_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    armed.retain(|entry| entry.store_id != store_id);
    ARMED_FAILURE_COUNT.store(armed.len(), Ordering::Release);
}

fn consume_injected_failure(store_id: [u8; 16], key: &[u8]) -> Result<()> {
    if ARMED_FAILURE_COUNT.load(Ordering::Acquire) == 0 {
        return Ok(());
    }
    let mut armed = ARMED_FAILURES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(pos) = armed
        .iter()
        .position(|entry| entry.store_id == store_id && entry.key.as_slice() == key)
    {
        armed.remove(pos);
        ARMED_FAILURE_COUNT.store(armed.len(), Ordering::Release);
        return Err(Error::Io(std::io::Error::other(
            "injected guarded counter accounting failure",
        )));
    }
    Ok(())
}

fn decode_u64_counter(bytes: &[u8]) -> Result<u64> {
    let raw: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corruption("corrupt durable u64 counter length".into()))?;
    Ok(u64::from_be_bytes(raw))
}

/// Validate an existing counter and consume injected faults before journal publication.
pub fn check_guarded_u64_delta_preflight(
    store: &crate::Store,
    key: &[u8],
    delta: i64,
) -> Result<()> {
    if delta == 0 {
        return Ok(());
    }
    consume_injected_failure(store.id(), key)?;
    if let Some(existing) = store.get(key)? {
        decode_u64_counter(existing.as_slice())?;
    }
    Ok(())
}

/// The same admission applies before journal append and direct conditional KV commit.
pub trait PublicationPolicy: Send + Sync {
    fn retain(&self, store: [u8; 16], datasets: &[(model::DatasetId, u64)]) -> Result<Retained>;
    fn release(&self, store: &crate::Store, key: &[u8]) -> Result<Option<Retained>>;
    fn enroll(
        &self,
        store: [u8; 16],
        image: contracts::storage::Replacement,
    ) -> Result<Option<Box<dyn crate::CommitGuard>>>;
}

#[derive(Default)]
pub struct Retained {
    pub record: Vec<u8>,
    pub holds: Vec<Box<dyn crate::CommitGuard>>,
}
impl Retained {
    pub fn decided(self, result: Result<bool>) -> Result<bool> {
        for mut hold in self.holds {
            match result {
                Ok(true) => hold.disarm(),
                Err(Error::OutcomeUnknown(_)) => hold.indeterminate(),
                _ => (),
            }
        }
        result
    }
}

impl crate::Store {
    pub fn publication_policy(&self) -> Option<&dyn PublicationPolicy> {
        self.inner.admission_policy.get().map(AsRef::as_ref)
    }

    pub fn attach_publication_policy(
        &self,
        policy: std::sync::Arc<dyn PublicationPolicy>,
    ) -> Result<()> {
        self.inner
            .admission_policy
            .set(policy)
            .map_err(|_| Error::conflict("storage policy already installed"))
    }

    pub fn enroll_replacement(
        &self,
        image: contracts::storage::Replacement,
    ) -> Result<Option<Box<dyn crate::CommitGuard>>> {
        match self.inner.admission_policy.get() {
            Some(policy) => policy.enroll(self.id(), image),
            None => Ok(None),
        }
    }
}

impl contracts::storage::Transaction for super::WriteTransaction<'_> {
    fn participant(&self) -> Result<[u8; 16]> {
        self.with_raw_kv(|raw| Ok(raw.store_id()))
    }
    fn read_guarded(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.with_raw_kv(|raw| {
            let prior = raw.get(key)?;
            match &prior {
                Some(value) => raw.assert_eq(key, value.as_slice())?,
                None => raw.assert_absent(key)?,
            }
            Ok(prior.map(|value| value.as_slice().to_vec()))
        })
    }
    fn replace_guarded(
        &self,
        key: &[u8],
        before: Option<&[u8]>,
        after: Option<&[u8]>,
    ) -> Result<()> {
        self.with_raw_kv(|raw| {
            match before {
                Some(value) => raw.assert_eq(key, value)?,
                None => raw.assert_absent(key)?,
            }
            match after {
                Some(value) => raw.put(key, value),
                None => raw.delete(key),
            }
        })
    }
    /// Apply the logical replacement to the same guarded image as its data.
    fn replace_usage(&self, dataset: model::DatasetId, previous: u64, next: u64) -> Result<()> {
        if dataset == model::DatasetId::SYSTEM {
            return Ok(());
        }
        let change = contracts::storage::Replacement::new(dataset, 0, previous, next)?;
        self.guard_replacement(change)?;
        let key = contracts::storage::quota_dataset_bytes_key(dataset);
        self.with_raw_kv(|raw| stage_guarded_u64_delta(raw, &key, change.delta()).map(drop))
    }
}

/// Stage a CAS-guarded `u64` big-endian counter delta inside the same KV transaction.
fn stage_guarded_u64_delta(raw: &mut dyn RawKv, key: &[u8], delta: i64) -> Result<Option<u64>> {
    if delta == 0 {
        return Ok(None);
    }
    consume_injected_failure(raw.store_id(), key)?;
    let current = match raw.get(key)? {
        Some(existing) => {
            let old = decode_u64_counter(existing.as_slice())?;
            raw.assert_eq(key, existing.as_slice())?;
            old
        }
        None => {
            raw.assert_absent(key)?;
            0
        }
    };
    let new_value = current
        .checked_add_signed(delta)
        .ok_or_else(|| Error::corruption("guarded counter outside u64 range"))?;
    if new_value == 0 {
        raw.delete(key)?;
    } else {
        raw.put(key, &new_value.to_be_bytes())?;
    }
    Ok(Some(new_value))
}
