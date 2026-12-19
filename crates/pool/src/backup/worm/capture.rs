#![forbid(unsafe_code)]
//! Bounded aggregate memory accounting for WORM snapshot fallback object capture.
//!
//! Native-blob objects whose stage exists in the captured `Snapshot` take the zero-copy
//! receipt path with zero payload allocation and zero fallback byte accounting. Objects
//! without a native stage (file-backed or uncheckpointed hot-journal entries) must reserve
//! their full byte size against both an aggregate capture cap and the store's `MemoryBudget`
//! before any heap buffer is allocated or read.

use super::WormObjectInput;
use contracts::ObjectService;
use model::{Error, ObjectInfo, ObjectReference, Result};
use volume::{Snapshot, Store, budget::MemoryLease};

/// Default upper bound (16 MiB) on aggregate fallback payload bytes retained in memory
/// during a single WORM snapshot capture.
pub const DEFAULT_WORM_FALLBACK_CAPTURE_BYTES: usize = 16 * 1024 * 1024;

/// Aggregate fallback payload byte cap and live [`MemoryLease`] holder for a WORM capture.
///
/// Callers must keep this guard alive until all captured [`WormObjectInput`] payloads are
/// dropped so `volume::budget::MemoryBudget` accurately accounts for retained fallback RAM.
#[must_use = "dropping a WormCaptureBudget immediately releases its MemoryBudget leases"]
pub struct WormCaptureBudget {
    max_fallback_bytes: usize,
    used_fallback_bytes: usize,
    leases: Vec<MemoryLease>,
}

impl std::fmt::Debug for WormCaptureBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WormCaptureBudget")
            .field("max_fallback_bytes", &self.max_fallback_bytes)
            .field("used_fallback_bytes", &self.used_fallback_bytes)
            .field("leased_bytes", &self.leased_bytes())
            .field("lease_count", &self.leases.len())
            .finish()
    }
}

impl WormCaptureBudget {
    /// Construct a capture budget enforcing an exact aggregate fallback payload limit.
    pub fn new(max_fallback_bytes: usize) -> Self {
        Self {
            max_fallback_bytes,
            used_fallback_bytes: 0,
            leases: Vec::new(),
        }
    }

    /// Configured aggregate fallback payload ceiling in bytes.
    pub fn max_fallback_bytes(&self) -> usize {
        self.max_fallback_bytes
    }

    /// Aggregate fallback payload bytes currently retained under this capture budget.
    pub fn used_fallback_bytes(&self) -> usize {
        self.used_fallback_bytes
    }

    /// Total bytes currently leased across underlying `volume::Store` memory budgets.
    pub fn leased_bytes(&self) -> usize {
        self.leases.iter().map(MemoryLease::bytes).sum()
    }

    fn reserve_guarded<'a>(
        &'a mut self,
        store: &Store,
        bytes: usize,
    ) -> Result<FallbackReservation<'a>> {
        let next_used = self
            .used_fallback_bytes
            .checked_add(bytes)
            .filter(|&total| total <= self.max_fallback_bytes)
            .ok_or_else(|| {
                exceeds_fallback_budget_err(
                    bytes as u64,
                    self.used_fallback_bytes,
                    self.max_fallback_bytes,
                )
            })?;

        let prev_used = self.used_fallback_bytes;
        if let Some(lease_idx) = self
            .leases
            .iter()
            .position(|lease| store.owns_memory_lease(lease))
        {
            // Enforce store fencing/draining admission before growing the coalesced lease.
            let _admission = store.reserve_memory(0)?;
            let prev_lease_bytes = self.leases[lease_idx].bytes();
            let next_lease_bytes = prev_lease_bytes.checked_add(bytes).ok_or_else(|| {
                exceeds_fallback_budget_err(
                    bytes as u64,
                    self.used_fallback_bytes,
                    self.max_fallback_bytes,
                )
            })?;
            self.leases[lease_idx].resize(next_lease_bytes)?;
            self.used_fallback_bytes = next_used;
            return Ok(FallbackReservation {
                budget: self,
                lease_idx,
                prev_lease_bytes,
                prev_used,
                created_lease: false,
                committed: false,
            });
        }

        let lease = store.reserve_memory(bytes)?;
        let lease_idx = self.leases.len();
        self.leases.push(lease);
        self.used_fallback_bytes = next_used;
        Ok(FallbackReservation {
            budget: self,
            lease_idx,
            prev_lease_bytes: 0,
            prev_used,
            created_lease: true,
            committed: false,
        })
    }
}

/// RAII rollback guard reverting both `used_fallback_bytes` and the `MemoryLease` if a
/// fallback payload allocation, read, or length verification fails before completion.
struct FallbackReservation<'a> {
    budget: &'a mut WormCaptureBudget,
    lease_idx: usize,
    prev_lease_bytes: usize,
    prev_used: usize,
    created_lease: bool,
    committed: bool,
}

impl FallbackReservation<'_> {
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for FallbackReservation<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        self.budget.used_fallback_bytes = self.prev_used;
        if self.created_lease {
            debug_assert_eq!(self.lease_idx + 1, self.budget.leases.len());
            self.budget.leases.pop();
        } else {
            let _ = self.budget.leases[self.lease_idx].resize(self.prev_lease_bytes);
        }
    }
}

fn exceeds_fallback_budget_err(requested: u64, used: usize, limit: usize) -> Error {
    Error::ResourceExhausted(
        format!(
            "WORM snapshot fallback capture exceeds memory budget (requested {requested} bytes, used {used} of {limit} bytes)"
        )
        .into(),
    )
}

/// Capture one [`WormObjectInput`]: zero-copy when a native blob stage exists in `snap`,
/// or strictly pre-admitted and `MemoryBudget`-leased before heap allocation on fallback.
pub(super) fn capture_object_input_with_budget(
    store: &Store,
    snap: &Snapshot,
    objects: &dyn ObjectService,
    info: &ObjectInfo,
    budget: &mut WormCaptureBudget,
) -> Result<WormObjectInput> {
    if let ObjectReference::Blob(ref receipt) = info.reference
        && snap
            .get(&crate::blob::keys::stage(
                receipt.dataset_id,
                receipt.operation_id,
            ))?
            .is_some()
    {
        return Ok(WormObjectInput::from_object_info(info));
    }

    if info.size == 0 {
        return Ok(WormObjectInput {
            dataset_id: info.dataset_id.0,
            key: info.key.clone(),
            generation: info.generation,
            size: 0,
            content_hash: info.content_hash,
            receipt: None,
            application_metadata: info.application_metadata.clone(),
            inline_payload: Some(Vec::new()),
        });
    }

    let charge = usize::try_from(info.size).map_err(|_| {
        exceeds_fallback_budget_err(
            info.size,
            budget.used_fallback_bytes(),
            budget.max_fallback_bytes(),
        )
    })?;

    // Declared before `payload` so any error/unwind frees `payload` before rolling back the lease.
    let reservation = budget.reserve_guarded(store, charge)?;
    let mut payload = Vec::new();
    if payload.try_reserve_exact(charge).is_err() {
        return Err(Error::ResourceExhausted(
            format!("WORM snapshot fallback payload heap allocation failed ({charge} bytes)")
                .into(),
        ));
    }
    objects.get_range(info, 0, info.size, &mut payload)?;
    if payload.len() as u64 != info.size {
        return Err(Error::Corruption(
            format!(
                "WORM fallback object '{}' length mismatch: expected {} bytes, read {} bytes",
                info.key,
                info.size,
                payload.len()
            )
            .into(),
        ));
    }
    reservation.commit();

    Ok(WormObjectInput {
        dataset_id: info.dataset_id.0,
        key: info.key.clone(),
        generation: info.generation,
        size: info.size,
        content_hash: info.content_hash,
        receipt: None,
        application_metadata: info.application_metadata.clone(),
        inline_payload: Some(payload),
    })
}
