//! Unified runtime QoS and Zero-Knob profile applied uniformly to every opened [`Store`].

use std::{fmt, path::PathBuf, sync::Arc};

use crate::{
    Error, Limits, Result,
    device::Group,
    transaction::{NodeJournalAdmission, Store, delta_overlay::default_flush_threshold_bytes},
};

/// Physical backing-device QoS bounds for [`StoreRuntimeProfile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceQueueLimits {
    pub max_inflight: usize,
    pub max_transfer_bytes: usize,
}

impl DeviceQueueLimits {
    /// Construct explicit device-queue submission bounds.
    pub const fn new(max_inflight: usize, max_transfer_bytes: usize) -> Self {
        Self {
            max_inflight,
            max_transfer_bytes,
        }
    }

    /// Derive device-queue bounds directly from [`Limits`].
    pub const fn from_limits(limits: &Limits) -> Self {
        Self {
            max_inflight: limits.max_read_views,
            max_transfer_bytes: limits.max_transfer_bytes,
        }
    }
}

/// Canonical QoS and Zero-Knob runtime profile applied uniformly to every [`Store`]
/// across Shard `0` and all secondary `MicroStoreShard`s.
#[derive(Clone)]
pub struct StoreRuntimeProfile {
    /// Process-local dependency captured once at store construction.
    pub decision_clock: Arc<dyn model::time::Clock>,
    pub per_shard_memtable_budget: usize,
    pub wal_group_commit_max: usize,
    pub node_journal_admission: Option<Arc<NodeJournalAdmission>>,
    pub device_queue_limits: DeviceQueueLimits,
}

impl fmt::Debug for StoreRuntimeProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreRuntimeProfile")
            .field("per_shard_memtable_budget", &self.per_shard_memtable_budget)
            .field("wal_group_commit_max", &self.wal_group_commit_max)
            .field(
                "node_journal_admission",
                &self.node_journal_admission.is_some(),
            )
            .field("device_queue_limits", &self.device_queue_limits)
            .finish()
    }
}

impl StoreRuntimeProfile {
    /// Derive default single-shard QoS and delta-overlay tuning from [`Limits`].
    pub fn from_limits(limits: &Limits) -> Self {
        Self {
            decision_clock: Arc::new(model::time::SystemClock),
            per_shard_memtable_budget: default_flush_threshold_bytes(limits),
            wal_group_commit_max: limits.max_write_operations.max(64),
            node_journal_admission: None,
            device_queue_limits: DeviceQueueLimits::from_limits(limits),
        }
    }

    /// Attach a shared node-wide [`NodeJournalAdmission`] coordinator to this profile.
    pub fn with_node_journal_admission(mut self, admission: Arc<NodeJournalAdmission>) -> Self {
        self.node_journal_admission = Some(admission);
        self
    }

    /// Validate all non-zero bounds before opening or configuring a [`Store`].
    pub fn validate(&self) -> Result<()> {
        if self.per_shard_memtable_budget == 0 {
            return Err(Error::InvalidArgument(
                "StoreRuntimeProfile per_shard_memtable_budget must be nonzero".into(),
            ));
        }
        if self.wal_group_commit_max == 0 {
            return Err(Error::InvalidArgument(
                "StoreRuntimeProfile wal_group_commit_max must be nonzero".into(),
            ));
        }
        if self.device_queue_limits.max_inflight == 0
            || self.device_queue_limits.max_transfer_bytes == 0
        {
            return Err(Error::InvalidArgument(
                "StoreRuntimeProfile device_queue_limits must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

impl Store {
    /// Open an existing `Group` and unconditionally apply `profile` (`DeviceQueue`,
    /// `CommitQueue`, `NodeJournalAdmission`, delta-overlay memtable & WAL group commit).
    pub fn open_with_profile(
        paths: &[PathBuf],
        limits: Limits,
        profile: &StoreRuntimeProfile,
    ) -> Result<Self> {
        Self::new_with_profile(Group::open(paths)?, limits, profile)
    }

    /// Construct a [`Store`] over `group` and unconditionally apply `profile`.
    pub fn new_with_profile(
        group: Group,
        limits: Limits,
        profile: &StoreRuntimeProfile,
    ) -> Result<Self> {
        profile.validate()?;
        let store = Self::new_with_overlay_threshold(
            group,
            limits,
            profile.per_shard_memtable_budget,
            profile.decision_clock.clone(),
        )?;
        store.apply_non_memtable_profile_settings(profile)?;
        Ok(store)
    }

    /// Configure an already constructed [`Store`] for serving.
    ///
    /// Use [`Self::new_with_profile`] or [`Self::open_with_profile`] to configure recovery.
    pub fn apply_runtime_profile(&self, profile: &StoreRuntimeProfile) -> Result<()> {
        profile.validate()?;
        self.set_overlay_flush_threshold_bytes(profile.per_shard_memtable_budget)?;
        self.apply_non_memtable_profile_settings(profile)
    }

    fn apply_non_memtable_profile_settings(&self, profile: &StoreRuntimeProfile) -> Result<()> {
        self.set_wal_group_commit_max(profile.wal_group_commit_max)?;
        if let Some(admission) = &profile.node_journal_admission {
            self.attach_node_journal_admission(Arc::clone(admission))?;
        }
        self.enable_device_queue_with_queue_limits(profile.device_queue_limits)?;
        Ok(())
    }
}
