#![forbid(unsafe_code)]
//! Read-through mirror of the controller's revisioned [`StorageProfile`] and
//! [`BucketProfileBinding`] ops store state. Never acts as an independent authority.

use arc_swap::ArcSwap;
use contracts::{
    containers::BucketInstance,
    ops::{BucketProfileBinding, StorageProfile, StorageTier},
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use transport::ControllerClient;

/// Explicit non-RF1 default Cold profile ID looked up when an age-only ILM Cold rule has no
/// bound Cold destination on the bucket incarnation.
pub const DEFAULT_COLD_PROFILE_ID: &str = "default-cold";

#[derive(Default)]
struct ProfileSnapshot {
    profiles: BTreeMap<String, StorageProfile>,
    bindings_by_incarnation: BTreeMap<String, BucketProfileBinding>,
}

/// Thread-safe read-through cache of controller-authored storage profiles and bucket-incarnation
/// bindings shared by foreground writes, ILM transitions, repair, rebalance, and compaction.
#[derive(Default)]
pub struct StorageProfileRegistry {
    snapshot: ArcSwap<ProfileSnapshot>,
}

impl StorageProfileRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the cached snapshot atomically after validating every profile and binding.
    pub fn replace(
        &self,
        profiles: &[StorageProfile],
        bindings: &[BucketProfileBinding],
    ) -> Result<()> {
        let mut profile_map = BTreeMap::new();
        for p in profiles {
            p.validate()?;
            profile_map.insert(p.profile_id.clone(), p.clone());
        }
        let mut binding_map = BTreeMap::new();
        for b in bindings {
            b.validate()?;
            binding_map.insert(b.bucket_incarnation.clone(), b.clone());
        }
        self.snapshot.store(Arc::new(ProfileSnapshot {
            profiles: profile_map,
            bindings_by_incarnation: binding_map,
        }));
        Ok(())
    }

    /// Sync profiles and bucket-incarnation bindings from `gamja-controller`.
    /// On transient failure, the last validated snapshot is preserved.
    pub fn sync_from_controller(&self, controller: &ControllerClient) -> Result<usize> {
        let profiles = controller.list_storage_profiles()?;
        let bindings = controller.list_bucket_profile_bindings()?;
        let count = profiles.len();
        self.replace(&profiles, &bindings)?;
        Ok(count)
    }

    /// Look up a profile by ID and optional exact pinned revision.
    pub fn get(&self, profile_id: &str, expected_revision: Option<u64>) -> Result<StorageProfile> {
        let snap = self.snapshot.load();
        let profile = snap
            .profiles
            .get(profile_id)
            .ok_or_else(|| Error::NotFound)?;
        if let Some(rev) = expected_revision
            && profile.revision != rev
        {
            return Err(Error::Conflict(
                format!(
                    "stale storage profile revision for '{profile_id}': expected {rev}, current {}",
                    profile.revision
                )
                .into(),
            ));
        }
        Ok(profile.clone())
    }

    /// Resolve a bucket's default storage profile by verified [`BucketInstance`] incarnation,
    /// never by reusable bucket name alone. Returns `Err(Error::Conflict)` if a binding exists
    /// for the incarnation whose pinned profile or revision is missing/stale.
    pub fn resolve_for_bucket(&self, instance: BucketInstance) -> Result<Option<StorageProfile>> {
        let snap = self.snapshot.load();
        let incarnation = instance.id();
        let Some(binding) = snap.bindings_by_incarnation.get(&incarnation) else {
            return Ok(None);
        };
        if binding.owner_generation != 0 && binding.owner_generation != instance.owner_generation {
            return Err(Error::Conflict(
                format!(
                    "bucket incarnation '{incarnation}' owner_generation mismatch (bound {}, live {})",
                    binding.owner_generation, instance.owner_generation
                )
                .into(),
            ));
        }
        let profile = snap.profiles.get(&binding.profile_id).ok_or_else(|| {
            Error::Conflict(
                format!(
                    "bucket incarnation '{incarnation}' references missing storage profile '{}'",
                    binding.profile_id
                )
                .into(),
            )
        })?;
        if profile.revision != binding.profile_revision {
            return Err(Error::Conflict(
                format!(
                    "bucket incarnation '{incarnation}' pinned stale profile '{}@{}' (current {})",
                    binding.profile_id, binding.profile_revision, profile.revision
                )
                .into(),
            ));
        }
        Ok(Some(profile.clone()))
    }

    /// Resolve the explicit destination [`StorageProfile`] for an ILM `TransitionCold` rule.
    ///
    /// - When `explicit` specifies `(target_profile_id, target_profile_revision)`, that exact
    ///   profile/revision is validated and returned (overriding the bucket default for this
    ///   transition only).
    /// - When the rule is age-only (`explicit == None`), only an explicit non-RF1 Cold profile
    ///   (from the bucket incarnation binding if Cold, else `DEFAULT_COLD_PROFILE_ID`) is
    ///   accepted; **RF1 is never inferred from age or scarcity**, and missing destinations fail
    ///   visibly.
    pub fn resolve_ilm_cold_destination(
        &self,
        instance: BucketInstance,
        explicit: Option<(&str, Option<u64>)>,
    ) -> Result<StorageProfile> {
        if let Some((profile_id, expected_rev)) = explicit {
            let profile = self.get(profile_id, expected_rev)?;
            if profile.tier_role != StorageTier::Cold {
                return Err(Error::InvalidArgument(
                    format!(
                        "ILM TransitionCold destination '{profile_id}' must have tier_role=cold, got {}",
                        profile.tier_role.as_str()
                    )
                    .into(),
                ));
            }
            return Ok(profile);
        }

        // Age-only Cold rule: require an explicit non-RF1 Cold profile; never infer RF1.
        if let Some(bound) = self.resolve_for_bucket(instance)?
            && bound.tier_role == StorageTier::Cold
            && !bound.is_explicit_cold_rf1()
        {
            return Ok(bound);
        }
        if let Ok(default_cold) = self.get(DEFAULT_COLD_PROFILE_ID, None)
            && default_cold.tier_role == StorageTier::Cold
            && !default_cold.is_explicit_cold_rf1()
        {
            return Ok(default_cold);
        }
        Err(Error::InvalidArgument(
            "age-only ILM TransitionCold rule has no explicit non-RF1 Cold destination profile; specify target_profile_id or bind a non-RF1 Cold profile (RF1 is never inferred from age or scarcity)".into(),
        ))
    }
}
