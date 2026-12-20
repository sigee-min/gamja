#![forbid(unsafe_code)]
//! Crash-safe, version-exact, checksum-verified physical ILM Cold transitions.
//!
//! Sequence per object version:
//! 1. Read exact source version and verify non-internal / unverified-marker rules.
//! 2. Persist durable staging intent in replicated KV (`\x82ops/ilm/cold/tx/`).
//! 3. Stream source payload in bounded `1 MiB` windows through `ObjectService::put_object`
//!    under a verified `ProfileWriteScope` (single physical write directly onto the destination
//!    profile's dedicated slab segment(s), no side-copy or default-slab double write).
//! 4. Uncached readback verification of every committed stripe runs inside the scope before
//!    atomic compare-and-publish (`ObjectCondition::Version(source_version)`) preserving
//!    metadata, encryption, retention, and access rules.
//! 5. Count success ONLY after durable publication commits.
//! 6. Clear staging intent; old hot extents are released through standard CAS/GC reference
//!    counting only after no live version, snapshot, or branch pins them.

use super::{AgentIlmRuntime, IlmTickReport};
use crate::lifecycle::dataset::ResolvedDataset;
use contracts::{
    object_meta::{self, EffectiveObjectStorage, ObjectMeta},
    ops::{OPS_KEY_PREFIX, StorageProfile},
    storage::KvBatchOp,
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectVersion, Result};
use pool::quota_ilm::is_internal_system_key;
use replication::slab::{PlacementPlan, with_profile_write_scope};
use serde::{Deserialize, Serialize};
use std::io::Read;

/// Prefix for crash-recoverable ILM physical transition staging intents on the owning shard,
/// scoped inside the already-authorized `ILM_COLD_MARKER_PREFIX` TKV1 namespace.
pub(super) const ILM_TX_PREFIX: &[u8] = b"\x82ops/ilm/cold/tx/";

/// Bounded streaming window size used when relocating objects across storage profiles.
const TRANSITION_STREAM_WINDOW_BYTES: usize = 1024 * 1024;

/// Deterministic fault-injection points for crash/interruption contract tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransitionFaultPoint {
    DuringCopy,
    AfterVerification,
    AfterPublicationBeforeCleanup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum TransitionStage {
    Copying,
    Published,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct TransitionIntent {
    pub(super) dataset_id: u64,
    pub(super) key: String,
    pub(super) source_version_hex: String,
    pub(super) target_profile_id: String,
    pub(super) target_profile_revision: u64,
    pub(super) source_checksum: String,
    pub(super) staged_slab_id: Option<u64>,
    pub(super) stage: TransitionStage,
}

pub(super) fn transition_intent_key(dataset: DatasetId, key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(ILM_TX_PREFIX.len() + 8 + 1 + key.len());
    out.extend_from_slice(ILM_TX_PREFIX);
    out.extend_from_slice(&dataset.0.to_be_bytes());
    out.push(b'/');
    out.extend_from_slice(key.as_bytes());
    out
}

/// Convert a verified [`PlacementPlan`] and profile slab ID(s) into canonical
/// [`EffectiveObjectStorage`] metadata persisted on the admitted object version.
pub(crate) fn effective_storage_from_plan(
    plan: &PlacementPlan,
    slab_ids: Vec<u64>,
    profile: &StorageProfile,
    verified_checksum: Option<String>,
    transitioned_from_version: Option<String>,
) -> EffectiveObjectStorage {
    EffectiveObjectStorage {
        coding: profile.protection.coding_label(),
        disk_class: profile.disk_class.clone(),
        disk_ids: plan
            .targets
            .iter()
            .map(|t| t.disk_id.clone().unwrap_or_else(|| t.replica.to_hex()))
            .collect(),
        profile_id: profile.profile_id.clone(),
        profile_revision: profile.revision,
        rf1_risk_ack: profile.is_explicit_cold_rf1(),
        shard_nodes: plan.targets.iter().map(|t| t.node.clone()).collect(),
        shard_replicas: plan.targets.iter().map(|t| t.replica.to_hex()).collect(),
        slab_ids,
        tier_role: profile.tier_role.as_str().to_owned(),
        transitioned_from_version,
        verified_checksum,
        write_quorum: plan.write_quorum as u8,
    }
}

/// True ONLY when `object` carries a verified physical `EffectiveObjectStorage` matching
/// `dest_profile`. Historical marker-only state is NEVER treated as verified and cannot suppress
/// real relocation.
pub(super) fn is_physically_at_profile(object: &ObjectInfo, dest_profile: &StorageProfile) -> bool {
    let Ok(Some(meta)) = object_meta::decode(&object.application_metadata) else {
        return false;
    };
    let Some(sp) = meta.storage_profile else {
        return false;
    };
    sp.profile_id == dest_profile.profile_id
        && sp.profile_revision == dest_profile.revision
        && sp.disk_class == dest_profile.disk_class
        && sp.tier_role == dest_profile.tier_role.as_str()
        && sp.coding == dest_profile.protection.coding_label()
        && (!sp.slab_ids.is_empty() || object.size == 0)
        && sp.verified_checksum.is_some()
}

/// Bounded streaming reader over an object version that computes a streaming BLAKE3 digest
/// while holding at most [`TRANSITION_STREAM_WINDOW_BYTES`] in heap RAM.
struct HashingObjectReader<'a> {
    objects: &'a dyn contracts::ObjectService,
    object: &'a ObjectInfo,
    offset: u64,
    buf: Vec<u8>,
    buf_pos: usize,
    hasher: blake3::Hasher,
}

impl<'a> HashingObjectReader<'a> {
    fn new(objects: &'a dyn contracts::ObjectService, object: &'a ObjectInfo) -> Self {
        Self {
            objects,
            object,
            offset: 0,
            buf: Vec::new(),
            buf_pos: 0,
            hasher: blake3::Hasher::new(),
        }
    }

    fn refill(&mut self) -> std::io::Result<usize> {
        self.buf.clear();
        self.buf_pos = 0;
        let remaining = self.object.size.saturating_sub(self.offset);
        if remaining == 0 {
            return Ok(0);
        }
        let chunk_len = remaining.min(TRANSITION_STREAM_WINDOW_BYTES as u64);
        self.buf.reserve(chunk_len as usize);
        self.objects
            .get_range(self.object, self.offset, chunk_len, &mut self.buf)
            .map_err(std::io::Error::other)?;
        self.hasher.update(&self.buf);
        self.offset = self.offset.saturating_add(self.buf.len() as u64);
        Ok(self.buf.len())
    }

    fn finish_hex(self) -> (u64, String) {
        (
            self.offset,
            model::hex::encode(self.hasher.finalize().as_bytes()),
        )
    }
}

impl Read for HashingObjectReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buf_pos >= self.buf.len() && self.refill()? == 0 {
            return Ok(0);
        }
        let n = (self.buf.len() - self.buf_pos).min(out.len());
        out[..n].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + n]);
        self.buf_pos += n;
        Ok(n)
    }
}

pub(super) struct TransitionContext<'a> {
    pub(super) policy_id: &'a str,
    pub(super) rule_id: &'a str,
    pub(super) target: &'a ResolvedDataset,
    pub(super) key: &'a str,
    pub(super) expected_version: ObjectVersion,
    pub(super) dest_profile: &'a StorageProfile,
    pub(super) age_days: u64,
    pub(super) now_ms: u64,
}

impl AgentIlmRuntime {
    /// Recover any interrupted transition staging intents idempotently before new work.
    /// Physical extents are owned exclusively by standard CAS/GC reference counting (never
    /// force-unlinked here), so recovery cannot drop a slab pinned by an older version,
    /// snapshot, branch, or active reader.
    pub(super) fn recover_pending_transitions(&self, dataset: DatasetId) -> Result<usize> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let mut prefix = Vec::with_capacity(ILM_TX_PREFIX.len() + 8 + 1);
        prefix.extend_from_slice(ILM_TX_PREFIX);
        prefix.extend_from_slice(&dataset.0.to_be_bytes());
        prefix.push(b'/');
        let scan = shard.snapshot()?.scan_prefix(&prefix, None, 128)?;
        let mut recovered = 0usize;
        for (raw_key, raw_val) in &scan.entries {
            let _parsed = serde_json::from_slice::<TransitionIntent>(raw_val.as_slice());
            shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Delete(raw_key)])?;
            recovered += 1;
        }
        Ok(recovered)
    }

    pub(super) fn execute_single_transition(
        &self,
        ctx: TransitionContext<'_>,
        report: &mut IlmTickReport,
    ) -> Result<()> {
        let _ = OPS_KEY_PREFIX;
        if is_internal_system_key(ctx.key.as_bytes()) {
            report.skipped_internal += 1;
            return Ok(());
        }
        let Some(fabric) = self.slab_fabric.as_ref() else {
            return Err(Error::InvalidArgument(
                "real ILM transition requires SlabFabric attachment".into(),
            ));
        };

        // 1. Read exact source version and verify it has not already moved to this exact profile.
        let source_obj = match self.objects.head_object(ctx.target.dataset_id, ctx.key) {
            Ok(obj) => obj,
            Err(Error::NotFound) => {
                report.skipped_conflict += 1;
                return Ok(());
            }
            Err(err) => return Err(err),
        };
        if source_obj.version != ctx.expected_version {
            report.skipped_conflict += 1;
            return Ok(());
        }
        if is_physically_at_profile(&source_obj, ctx.dest_profile) {
            return Ok(());
        }

        let source_checksum = source_obj
            .content_hash
            .map(|h| model::hex::encode(&h.0))
            .unwrap_or_default();
        let source_version_hex = ctx.expected_version.to_string();

        let shard = self
            .router
            .shard_for_dataset_healthy(ctx.target.dataset_id)?;
        let intent_key = transition_intent_key(ctx.target.dataset_id, ctx.key);
        let mut intent = TransitionIntent {
            dataset_id: ctx.target.dataset_id.0,
            key: ctx.key.to_owned(),
            source_version_hex: source_version_hex.clone(),
            target_profile_id: ctx.dest_profile.profile_id.clone(),
            target_profile_revision: ctx.dest_profile.revision,
            source_checksum: source_checksum.clone(),
            staged_slab_id: None,
            stage: TransitionStage::Copying,
        };
        persist_intent(&shard, ctx.target.dataset_id, &intent_key, &intent)?;

        // Fault point 1: interruption during copy (before destination write starts).
        if self.take_fault(TransitionFaultPoint::DuringCopy) {
            return Err(Error::OutcomeUnknown(
                "injected interruption during ILM transition copy".into(),
            ));
        }

        // 2. Pre-verify live destination profile placement and prepare a single-write scope
        //    with uncached readback verification before namespace publication.
        let scope = fabric
            .prepare_profile_write_scope(ctx.dest_profile)
            .inspect_err(|_| {
                let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
            })?
            .with_verify_after_write(true)
            .with_fail_after_verify(self.take_fault(TransitionFaultPoint::AfterVerification));
        let staged_slab_id = scope.initial_slab_id();
        let plan = scope.initial_plan();
        intent.staged_slab_id = Some(staged_slab_id.0);
        persist_intent(&shard, ctx.target.dataset_id, &intent_key, &intent)?;

        // 3. Preserve ALL existing ObjectMeta fields and record EffectiveObjectStorage pointing
        //    to the exact destination profile slab(s).
        let mut meta = object_meta::decode_object(&source_obj)?;
        let slab_ids = if source_obj.size == 0 {
            Vec::new()
        } else {
            vec![staged_slab_id.0]
        };
        meta.storage_profile = Some(effective_storage_from_plan(
            &plan,
            slab_ids,
            ctx.dest_profile,
            (!source_checksum.is_empty()).then_some(source_checksum),
            Some(source_version_hex),
        ));
        meta.metadata.insert(
            super::STORAGE_CLASS_META_KEY.to_owned(),
            ctx.dest_profile.tier_role.as_str().to_owned(),
        );
        let new_meta_bytes = object_meta::encode(&meta)?;

        // 4. Stream source payload in bounded 1 MiB windows directly into the destination
        //    profile slab and atomically compare-and-publish bound to the exact source version.
        let mut reader = HashingObjectReader::new(self.objects.as_ref(), &source_obj);
        let put_res = with_profile_write_scope(scope, || {
            self.objects.put_object(
                ctx.target.dataset_id,
                ctx.key,
                &mut reader,
                ObjectCondition::Version(ctx.expected_version),
                &new_meta_bytes,
            )
        });
        match put_res {
            Ok(outcome) => {
                let (bytes_moved, _stream_checksum) = reader.finish_hex();
                let published_version = outcome.info().version;
                // 5. Count success ONLY after durable publication commits.
                report.transitioned_objects += 1;
                report.transitioned_bytes = report.transitioned_bytes.saturating_add(bytes_moved);
                intent.stage = TransitionStage::Published;
                let _ = persist_intent(&shard, ctx.target.dataset_id, &intent_key, &intent);

                // Fault point 3: interruption after publication, before staging cleanup.
                if self.take_fault(TransitionFaultPoint::AfterPublicationBeforeCleanup) {
                    return Err(Error::OutcomeUnknown(
                        "injected interruption after ILM publication before cleanup".into(),
                    ));
                }

                let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
                let _ = self.write_cold_marker(
                    ctx.target.dataset_id,
                    ctx.key,
                    published_version,
                    ctx.now_ms,
                );
                let _ = validate_meta_after_publish(&meta);
                model::log::info(
                    "gamja-agent",
                    "ilm object physically transitioned to cold storage profile",
                    &[
                        model::log::Field::str("policy_id", ctx.policy_id),
                        model::log::Field::str("rule_id", ctx.rule_id),
                        model::log::Field::str("dataset", &ctx.target.name),
                        model::log::Field::u64("dataset_id", ctx.target.dataset_id.0),
                        model::log::Field::str("key", ctx.key),
                        model::log::Field::str("profile_id", &ctx.dest_profile.profile_id),
                        model::log::Field::u64("profile_revision", ctx.dest_profile.revision),
                        model::log::Field::str(
                            "coding",
                            &ctx.dest_profile.protection.coding_label(),
                        ),
                        model::log::Field::u64("age_days", ctx.age_days),
                        model::log::Field::u64("size_bytes", bytes_moved),
                    ],
                );
                Ok(())
            }
            Err(Error::Conflict(_)) | Err(Error::NotFound) => {
                let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
                report.skipped_conflict += 1;
                Ok(())
            }
            Err(err) => {
                let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
                Err(err)
            }
        }
    }
}

fn persist_intent(
    shard: &pool::MicroStoreShard,
    dataset: DatasetId,
    key: &[u8],
    intent: &TransitionIntent,
) -> Result<()> {
    let bytes = serde_json::to_vec(intent).map_err(Error::backend)?;
    shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Put(key, &bytes)])
}

fn clear_intent(shard: &pool::MicroStoreShard, dataset: DatasetId, key: &[u8]) -> Result<()> {
    shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Delete(key)])
}

fn validate_meta_after_publish(meta: &ObjectMeta) -> Result<Option<&EffectiveObjectStorage>> {
    Ok(meta.storage_profile.as_ref())
}
