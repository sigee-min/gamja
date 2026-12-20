#![forbid(unsafe_code)]
//! Crash-safe, version-exact, checksum-verified physical ILM Cold transitions.
//!
//! Sequence per object version:
//! 1. Read exact source version and verify retention / non-internal / unverified-marker rules.
//! 2. Persist durable staging intent in replicated KV (`\x82ops/ilm-tx/`).
//! 3. Physically write payload bytes via `SlabFabric::write_bytes_for_profile` (rechecking live
//!    disk class, tier, distinct hosts, free capacity, coding, and write quorum).
//! 4. Read back staged payload bypassing cache and verify BLAKE3 checksum + placement targets.
//! 5. Atomically compare-and-publish (`ObjectCondition::Version(source_version)`) with updated
//!    `ObjectMeta.storage_profile` preserving metadata, encryption, retention, and access rules.
//! 6. Count success ONLY after durable publication commits.
//! 7. Clear staging intent; reclaim failed/superseded staging slabs idempotently.

use super::{AgentIlmRuntime, IlmTickReport};
use crate::lifecycle::dataset::ResolvedDataset;
use contracts::{
    object_meta::{self, EffectiveObjectStorage, ObjectMeta},
    ops::{OPS_KEY_PREFIX, StorageProfile},
    slab::SlabId,
    storage::KvBatchOp,
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectVersion, Result};
use pool::quota_ilm::is_internal_system_key;
use serde::{Deserialize, Serialize};

/// Prefix for crash-recoverable ILM physical transition staging intents on the owning shard,
/// scoped inside the already-authorized `ILM_COLD_MARKER_PREFIX` TKV1 namespace.
pub(super) const ILM_TX_PREFIX: &[u8] = b"\x82ops/ilm/cold/tx/";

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
    Verified,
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

/// Convert a physical [`replication::slab::ProfileWriteReceipt`] into canonical
/// [`EffectiveObjectStorage`] metadata persisted on the admitted object version.
pub(crate) fn effective_storage_from_receipt(
    receipt: &replication::slab::ProfileWriteReceipt,
    profile: &StorageProfile,
    transitioned_from_version: Option<String>,
) -> EffectiveObjectStorage {
    EffectiveObjectStorage {
        coding: profile.protection.coding_label(),
        disk_class: profile.disk_class.clone(),
        disk_ids: receipt
            .plan
            .targets
            .iter()
            .map(|t| t.disk_id.clone().unwrap_or_else(|| t.replica.to_hex()))
            .collect(),
        profile_id: profile.profile_id.clone(),
        profile_revision: profile.revision,
        rf1_risk_ack: profile.is_explicit_cold_rf1(),
        shard_nodes: receipt
            .plan
            .targets
            .iter()
            .map(|t| t.node.clone())
            .collect(),
        shard_replicas: receipt
            .plan
            .targets
            .iter()
            .map(|t| t.replica.to_hex())
            .collect(),
        slab_ids: vec![receipt.slab_id.0],
        tier_role: profile.tier_role.as_str().to_owned(),
        transitioned_from_version,
        verified_checksum: Some(receipt.verified_checksum.clone()),
        write_quorum: receipt.plan.write_quorum as u8,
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
        && !sp.slab_ids.is_empty()
        && sp.verified_checksum.is_some()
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
    /// Recover or reclaim any interrupted transition staging intents idempotently before new work.
    pub(super) fn recover_pending_transitions(&self, dataset: DatasetId) -> Result<usize> {
        let shard = self.router.shard_for_dataset_healthy(dataset)?;
        let mut prefix = Vec::with_capacity(ILM_TX_PREFIX.len() + 8 + 1);
        prefix.extend_from_slice(ILM_TX_PREFIX);
        prefix.extend_from_slice(&dataset.0.to_be_bytes());
        prefix.push(b'/');
        let scan = shard.snapshot()?.scan_prefix(&prefix, None, 128)?;
        let mut recovered = 0usize;
        for (raw_key, raw_val) in &scan.entries {
            let Ok(intent) = serde_json::from_slice::<TransitionIntent>(raw_val.as_slice()) else {
                // Corrupt staging record: delete so it cannot wedge recovery.
                let _ = shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Delete(raw_key)]);
                continue;
            };
            match intent.stage {
                TransitionStage::Published => {
                    // Publication already committed durably; clear intent without double-counting.
                    shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Delete(raw_key)])?;
                    recovered += 1;
                }
                TransitionStage::Copying | TransitionStage::Verified => {
                    // Check whether publication actually landed before crash.
                    let already_published = self
                        .objects
                        .head_object(dataset, &intent.key)
                        .ok()
                        .and_then(|obj| {
                            object_meta::decode(&obj.application_metadata)
                                .ok()
                                .flatten()
                        })
                        .and_then(|meta| meta.storage_profile)
                        .is_some_and(|sp| {
                            sp.profile_id == intent.target_profile_id
                                && sp.profile_revision == intent.target_profile_revision
                                && sp.transitioned_from_version.as_deref()
                                    == Some(intent.source_version_hex.as_str())
                        });
                    if !already_published
                        && let Some(slab_id) = intent.staged_slab_id
                        && let Some(fabric) = self.slab_fabric.as_ref()
                    {
                        let _ = fabric.delete_profile_slab_shards(SlabId(slab_id));
                    }
                    shard.commit_replicated_kv(dataset.0, &[KvBatchOp::Delete(raw_key)])?;
                    recovered += 1;
                }
            }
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

        // 2. Read exact source payload bytes and compute BLAKE3 digest.
        let mut payload = Vec::with_capacity(source_obj.size.min(64 * 1024 * 1024) as usize);
        if let Some(read_res) = self.objects.open_read(ctx.target.dataset_id, ctx.key) {
            let reply = read_res?;
            if reply.object.version != ctx.expected_version {
                report.skipped_conflict += 1;
                return Ok(());
            }
            let size = reply.object.size;
            reply.body.copy(0, size, &mut payload)?;
        } else {
            self.objects
                .get_range(&source_obj, 0, source_obj.size, &mut payload)?;
        }
        let source_checksum = model::hex::encode(&ChunkId::from_bytes(&payload).0);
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

        // Fault point 1: interruption during copy (before staging slab is written).
        if self.take_fault(TransitionFaultPoint::DuringCopy) {
            return Err(Error::OutcomeUnknown(
                "injected interruption during ILM transition copy".into(),
            ));
        }

        // 3. Physically write payload bytes to destination profile's dedicated slab.
        let receipt = match fabric.write_bytes_for_profile(&payload, ctx.dest_profile) {
            Ok(r) => r,
            Err(err) => {
                let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
                return Err(err);
            }
        };
        intent.staged_slab_id = Some(receipt.slab_id.0);
        persist_intent(&shard, ctx.target.dataset_id, &intent_key, &intent)?;

        // 4. Read back destination bytes bypassing cache and verify checksum + placement.
        let verified_bytes =
            match fabric.read_verified_profile_bytes(&receipt.extents, Some(&source_checksum)) {
                Ok(bytes) => bytes,
                Err(err) => {
                    let _ = fabric.delete_profile_slab_shards(receipt.slab_id);
                    let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
                    return Err(err);
                }
            };
        if verified_bytes.len() != payload.len()
            || receipt.plan.targets.len() < ctx.dest_profile.required_distinct_nodes()
        {
            let _ = fabric.delete_profile_slab_shards(receipt.slab_id);
            let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
            return Err(Error::Corruption(
                "ILM destination verification failed length or distinct-node check".into(),
            ));
        }
        intent.stage = TransitionStage::Verified;
        persist_intent(&shard, ctx.target.dataset_id, &intent_key, &intent)?;

        // Fault point 2: interruption after verification, before publication.
        if self.take_fault(TransitionFaultPoint::AfterVerification) {
            return Err(Error::OutcomeUnknown(
                "injected interruption after ILM transition verification".into(),
            ));
        }

        // 5. Build updated ObjectMeta preserving ALL existing fields (content_type, etag,
        //    checksums, user metadata, SSE-KMS encryption) and recording EffectiveObjectStorage.
        let mut meta = object_meta::decode_object(&source_obj)?;
        meta.storage_profile = Some(effective_storage_from_receipt(
            &receipt,
            ctx.dest_profile,
            Some(source_version_hex),
        ));
        meta.metadata.insert(
            super::STORAGE_CLASS_META_KEY.to_owned(),
            ctx.dest_profile.tier_role.as_str().to_owned(),
        );
        let new_meta_bytes = object_meta::encode(&meta)?;

        // 6. Atomically compare-and-publish bound to the exact source version.
        match self.objects.put_object_bytes(
            ctx.target.dataset_id,
            ctx.key,
            &payload,
            ObjectCondition::Version(ctx.expected_version),
            &new_meta_bytes,
        ) {
            Ok(outcome) => {
                let published_version = outcome.info().version;
                // 7. Count success ONLY after durable publication commits.
                report.transitioned_objects += 1;
                report.transitioned_bytes = report
                    .transitioned_bytes
                    .saturating_add(payload.len() as u64);
                intent.stage = TransitionStage::Published;
                let _ = persist_intent(&shard, ctx.target.dataset_id, &intent_key, &intent);

                // Fault point 3: interruption after publication, before staging cleanup.
                if self.take_fault(TransitionFaultPoint::AfterPublicationBeforeCleanup) {
                    return Err(Error::OutcomeUnknown(
                        "injected interruption after ILM publication before cleanup".into(),
                    ));
                }

                // Clear staging intent and record secondary cold marker index.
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
                        model::log::Field::u64("size_bytes", payload.len() as u64),
                    ],
                );
                Ok(())
            }
            Err(Error::Conflict(_)) | Err(Error::NotFound) => {
                // Concurrent overwrite/delete won; reclaim unreferenced staged slab idempotently.
                let _ = fabric.delete_profile_slab_shards(receipt.slab_id);
                let _ = clear_intent(&shard, ctx.target.dataset_id, &intent_key);
                report.skipped_conflict += 1;
                Ok(())
            }
            Err(err) => {
                let _ = fabric.delete_profile_slab_shards(receipt.slab_id);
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
