//! Tenant-isolated User Block Volume and COW snapshot operations backed by `gamja-agent`.

use super::{CreateVolumeSnapshotRequest, ResolvedVolume, UserVolumesResponse, VolumeSnapshot};
use crate::{
    encode_hex,
    router::user::UserHttpAuth,
    user_ops::{ApiResult, UserOpsService, now_ms},
};
use contracts::{
    block::{BlockBranchCloneReq, BlockVolumeRestoreReq, BlockVolumeStatus, VolumeId},
    branch::{BranchId, BranchScope, BranchStatus, MAX_BRANCH_ID_BYTES},
    validation::{MAX_IDENTIFIER_BYTES, validate_identifier},
};
use model::{Error, Result};
use serde_json::Value;
use std::cmp::Reverse;

impl UserOpsService {
    pub async fn list_volumes(&self, auth: &UserHttpAuth) -> ApiResult<UserVolumesResponse> {
        let storage_volumes = self.block_volumes.list_volumes()?;
        let meta_map = self.catalogs.owners.load_volume_meta()?;
        let mut candidates: Vec<ResolvedVolume> = storage_volumes
            .into_iter()
            .filter(|info| info.status != BlockVolumeStatus::Retired)
            .map(|info| {
                let meta = meta_map.get(&info.volume_id).cloned();
                ResolvedVolume::from_storage(info, meta)
            })
            .collect();
        let checks: Vec<(String, String)> = candidates
            .iter()
            .map(|rec| ("volumes:Get".to_owned(), volume_arn(rec)))
            .collect();
        let allowed = self.authorize_authz_batch(auth, &checks).await?;
        let mut allowed_iter = allowed.into_iter();
        candidates.retain(|_| allowed_iter.next().unwrap_or(false));
        let volumes = candidates.into_iter().map(|rec| rec.volume).collect();
        Ok(UserVolumesResponse {
            volumes,
            storage_classes: vec!["gamja-block".to_owned(), "gamja-nvme-hot".to_owned()],
        })
    }

    pub async fn list_volume_snapshots(
        &self,
        auth: &UserHttpAuth,
        volume_id: &str,
    ) -> ApiResult<Vec<VolumeSnapshot>> {
        validate_identifier(volume_id, MAX_IDENTIFIER_BYTES, "invalid volume id")?;
        let vol = self
            .resolve_real_volume(volume_id)?
            .ok_or(Error::NotFound)?;
        self.require_volume(auth, &vol, "get", "volume snapshot access denied")
            .await?;
        let scope = BranchScope::Volume(vol.info.volume_id.clone());
        let branches = self.catalogs.branches.list_branches(Some(&scope))?;
        let mut snapshots: Vec<VolumeSnapshot> = branches
            .into_iter()
            .filter(|b| b.status != BranchStatus::Deleted)
            .map(|b| VolumeSnapshot {
                name: Some(snapshot_display_name(b.branch_id.as_str())),
                snap_id: b.branch_id.as_str().to_owned(),
                volume_id: vol.info.volume_id.clone(),
                size_bytes: Some(vol.info.capacity_bytes),
                state: Some(snapshot_state(b.status).to_owned()),
                created_at_ms: Some(b.created_at_ms),
            })
            .collect();
        snapshots.sort_by_key(|a| Reverse(a.created_at_ms));
        Ok(snapshots)
    }

    pub async fn create_volume_snapshot(
        &self,
        auth: &UserHttpAuth,
        volume_id: &str,
        req: CreateVolumeSnapshotRequest,
    ) -> ApiResult<VolumeSnapshot> {
        validate_identifier(volume_id, MAX_IDENTIFIER_BYTES, "invalid volume id")?;
        let snap_name = req.name.trim();
        validate_identifier(snap_name, MAX_IDENTIFIER_BYTES, "invalid snapshot name")?;
        let vol = self
            .resolve_real_volume(volume_id)?
            .ok_or(Error::NotFound)?;
        self.require_volume(auth, &vol, "snapshot", "volume snapshot creation denied")
            .await?;
        let source_volume = VolumeId::from_hex(&vol.info.volume_id)?;
        let mut rnd = [0u8; 4];
        getrandom::fill(&mut rnd).map_err(Error::backend)?;
        let branch_name = build_snapshot_branch_id(&rnd, snap_name)?;
        let cloned = self.block_volumes.create_snapshot(&BlockBranchCloneReq {
            source_volume,
            shard: vol.info.shard,
            branch_name: Some(branch_name),
            as_of_ms: None,
        })?;
        Ok(VolumeSnapshot {
            snap_id: cloned.branch_id,
            volume_id: vol.info.volume_id,
            name: Some(snap_name.to_owned()),
            size_bytes: Some(cloned.bytes),
            state: Some("ready".to_owned()),
            created_at_ms: Some(now_ms()),
        })
    }

    pub async fn restore_volume_snapshot(
        &self,
        auth: &UserHttpAuth,
        volume_id: &str,
        snap_id: &str,
    ) -> ApiResult<Value> {
        validate_identifier(volume_id, MAX_IDENTIFIER_BYTES, "invalid volume id")?;
        validate_identifier(snap_id, MAX_IDENTIFIER_BYTES, "invalid snapshot id")?;
        let _ = BranchId::parse(snap_id)?;
        let vol = self
            .resolve_real_volume(volume_id)?
            .ok_or(Error::NotFound)?;
        self.require_volume(auth, &vol, "restore", "volume restore denied")
            .await?;
        let restored = self
            .block_volumes
            .restore_snapshot(&BlockVolumeRestoreReq {
                volume_id: vol.info.volume_id,
                branch_id: snap_id.to_owned(),
                shard: Some(vol.info.shard),
            })?;
        Ok(serde_json::json!({
            "ok": true,
            "volume_id": restored.volume_id,
            "snap_id": restored.branch_id,
            "generation": restored.committed_generation,
            "restored_sectors": restored.restored_sectors,
            "deleted_sectors": restored.deleted_sectors,
            "restored_at_ms": restored.restored_at_ms,
        }))
    }

    pub(crate) fn resolve_real_volume(&self, volume_id: &str) -> Result<Option<ResolvedVolume>> {
        let Some(info) = self.block_volumes.get_volume(volume_id)? else {
            return Ok(None);
        };
        if info.status == BlockVolumeStatus::Retired {
            return Ok(None);
        }
        let meta = self.catalogs.owners.find_volume_meta(&info.volume_id)?;
        Ok(Some(ResolvedVolume::from_storage(info, meta)))
    }
}

fn build_snapshot_branch_id(rnd: &[u8; 4], snap_name: &str) -> Result<String> {
    let prefix = format!("snap-{}-", encode_hex(rnd));
    let sanitized: String = snap_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let max_suffix = MAX_BRANCH_ID_BYTES.saturating_sub(prefix.len());
    let suffix = if sanitized.len() > max_suffix {
        &sanitized[..max_suffix]
    } else {
        &sanitized
    };
    let candidate = format!("{prefix}{suffix}");
    let parsed = BranchId::parse(&candidate)?;
    Ok(parsed.as_str().to_owned())
}

fn snapshot_display_name(branch_id: &str) -> String {
    if let Some(rest) = branch_id.strip_prefix("snap-")
        && let Some((hex_part, name)) = rest.split_once('-')
        && hex_part.len() == 8
        && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
        && !name.is_empty()
    {
        return name.to_owned();
    }
    branch_id.to_owned()
}

const fn snapshot_state(status: BranchStatus) -> &'static str {
    match status {
        BranchStatus::Active | BranchStatus::Merging | BranchStatus::Merged => "ready",
        BranchStatus::Deleted => "deleted",
    }
}

impl UserOpsService {
    pub(crate) async fn require_volume(
        &self,
        auth: &UserHttpAuth,
        rec: &ResolvedVolume,
        action: &str,
        denied: &'static str,
    ) -> ApiResult<()> {
        let iam_action = match action {
            "get" => "volumes:Get",
            "snapshot" => "volumes:Snapshot",
            "restore" => "volumes:Promote",
            _ => "volumes:Get",
        };
        self.require_authz(auth, iam_action, &volume_arn(rec), denied)
            .await
    }
}

pub(crate) fn volume_arn(rec: &ResolvedVolume) -> String {
    let ns = rec
        .volume
        .namespace
        .as_deref()
        .or(rec.owner.as_deref())
        .unwrap_or("root");
    format!("arn:gamja:volumes::{ns}:volume/{}", rec.volume.id)
}

