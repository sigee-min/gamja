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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::user_ops::UserApiError;
    use crate::{
        branch_ops::BranchCatalogService,
        shared::tests::test_tables,
        user_volumes_hooks::{VolumeOwnerMeta, block_client::BlockVolumePort},
    };
    use auth::{
        Authority,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
    };
    use contracts::{
        block::{
            BlockBranchCloneReq, BlockBranchCloneResp, BlockVolumeInfo, BlockVolumeRestoreReq,
            BlockVolumeRestoreResp, BlockVolumeStatus,
        },
        branch::{
            AsOfPoint, BranchId, BranchPort, BranchRef, BranchScope, BranchStatus, CreateBranchReq,
            DeleteBranchReq, DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
        },
        routing::{OwnerEpoch, ShardId},
    };
    use parking_lot::Mutex;
    use std::{
        collections::BTreeMap,
        net::{IpAddr, Ipv4Addr},
        sync::Arc,
    };

    async fn setup_test_auth(authority: &Authority, inline_policy_json: &str) -> UserHttpAuth {
        let store = authority.authz_store();
        let actor = ActorAuthority::root();
        if store.get_namespace("root").unwrap().is_none() {
            store
                .upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace: "root".into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }
        store
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: "Administrator".into(),
                    description: None,
                    trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                    attached_policies: Vec::new(),
                    inline_policy_json: Some(inline_policy_json.to_owned()),
                    permission_boundary: None,
                    max_session_secs: 3_600,
                    allow_console_admin: true,
                    enabled: true,
                },
            )
            .unwrap();
        let sess = authority
            .local_login(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "admin",
                zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()),
            )
            .await
            .unwrap();
        UserHttpAuth {
            principal: sess.principal,
            cookie: sess.cookie,
            csrf_token: sess.csrf_token,
            signing_access_key: None,
            signing_credential: None,
            authz_principal: None,
        }
    }

    fn sample_resolved(vol_id: &str, owner: Option<&str>, ns: Option<&str>) -> ResolvedVolume {
        ResolvedVolume::from_storage(
            BlockVolumeInfo {
                volume_id: vol_id.to_owned(),
                shard: ShardId(1),
                owner_epoch: OwnerEpoch(1),
                capacity_bytes: 65_536,
                status: BlockVolumeStatus::Detached,
                attachment_generation: 0,
            },
            Some(VolumeOwnerMeta {
                owner: owner.map(str::to_owned),
                namespace: ns.map(str::to_owned),
                ..Default::default()
            }),
        )
    }

    #[tokio::test]
    async fn authorize_volume_enforces_iam_policy_without_owner_bypass() -> Result<()> {
        let vol_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let rec_alice = sample_resolved(vol_id, Some("alice"), Some("alice"));
        let rec_bob = sample_resolved("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Some("bob"), Some("bob"));

        let svc_ro = crate::user_ops::tests::test_user_ops(Some(test_tables())).await;
        let ro_auth = setup_test_auth(
            &svc_ro.authority,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"volumes:Get","Resource":"arn:gamja:volumes::alice:volume/*"}]}"#,
        )
        .await;
        assert!(
            svc_ro
                .require_volume(&ro_auth, &rec_alice, "get", "denied")
                .await
                .is_ok()
        );
        assert!(matches!(
            svc_ro
                .require_volume(&ro_auth, &rec_alice, "snapshot", "denied")
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            svc_ro
                .require_volume(&ro_auth, &rec_alice, "restore", "denied")
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        assert!(matches!(
            svc_ro
                .require_volume(&ro_auth, &rec_bob, "get", "denied")
                .await,
            Err(UserApiError::Forbidden(_))
        ));

        let svc_rw = crate::user_ops::tests::test_user_ops(Some(test_tables())).await;
        let rw_auth = setup_test_auth(
            &svc_rw.authority,
            &format!(
                r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"volumes:*","Resource":"arn:gamja:volumes::alice:volume/{vol_id}"}}]}}"#
            ),
        )
        .await;
        assert!(
            svc_rw
                .require_volume(&rw_auth, &rec_alice, "snapshot", "denied")
                .await
                .is_ok()
        );
        assert!(
            svc_rw
                .require_volume(&rw_auth, &rec_alice, "restore", "denied")
                .await
                .is_ok()
        );
        assert!(matches!(
            svc_rw
                .require_volume(&rw_auth, &rec_bob, "get", "denied")
                .await,
            Err(UserApiError::Forbidden(_))
        ));
        Ok(())
    }

    struct MockBlockBranchStore {
        volumes: Mutex<BTreeMap<String, BlockVolumeInfo>>,
        branches: Mutex<Vec<BranchRef>>,
        fail_next: Mutex<bool>,
    }

    impl BlockVolumePort for MockBlockBranchStore {
        fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
            if *self.fail_next.lock() {
                return Err(Error::backend_message("agent block backend down"));
            }
            Ok(self.volumes.lock().values().cloned().collect())
        }

        fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
            if *self.fail_next.lock() {
                return Err(Error::backend_message("agent block backend down"));
            }
            Ok(self.volumes.lock().get(volume_id).cloned())
        }

        fn create_snapshot(&self, req: &BlockBranchCloneReq) -> Result<BlockBranchCloneResp> {
            if *self.fail_next.lock() {
                return Err(Error::backend_message("agent block backend down"));
            }
            let vid = req.source_volume.to_hex();
            let vol = self
                .volumes
                .lock()
                .get(&vid)
                .cloned()
                .ok_or(Error::NotFound)?;
            let bid = req.branch_name.clone().unwrap_or_else(|| "snap-1".into());
            self.branches.lock().push(BranchRef {
                branch_id: BranchId::parse(&bid)?,
                parent_branch: None,
                scope: BranchScope::Volume(vid),
                base_generation: 7,
                base_timestamp_ms: 1_700_000_000_000,
                created_at_ms: 1_700_000_000_000,
                overlay_key_count: 0,
                status: BranchStatus::Active,
                owner: None,
            });
            Ok(BlockBranchCloneResp {
                branch_id: bid,
                base_generation: 7,
                bytes: vol.capacity_bytes,
                branch_name: req.branch_name.clone(),
                as_of_ms: req.as_of_ms,
            })
        }

        fn restore_snapshot(&self, req: &BlockVolumeRestoreReq) -> Result<BlockVolumeRestoreResp> {
            if *self.fail_next.lock() {
                return Err(Error::backend_message("agent block backend down"));
            }
            let vol = self
                .volumes
                .lock()
                .get(&req.volume_id)
                .cloned()
                .ok_or(Error::NotFound)?;
            if vol.status != BlockVolumeStatus::Detached {
                return Err(Error::Conflict(
                    "cannot restore snapshot onto an attached block volume".into(),
                ));
            }
            Ok(BlockVolumeRestoreResp {
                volume_id: req.volume_id.clone(),
                branch_id: req.branch_id.clone(),
                shard: vol.shard,
                restored_sectors: 2,
                deleted_sectors: 1,
                committed_generation: 11,
                restored_at_ms: 1_700_000_001_000,
            })
        }
    }

    impl BranchPort for MockBlockBranchStore {
        fn create_branch(&self, _req: &CreateBranchReq) -> Result<BranchRef> {
            Err(Error::InvalidArgument("unsupported".into()))
        }
        fn get_branch(&self, _branch_id: &BranchId) -> Result<BranchRef> {
            Err(Error::NotFound)
        }
        fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
            if *self.fail_next.lock() {
                return Err(Error::backend_message("agent block backend down"));
            }
            let guard = self.branches.lock();
            Ok(guard
                .iter()
                .filter(|b| scope.is_none_or(|s| &b.scope == s))
                .cloned()
                .collect())
        }
        fn delete_branch(&self, _req: &DeleteBranchReq) -> Result<()> {
            Ok(())
        }
        fn diff_branches(&self, _req: &DiffBranchReq) -> Result<DiffPage> {
            Ok(DiffPage::default())
        }
        fn merge_branch(&self, _req: &MergeBranchReq) -> Result<MergeReport> {
            Err(Error::InvalidArgument("unsupported".into()))
        }
        fn resolve_as_of(&self, _as_of: AsOfPoint) -> Result<u64> {
            Ok(0)
        }
        fn adopt_legacy_owner(
            &self,
            _branch_id: &BranchId,
            _owner: &contracts::branch::BranchOwner,
        ) -> Result<()> {
            Err(Error::NotFound)
        }
        fn branch_frame_format(&self) -> Result<contracts::branch::BranchFrameFormat> {
            Ok(contracts::branch::BranchFrameFormat::Gjbr02)
        }
    }

    #[tokio::test]
    async fn volume_ops_never_fabricate_from_owner_meta_and_fail_closed_on_attached_or_error()
    -> Result<()> {
        let vol_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let backend = Arc::new(MockBlockBranchStore {
            volumes: Mutex::new(BTreeMap::new()),
            branches: Mutex::new(Vec::new()),
            fail_next: Mutex::new(false),
        });
        let mut svc = crate::user_ops::tests::test_user_ops(Some(test_tables()))
            .await
            .with_branch_backend(Some(backend.clone()));
        svc.catalogs.branches = BranchCatalogService::with_backend(backend.clone());

        // Seeding ownership metadata alone MUST NOT fabricate a fake volume when storage has none.
        svc.catalogs.owners.save_volume_meta(
            vol_id,
            &VolumeOwnerMeta {
                owner: Some("alice".into()),
                namespace: Some("alice".into()),
                ..Default::default()
            },
        )?;
        let alice = setup_test_auth(
            &svc.authority,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"volumes:*","Resource":"*"}]}"#,
        )
        .await;
        assert!(svc.list_volumes(&alice).await.unwrap().volumes.is_empty());
        assert!(matches!(
            svc.list_volume_snapshots(&alice, vol_id).await,
            Err(UserApiError::Core(Error::NotFound))
        ));

        // Seed real Attached volume on agent backend -> appears in list and snapshot succeeds.
        backend.volumes.lock().insert(
            vol_id.to_owned(),
            BlockVolumeInfo {
                volume_id: vol_id.to_owned(),
                shard: ShardId(1),
                owner_epoch: OwnerEpoch(1),
                capacity_bytes: 131_072,
                status: BlockVolumeStatus::Attached,
                attachment_generation: 1,
            },
        );
        let listed = svc.list_volumes(&alice).await.unwrap();
        assert_eq!(listed.volumes.len(), 1);
        assert_eq!(listed.volumes[0].capacity_bytes, 131_072);
        assert_eq!(listed.volumes[0].mount_state, "attached");

        let snap = svc
            .create_volume_snapshot(
                &alice,
                vol_id,
                CreateVolumeSnapshotRequest {
                    name: "before-upgrade".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(snap.name.as_deref(), Some("before-upgrade"));
        assert_eq!(
            svc.list_volume_snapshots(&alice, vol_id)
                .await
                .unwrap()
                .len(),
            1
        );

        // Restore while Attached MUST fail closed with Conflict!
        assert!(matches!(
            svc.restore_volume_snapshot(&alice, vol_id, &snap.snap_id)
                .await,
            Err(UserApiError::Core(Error::Conflict(_)))
        ));

        // Detach volume -> restore hits real storage engine and returns real generation + counts.
        backend.volumes.lock().get_mut(vol_id).unwrap().status = BlockVolumeStatus::Detached;
        let restored = svc
            .restore_volume_snapshot(&alice, vol_id, &snap.snap_id)
            .await
            .unwrap();
        assert_eq!(restored["ok"], true);
        assert_eq!(restored["generation"], 11);
        assert_eq!(restored["restored_sectors"], 2);
        assert_eq!(restored["deleted_sectors"], 1);

        // Backend error fails closed on list, snapshot, and restore!
        *backend.fail_next.lock() = true;
        assert!(matches!(
            svc.list_volumes(&alice).await,
            Err(UserApiError::Core(Error::Backend(_)))
        ));
        assert!(matches!(
            svc.create_volume_snapshot(
                &alice,
                vol_id,
                CreateVolumeSnapshotRequest {
                    name: "fail-snap".into(),
                }
            )
            .await,
            Err(UserApiError::Core(Error::Backend(_)))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn volumes_fail_closed_503_when_branch_and_state_backends_unavailable() {
        let svc = crate::user_ops::tests::test_user_ops(None)
            .await
            .with_branch_backend(None);
        let auth = setup_test_auth(
            &svc.authority,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"volumes:*","Resource":"*"}]}"#,
        )
        .await;
        let vol_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let is_503 = |err: UserApiError| {
            crate::shared::error_mapper::ConsoleErrorMapper::user_to_response(&err).status()
                == http::StatusCode::SERVICE_UNAVAILABLE
        };
        assert!(is_503(svc.list_volumes(&auth).await.unwrap_err()));
        assert!(is_503(
            svc.list_volume_snapshots(&auth, vol_id).await.unwrap_err()
        ));
        assert!(is_503(
            svc.create_volume_snapshot(
                &auth,
                vol_id,
                CreateVolumeSnapshotRequest {
                    name: "unavail-snap".into(),
                },
            )
            .await
            .unwrap_err()
        ));
        assert!(is_503(
            svc.restore_volume_snapshot(&auth, vol_id, "snap-0001")
                .await
                .unwrap_err()
        ));
    }
}
