use super::harness::{cluster_targets, open_cluster_transport};
use crate::{
    DEFAULT_ORPHAN_DELETE_GRACE_MS, ErasureProfile, OrphanShardGc, OrphanShardGcConfig, ReplState,
    SelfHealer, SlabConfig, SlabFabric,
    slab::{LocalSlabShard, SegmentHeader, ShardTransport, SlabDescribePayload},
    test_support::{ManualClock, create_store, pattern_bytes, rep_id},
};
use contracts::{
    replication::{ReconcilePolicy, ReplicaId, StripeHealth},
    slab::{ShardLoc, SlabId, SlabLoc, SlabPort},
};
use model::{Error, ErrorKind, Result};
use parking_lot::Mutex;
use std::{io, sync::Arc};
use volume::Limits;

struct ScrubTransport {
    shards: Mutex<Vec<LocalSlabShard>>,
    referenced_header: SegmentHeader,
    header_error: Mutex<Option<Error>>,
}

impl ShardTransport for ScrubTransport {
    fn append_stripe(
        &self,
        _: ReplicaId,
        _: SlabId,
        _: u8,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<u64> {
        panic!("reverse scrub must not append shards");
    }

    fn read_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: usize) -> Result<Vec<u8>> {
        panic!("reverse scrub must not read shard data");
    }

    fn repair_range(&self, _: ReplicaId, _: SlabId, _: u8, _: u64, _: &[u8]) -> Result<()> {
        panic!("reverse scrub must not repair shards");
    }

    fn delete_shard(&self, replica: ReplicaId, slab_id: SlabId, shard_index: u8) -> Result<()> {
        self.shards.lock().retain(|shard| {
            (shard.replica, shard.slab_id, shard.shard_index) != (replica, slab_id, shard_index)
        });
        Ok(())
    }

    fn describe_slab(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
    ) -> Result<Option<SlabDescribePayload>> {
        assert_eq!(replica.0, self.referenced_header.location.primary_replica);
        Ok(
            (slab_id == self.referenced_header.slab_id).then(|| SlabDescribePayload {
                location: self.referenced_header.location.clone(),
                stripes: Vec::new(),
            }),
        )
    }

    fn list_local_shards(&self) -> Result<Vec<LocalSlabShard>> {
        Ok(self.shards.lock().clone())
    }

    fn read_local_segment_header(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<SegmentHeader> {
        let mut header = self.referenced_header.clone();
        assert_eq!(shard_index, header.shard_index);
        assert_eq!(
            replica.0,
            header.location.shards[usize::from(shard_index)].replica
        );
        if slab_id == header.slab_id
            && let Some(error) = self.header_error.lock().take()
        {
            return Err(error);
        }
        header.slab_id = slab_id;
        header.location.slab_id = slab_id;
        Ok(header)
    }
}

#[test]
fn reverse_scrub_aborts_all_deletions_on_unreadable_ownership() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "reverse-scrub.img", 32 << 20, Limits::default())?;
    let config = OrphanShardGcConfig::default();
    let now_ms = config.grace_window_ms;
    let gc = OrphanShardGc::new(Arc::new(ReplState::new(store)), config)?;

    let orphan_id = SlabId(0xffff_ffff_0000_0001);
    let referenced_id = SlabId(0xffff_ffff_0000_0002);
    let shard_index = 1;
    let targets = cluster_targets(6);
    let entries = [orphan_id, referenced_id].map(|slab_id| LocalSlabShard {
        replica: rep_id(2),
        slab_id,
        shard_index,
        path: Default::default(),
        size_bytes: 4096,
        modified_ms: 0,
    });
    let transport = Arc::new(ScrubTransport {
        shards: Mutex::new(entries.to_vec()),
        referenced_header: SegmentHeader {
            version: SegmentHeader::VERSION,
            slab_id: referenced_id,
            shard_index,
            profile: ErasureProfile::RS_4_2,
            epoch: 1,
            created_at_ms: 0,
            location: SlabLoc {
                slab_id: referenced_id,
                primary_node: targets[0].node.clone(),
                primary_replica: rep_id(1).0,
                shards: targets
                    .iter()
                    .zip(0u8..)
                    .map(|(target, index)| ShardLoc {
                        index,
                        replica: target.replica.0,
                        node: target.node.clone(),
                    })
                    .collect(),
            },
        },
        header_error: Mutex::new(None),
    });
    let mut slab_config = SlabConfig::new(targets);
    slab_config.primary_hint = Some(rep_id(2));
    let fabric = SlabFabric::new(
        slab_config,
        Arc::clone(&transport) as Arc<dyn ShardTransport>,
    )?;
    assert_ne!(fabric.replica_prefix(), u32::MAX);

    // The aged orphan is classified first. A later error must discard the queued deletion.
    for error in [
        Error::Io(io::Error::other("ownership header read failed")),
        Error::Corruption("ownership header is corrupt".into()),
    ] {
        let expected_kind = error.kind();
        *transport.header_error.lock() = Some(error);
        let result = gc.reverse_scrub_local(transport.as_ref(), &fabric, now_ms);
        assert_eq!(result.unwrap_err().kind(), expected_kind);
        assert_eq!(transport.list_local_shards()?, entries);
    }

    let report = gc.reverse_scrub_local(transport.as_ref(), &fabric, now_ms)?;
    assert_eq!(report.kept_referenced, 1);
    assert_eq!(report.deleted_orphans, 1);
    assert_eq!(transport.list_local_shards()?, [entries[1].clone()]);
    Ok(())
}

#[test]
fn reverse_scrub_preserves_bitrot_shard_for_healer_and_fails_closed_on_corrupt_peer_header()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let store = create_store(dir.path(), "bitrot-scrub.img", 64 << 20, Limits::default())?;
    let (local, rings) = open_cluster_transport(dir.path(), 4)?;
    let targets = cluster_targets(4);
    let mut cfg = SlabConfig::new(targets);
    cfg.fault_tolerance = 1;
    cfg.primary_hint = Some(rep_id(1));
    cfg.meta_ring = Some(Arc::clone(&rings[0]));
    let fabric = Arc::new(SlabFabric::new(
        cfg,
        Arc::clone(&local) as Arc<dyn ShardTransport>,
    )?);

    let data = pattern_bytes(128 * 1024, 0xBEEF_CAFE);
    let ptr = fabric.put(&data)?;
    let sealed_slab = fabric.seal_active_slab()?;
    assert_eq!(sealed_slab, ptr.slab_id);

    let gc = Arc::new(OrphanShardGc::new(
        Arc::new(ReplState::new(store)),
        OrphanShardGcConfig::default(),
    )?);
    let healer = SelfHealer::new(
        Arc::clone(&fabric),
        Arc::clone(&gc),
        ReconcilePolicy {
            verify_checksums_on_scrub: true,
            ..ReconcilePolicy::default()
        },
        ManualClock::arc(10_000),
    )?;

    // Corrupt a referenced shard's data payload on disk.
    let stripes = fabric.directory().slab_stripes(sealed_slab);
    let shard1_rep = ReplicaId(stripes[0].location.shards[1].replica);
    let shard1_off = stripes[0].shard_disk_offsets[1].unwrap();
    let mut corrupt_byte = local.read_range(shard1_rep, sealed_slab, 1, shard1_off, 1)?;
    corrupt_byte[0] ^= 0x01;
    local.repair_range(shard1_rep, sealed_slab, 1, shard1_off, &corrupt_byte)?;

    // Reverse scrub keeps the referenced bitrot shard intact and does not abort.
    let future_ms = model::time::now_ms() + DEFAULT_ORPHAN_DELETE_GRACE_MS + 5_000;
    let scrub = gc.reverse_scrub_local(&*local, &fabric, future_ms)?;
    assert_eq!(scrub.kept_referenced, 3);
    assert_eq!(scrub.deleted_orphans, 0);

    // SelfHealer still heals the bitrot shard immediately.
    let heal = healer.sweep()?;
    assert_eq!(heal.corrupt_shards_healed, 1);
    assert!(matches!(
        healer.inspect_slab_health(sealed_slab)?,
        StripeHealth::Healthy
    ));

    // A peer-prefixed shard with an unreadable/corrupt ownership header fails closed and preserves all shards.
    let peer_prefix = fabric.replica_prefix().wrapping_add(1).max(1);
    let corrupt_peer_slab = SlabId((u64::from(peer_prefix) << 32) | 42);
    local.append_stripe(
        rep_id(1),
        corrupt_peer_slab,
        0,
        &[1u8; 8],
        &[2u8; 8],
        &[3u8; 64],
    )?;
    let before = local.list_local_shards()?;
    let err = gc
        .reverse_scrub_local(&*local, &fabric, future_ms)
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corruption);
    assert_eq!(local.list_local_shards()?, before);
    Ok(())
}
