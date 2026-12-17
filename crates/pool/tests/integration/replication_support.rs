use crate::support::create_image;
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicatedBatch};
use model::{Error, Result};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use pool::approval::{Owner, Runtime};
pub use replication::test_support::FaultyQuorumPeer;
use replication::*;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
use volume::Limits;

pub fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

pub fn rep_id(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}

pub fn grp_id(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}

pub fn open_shared_runtime(image: &Path) -> Result<Arc<Runtime>> {
    Ok(Owner::open_for_serving(&[image.to_path_buf()], Limits::default())?.into_runtime())
}

pub fn make_cluster_slab(root: &Path) -> Result<Arc<replication::slab::SlabFabric>> {
    let img = root.join("cluster-slab.img");
    let transport = Arc::new(replication::slab::BlockTransport::new());
    let ring = transport.open_or_format_disk(
        rep_id(1),
        &img,
        volume::block_container::MIN_CONTAINER_CAPACITY,
        "disk-01",
    )?;
    let mut cfg = replication::slab::SlabConfig::new(vec![make_target(1, "rack-0")]);
    cfg.fault_tolerance = 0;
    cfg.meta_ring = Some(ring);
    Ok(Arc::new(replication::slab::SlabFabric::new(
        cfg, transport,
    )?))
}

pub fn open_shared_runtime_with_fabric(
    image: &Path,
    fabric: Arc<replication::slab::SlabFabric>,
) -> Result<Arc<Runtime>> {
    Ok(Owner::open_for_serving_with_fabric(
        &[image.to_path_buf()],
        Limits::default(),
        Some(fabric),
    )?
    .into_runtime())
}

pub fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
    ReplicaTarget {
        replica: rep_id(idx),
        pool: format!("{idx:032x}"),
        node: format!("node-{idx:02}"),
        zone: None,
        rack: Some(rack.to_owned()),
        backing_devices: vec![format!("nvme-{idx:02}")],
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class: MediaClass::default(),
        tier_role: TierRole::default(),
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

pub struct DispatchWorkers {
    runtime: Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}

impl DispatchWorkers {
    pub fn start(runtime: &Arc<Runtime>, count: usize) -> Self {
        let handles = (0..count)
            .map(|_| {
                let rt = runtime.clone();
                thread::spawn(move || -> Result<()> {
                    while !rt.is_closed_and_idle()? {
                        match rt.dispatch_batch(Duration::from_millis(10)) {
                            Ok(_) => {}
                            Err(Error::OutcomeUnknown(_)) => break,
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        Self {
            runtime: runtime.clone(),
            handles,
        }
    }

    pub fn shutdown(self) -> Result<()> {
        let _ = self.runtime.close_admission();
        for h in self.handles {
            let _ = h.join().expect("worker panicked");
        }
        Ok(())
    }
}

pub struct ReplicaNode {
    pub img: PathBuf,
    pub rt: Arc<Runtime>,
    pub state: Arc<ReplState>,
    pub applier: Arc<ReplicaApplier>,
    pub peer: Arc<FaultyQuorumPeer>,
}

impl ReplicaNode {
    pub fn open(
        dir: &Path,
        tag: &str,
        group: ReplicaGroupId,
        idx: u8,
        create: bool,
    ) -> Result<Self> {
        Self::open_with_slab(dir, tag, group, idx, create, None)
    }

    pub fn open_with_slab(
        dir: &Path,
        tag: &str,
        group: ReplicaGroupId,
        idx: u8,
        create: bool,
        fabric: Option<Arc<replication::slab::SlabFabric>>,
    ) -> Result<Self> {
        let img = if create {
            create_image(dir, &format!("{tag}.img"), 128 << 20, Limits::default())?
        } else {
            dir.join(format!("{tag}.img"))
        };
        let rt = match fabric {
            Some(f) => open_shared_runtime_with_fabric(&img, f)?,
            None => open_shared_runtime(&img)?,
        };
        let state = Arc::new(ReplState::new(
            rt.pool()
                .raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
        ));
        let archive = Arc::new(CatchupLog::open(
            dir.join(format!("clog-{tag}")),
            rt.pool()
                .raw_store_with_cap(volume::RawStoreTestCapability::acquire()),
            DEFAULT_MAX_CATCHUP_BYTES,
        )?);
        let applier = Arc::new(ReplicaApplier::new(
            group,
            rep_id(idx),
            rt.clone(),
            state.clone(),
            archive,
        )?);
        let peer = FaultyQuorumPeer::new(applier.clone());
        Ok(Self {
            img,
            rt,
            state,
            applier,
            peer,
        })
    }
}

pub fn start_quorum(
    group: ReplicaGroupId,
    primary_idx: u8,
    term: u64,
    primary: &ReplicaNode,
    followers: &[&ReplicaNode],
) -> Result<Arc<QuorumCoordinator>> {
    let peers = followers
        .iter()
        .map(|f| QuorumPeer {
            replica: f.peer.replica,
            node: format!("n-{}", f.peer.replica.0[15]),
            client: f.peer.clone(),
        })
        .collect();
    let coord = QuorumCoordinator::new(
        QuorumConfig::new(group, rep_id(primary_idx), AuthorityTerm(term)),
        peers,
        primary.state.clone(),
        primary.applier.replicated_log().clone(),
    )?;
    primary.applier.attach_coordinator(&coord);
    primary.rt.attach_quorum(coord.clone())?;
    Ok(coord)
}

pub fn dummy_batch(
    group: ReplicaGroupId,
    term: u64,
    order: u64,
    prev_term: u64,
    payload: bytes::Bytes,
) -> ReplicatedBatch {
    ReplicatedBatch {
        group,
        term: AuthorityTerm(term),
        leader: rep_id(1),
        prev_order: order - 1,
        prev_term: AuthorityTerm(prev_term),
        entry_term: AuthorityTerm(term),
        leader_commit: order,
        entries: vec![contracts::replication::ReplicatedEntry {
            shard_id: 0,
            order,
            epoch: 1,
            origin_incarnation: [1; 16],
            origin_sequence: order,
            mutation: b"BLK1dummy".to_vec(),
            payload_hash: model::ChunkId::from_bytes(&payload),
            payload,
        }],
    }
}
