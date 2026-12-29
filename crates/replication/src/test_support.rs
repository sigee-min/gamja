#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicatedBatch};
use model::Result;
use std::{path::Path, sync::Arc};
use volume::{Limits, Store, device::Group};

pub(crate) fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}

pub(crate) fn rep_id(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}

pub(crate) fn grp_id(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}

pub(crate) fn create_store(
    dir: &Path,
    name: &str,
    bytes: u64,
    limits: Limits,
) -> Result<Arc<Store>> {
    let path = dir.join(name);
    let group = Group::create_image(&path, bytes)?;
    let store = Store::new(group, limits)?;
    let backings = store
        .stable_backing_ids()?
        .expect("image store has stable backing id");
    store.approve_backings(&backings)?;
    Ok(Arc::new(store))
}

pub(crate) fn dummy_batch(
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
            mutation: volume::journal::approval::Decision::bind(
                b"BLK1dummy",
                &payload,
                [1; 16],
                order,
                term,
                0,
            )
            .unwrap(),
            payload_hash: model::ChunkId::from_bytes(&payload),
            payload,
        }],
    }
}
