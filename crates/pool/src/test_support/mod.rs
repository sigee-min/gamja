#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub(crate) mod replication;

use crate::{Pool, block::NativeBlockShard};
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    block::{Access, Attachment, VolumeId},
    replication::{ReplicaGroupId, ReplicaId},
    routing::{OwnerEpoch, ShardId},
};
use model::{DatasetId, Error, Result};
use std::path::{Path, PathBuf};
use volume::Limits;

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

pub(crate) fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub(crate) fn create_image(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Result<PathBuf> {
    let path = dir.join(name);
    drop(Pool::create_image(&path, bytes, limits)?);
    Ok(path)
}

pub(crate) fn setup_block_vol(
    pool: &Pool,
    shard: ShardId,
    vol: u8,
    epoch: u64,
    generation: u64,
    writer: u8,
    bytes: u64,
) -> Result<(NativeBlockShard, Access)> {
    let access = Access {
        volume: VolumeId([vol; 16]),
        shard,
        owner_epoch: OwnerEpoch(epoch),
        attachment: Attachment {
            generation,
            writer: [writer; 16],
        },
    };
    let owner = NativeBlockShard::new_for_test(pool.raw_store(), shard);
    owner.create_volume(access.volume, access.owner_epoch, bytes)?;
    owner.attach(access.volume, access.owner_epoch, access.attachment)?;
    Ok((owner, access))
}

pub(crate) fn create_file_inode(pool: &Pool, dataset: DatasetId, name: &str) -> Result<u64> {
    let fs = pool.filesystem(dataset, true)?;
    fs.create_node(
        fs.root(),
        name,
        FileKind::File,
        &FileSetAttributes::default(),
        None,
    )
    .map_err(Error::backend)
}
