#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub(crate) mod replication;

use crate::{Pool, approval::Runtime, block::NativeBlockShard};
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    block::{Access, Attachment, VolumeId},
    replication::{ReplicaGroupId, ReplicaId},
    routing::{OwnerEpoch, ShardId},
};

use model::{DatasetId, Error, Result};
use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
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

pub(crate) struct DispatchWorkers {
    runtime: Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}

impl DispatchWorkers {
    pub(crate) fn start(runtime: &Arc<Runtime>, count: usize) -> Self {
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

    pub(crate) fn shutdown(self) -> Result<()> {
        let _ = self.runtime.close_admission();
        for h in self.handles {
            let _ = h.join().expect("worker panicked");
        }
        Ok(())
    }
}

pub(crate) struct PartialRead {
    pub(crate) input: Cursor<Vec<u8>>,
    pub(crate) left: usize,
}

impl Read for PartialRead {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("interrupted"));
        }
        let max_len = output.len().min(self.left);
        let n = self.input.read(&mut output[..max_len])?;
        self.left -= n;
        Ok(n)
    }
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
