use contracts::{
    block::{Access, Attachment, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use volume::Value;

// Sector bytes are ordinary Volume tree values. The existing tree collector follows
// their overflow pages, so an opaque physical pointer never escapes the block store.
pub(super) const PREFIX: &[u8] = contracts::storage::BLOCK_KEY_PREFIX;
pub(super) const SHARD_PREFIX_BYTES: usize = PREFIX.len() + 4;
pub(super) const SCOPE_BYTES: usize = SHARD_PREFIX_BYTES + 16;
pub(super) const SECTOR_KEY_BYTES: usize = SCOPE_BYTES + 8;
const STATE_BYTES: usize = 8 + 8 + 8 + 16 + 1;

pub(super) struct Scope([u8; SCOPE_BYTES]);

impl Scope {
    pub(super) fn new(shard: ShardId, volume: VolumeId) -> Result<Self> {
        volume.validate()?;
        let mut key = [0; SCOPE_BYTES];
        key[..SHARD_PREFIX_BYTES].copy_from_slice(&Self::shard_prefix(shard));
        key[SHARD_PREFIX_BYTES..].copy_from_slice(&volume.0);
        Ok(Self(key))
    }

    pub(super) fn shard_prefix(shard: ShardId) -> [u8; SHARD_PREFIX_BYTES] {
        let mut prefix = [0; SHARD_PREFIX_BYTES];
        prefix[..PREFIX.len()].copy_from_slice(PREFIX);
        prefix[PREFIX.len()..].copy_from_slice(&shard.0.to_be_bytes());
        prefix
    }

    pub(super) fn from_sector_key(key: &[u8]) -> Result<Self> {
        Ok(Self(model::binary::read_bytes::<SCOPE_BYTES>(
            key.get(..SCOPE_BYTES).ok_or_else(corruption)?,
        )?))
    }

    pub(super) fn volume(&self) -> VolumeId {
        let mut volume = [0u8; 16];
        volume.copy_from_slice(&self.0[SHARD_PREFIX_BYTES..]);
        VolumeId(volume)
    }

    pub(super) fn key(&self) -> &[u8; SCOPE_BYTES] {
        &self.0
    }

    pub(super) fn sector(&self, index: u64) -> [u8; SECTOR_KEY_BYTES] {
        let mut key = [0; SECTOR_KEY_BYTES];
        key[..SCOPE_BYTES].copy_from_slice(&self.0);
        key[SCOPE_BYTES..].copy_from_slice(&index.to_be_bytes());
        key
    }
}

pub(super) use contracts::block::BlockVolumeStatus as Status;

#[derive(Clone, Copy)]
pub(super) struct State {
    pub owner_epoch: OwnerEpoch,
    pub bytes: u64,
    pub attachment: Attachment,
    pub status: Status,
}

impl State {
    pub(super) fn new(owner_epoch: OwnerEpoch, bytes: u64) -> Self {
        Self {
            owner_epoch,
            bytes,
            attachment: Attachment {
                generation: 0,
                writer: [0; 16],
            },
            status: Status::Detached,
        }
    }

    pub(super) fn encode(&self) -> [u8; STATE_BYTES] {
        let mut value = [0; STATE_BYTES];
        value[..8].copy_from_slice(&self.owner_epoch.0.to_be_bytes());
        value[8..16].copy_from_slice(&self.bytes.to_be_bytes());
        value[16..24].copy_from_slice(&self.attachment.generation.to_be_bytes());
        value[24..40].copy_from_slice(&self.attachment.writer);
        value[40] = match self.status {
            Status::Detached => 0,
            Status::Attached => 1,
            Status::Retired => 2,
            Status::MovingOut => 3,
            Status::Staging => 4,
        };
        value
    }

    pub(super) fn decode(value: &[u8]) -> Result<Self> {
        if value.len() != STATE_BYTES {
            return Err(corruption());
        }
        let status = match value[40] {
            0 => Status::Detached,
            1 => Status::Attached,
            2 => Status::Retired,
            3 => Status::MovingOut,
            4 => Status::Staging,
            _ => return Err(corruption()),
        };
        let owner_epoch = OwnerEpoch(model::binary::read_u64_be(&value[..8])?);
        let bytes = model::binary::read_u64_be(&value[8..16])?;
        let generation = model::binary::read_u64_be(&value[16..24])?;
        let writer = model::binary::read_bytes::<16>(&value[24..40])?;
        if owner_epoch.0 == 0
            || bytes == 0
            || !bytes.is_multiple_of(SECTOR_BYTES as u64)
            || (generation == 0) != (writer == [0; 16])
            || (generation == 0 && status == Status::Attached)
        {
            return Err(corruption());
        }
        Ok(Self {
            owner_epoch,
            bytes,
            attachment: Attachment { generation, writer },
            status,
        })
    }

    pub(super) fn check_owner(&self, epoch: OwnerEpoch) -> Result<()> {
        if self.owner_epoch != epoch || !matches!(self.status, Status::Detached | Status::Attached)
        {
            return Err(Error::Conflict("stale or retired block owner".into()));
        }
        Ok(())
    }

    pub(super) fn check_access(&self, access: Access) -> Result<()> {
        self.check_owner(access.owner_epoch)?;
        if self.status != Status::Attached || self.attachment != access.attachment {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

pub(super) fn load(value: Option<Value>) -> Result<State> {
    State::decode(&value.ok_or(Error::NotFound)?)
}

fn corruption() -> Error {
    Error::Corruption("invalid persisted block volume state".into())
}
