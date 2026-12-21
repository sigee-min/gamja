use super::{ClientConfig, Connection, impl_peer_client};
use crate::{
    rpc::RpcResponse,
    wire::{self, Encoder, block},
};
use contracts::{
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, Relocation, RelocationAction,
        RelocationChange, RelocationImport, RelocationRequest, RelocationRow, RelocationState,
        RelocationTicket, SECTOR_BYTES, VolumeId,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result, io::trace};
use std::io::{Cursor, Read};

/// Blocking direct client for one block owner. The transfer cap is cached at connection setup.
#[derive(Clone)]
pub struct BlockClient {
    connection: Connection,
    maximum: usize,
}

impl BlockClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::connect(Connection::peer(config, None)?)
    }

    impl_peer_client!(BlockClient, tls_via | c | Self::connect(c));

    fn connect(connection: Connection) -> Result<Self> {
        let response = connection.post(block::PATH, Encoder::request(block::LIMIT).finish()?)?;
        let maximum = connection.decode(response, |d| Ok(d.u32()? as usize))?;
        let maximum =
            block::io_limit(maximum, connection.max_stream_bytes) / SECTOR_BYTES * SECTOR_BYTES;
        if maximum == 0 {
            return Err(Error::InvalidArgument(
                "block RPC needs at least one sector per transfer".into(),
            ));
        }
        Ok(Self { connection, maximum })
    }

    fn send_io(&self, cmd: u8, access: Access, range: Option<(u64, usize)>) -> Result<()> {
        let body = block::encode_io(cmd, access, range, self.maximum)?.finish()?;
        let response = self.connection.post(block::PATH, body)?;
        record_trace(&response, access);
        self.connection.decode(response, |_| Ok(()))
    }

    fn send_write(&self, cmd: u8, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        let header =
            block::encode_io(cmd, access, Some((offset, input.len())), self.maximum)?.finish()?;
        let length = header.len() + input.len();
        let mut request = Cursor::new(header).chain(input);
        let response = self.connection.post_reader(block::PATH, &mut request, Some(length))?;
        record_trace(&response, access);
        self.connection.decode(response, |_| Ok(()))
    }
}

fn record_trace(response: &RpcResponse, access: Access) {
    if trace::enabled()
        && let Some(request) = trace::current()
        && let Some(id) = response
            .headers()
            .get(trace::RESPONSE_ID_HEADER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse().ok())
    {
        request.record_owner_reply(access.shard.0, id);
    }
}

impl BlockOwner for BlockClient {
    fn max_io_bytes(&self) -> usize {
        self.maximum
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        let body =
            block::encode_io(block::READ, access, Some((offset, output.len())), self.maximum)?
                .finish()?;
        let response = self.connection.post(block::PATH_READ, body)?;
        record_trace(&response, access);
        if !response.is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption("invalid block error reply".into()))
            });
        }
        wire::stream::decode(
            &mut response.into_reader(),
            output.len() as u64,
            &mut Cursor::new(output),
        )
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.send_write(block::WRITE, access, offset, input)
    }

    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.send_write(block::WRITE_AND_FLUSH, access, offset, input)
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        self.send_io(block::DISCARD, access, Some((offset, bytes)))
    }

    fn flush(&self, access: Access) -> Result<()> {
        self.send_io(block::FLUSH, access, None)
    }
}

/// Dedicated mTLS principal used by the provisioner, separate from data-path credentials.
pub struct BlockAdminClient {
    connection: Connection,
    shard: ShardId,
    pool: [u8; 16],
}

impl BlockAdminClient {
    pub(crate) fn from_connection(connection: Connection, shard: ShardId, pool: [u8; 16]) -> Self {
        Self { connection, shard, pool }
    }

    pub fn with_tls(
        config: ClientConfig,
        shard: ShardId,
        pool: [u8; 16],
        ca: &[u8],
        certificate: &[u8],
        key: &[u8],
    ) -> Result<Self> {
        Ok(Self::from_connection(
            Connection::peer_tls(config, ca, certificate, key)?,
            shard,
            pool,
        ))
    }

    fn scope(&self, volume: VolumeId, epoch: OwnerEpoch) -> block::Scope {
        (volume, self.shard, epoch, self.pool)
    }

    fn call<T>(
        &self,
        encoder: Encoder,
        decode: impl FnOnce(&mut crate::wire::Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        self.connection.message(block::PATH_ADMIN, encoder, decode)
    }
}

impl BlockAdmin for BlockAdminClient {
    fn shard(&self) -> ShardId {
        self.shard
    }
    fn pool_id(&self) -> [u8; 16] {
        self.pool
    }
    fn import(&self) -> Option<&dyn BlockImport> {
        Some(self)
    }
    fn relocate(
        &self,
        request: RelocationRequest,
        action: RelocationAction,
    ) -> Result<RelocationState> {
        if request.source.shard != self.shard {
            return Err(Error::InvalidArgument(
                "Block relocation shard differs from client".into(),
            ));
        }
        let s = self.scope(request.source.volume, request.source.owner_epoch);
        self.call(
            block::Relocate(s, action, request.id, request.target_pool, request.source.attachment),
            block::decode_state,
        )
    }
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.call(block::Create(self.scope(volume, epoch), bytes), |_| Ok(()))
    }
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.call(block::Grant(self.scope(volume, epoch), attachment), |_| Ok(()))
    }
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.call(block::Revoke(self.scope(volume, epoch), attachment), |_| Ok(()))
    }
    fn verify_relocation(&self, volume: VolumeId, epoch: OwnerEpoch, proof: Relocation) -> Result<()> {
        self.call(block::VerifyRelocation(self.scope(volume, epoch), proof), |_| Ok(()))
    }
    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: Relocation,
        attachment: Attachment,
    ) -> Result<()> {
        if proof.writer_generation != attachment.generation {
            return Err(Error::InvalidArgument(
                "Block relocation attachment differs from proof".into(),
            ));
        }
        self.call(
            block::ActivateRelocation(self.scope(volume, epoch), proof, attachment.writer),
            |_| Ok(()),
        )
    }
    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.call(block::Delete(self.scope(volume, epoch)), |_| Ok(()))
    }
}

impl BlockImport for BlockAdminClient {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket> {
        self.call(block::BeginImport(import, self.shard, self.pool, resume), block::decode_ticket)
    }
    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>> {
        self.call(
            block::ImportRows(import, self.shard, self.pool, revision, after),
            block::decode_rows,
        )
    }
    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        let (header, length, mut body) = block::encode_import_batch(
            self.scope(import.volume, import.epoch),
            import,
            revision,
            sequence,
            changes,
        )?;
        let mut request = Cursor::new(header).chain(&mut body);
        let result = self.connection.post_reader(block::PATH_ADMIN, &mut request, Some(length))?;
        self.connection.decode(result, |_| Ok(()))
    }
    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.call(block::CheckImport(import, self.shard, self.pool, revision, sequence), |_| Ok(()))
    }
    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.call(block::PublishImport(import, self.shard, self.pool, revision, sequence), |_| Ok(()))
    }
}
