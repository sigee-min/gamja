//! Direct `1-hop` keep-alive RPC client for immutable `SlabFabric` shard reads and appends.

use super::{ClientConfig, Connection, impl_peer_client};
pub use contracts::slab::SlabAppendItem;
use contracts::{
    replication::ReplicaId,
    slab::{MAX_SEGMENT_HEADER_BYTES, SLAB_LIST_PAGE, SlabRef},
};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};

use crate::wire::{
    MAX_MESSAGE as MAX_BATCH_RPC_BYTES, MAX_SLAB_INLINE_STRIPE_BYTES as MAX_INLINE_STRIPE_BYTES,
    MAX_SLAB_STRIPE_HEADER_BYTES as MAX_STRIPE_HEADER_BYTES,
};

pub(crate) const PATH_SLAB_APPEND_STRIPE: &str = "/v1/slab/append_stripe";
pub(crate) const PATH_SLAB_APPEND_BATCH: &str = "/v1/slab/append_batch";
pub(crate) const PATH_SLAB_READ_RANGE: &str = "/v1/slab/read_range";
pub(crate) const PATH_SLAB_REPAIR_RANGE: &str = "/v1/slab/repair_range";
pub(crate) const PATH_SLAB_DESCRIBE_SLAB: &str = "/v1/slab/describe_slab";
pub(crate) const PATH_SLAB_COPY_STRIPE: &str = "/v1/slab/copy_stripe";
pub(crate) const PATH_SLAB_SURVEY_SLAB: &str = "/v1/slab/survey_slab";
pub(crate) const PATH_SLAB_LIST_SLABS: &str = "/v1/slab/list_slabs";
const MAX_DESCRIBE_REPLY_BYTES: usize = 2 * 1024 * 1024;

fn check_item(item: &SlabAppendItem<'_>) -> Result<()> {
    if item.segment_header.len() > MAX_SEGMENT_HEADER_BYTES
        || item.stripe_header.len() > MAX_STRIPE_HEADER_BYTES
    {
        return Err(Error::InvalidArgument(
            "slab segment/stripe header exceeds its RPC bound".into(),
        ));
    }
    if item.data.len() > MAX_INLINE_STRIPE_BYTES {
        return Err(Error::InvalidArgument(
            "slab stripe append exceeds single RPC frame limit".into(),
        ));
    }
    Ok(())
}

/// Keep-alive RPC client targeting a single owning shard peer for `1-hop` slab operations.
#[derive(Clone)]
pub struct SlabClient {
    connection: Connection,
}

impl SlabClient {
    impl_peer_client!(SlabClient, config_only);

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.connection.shares_transport(&other.connection)
    }

    /// Fused 1-RPC shard stripe append (atomically writing `segment_header` on first stripe
    /// and self-describing `stripe_header` before `data`).
    pub fn append_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let mut out = self.append_batch(&[SlabAppendItem {
            replica,
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        }])?;
        out.pop()
            .ok_or_else(|| Error::Corruption("slab append returned empty reply".into()))
    }

    /// A copy of a stripe the slab already holds, which a sealed slab takes too.
    pub fn copy_stripe(&self, item: &SlabAppendItem<'_>) -> Result<u64> {
        check_item(item)?;
        self.post_item(PATH_SLAB_COPY_STRIPE, item)
    }

    fn post_item(&self, path: &str, item: &SlabAppendItem<'_>) -> Result<u64> {
        let mut w = BinaryWriter::with_capacity(
            35 + item.segment_header.len() + item.stripe_header.len() + item.data.len(),
        );
        encode_append_item(&mut w, item)?;
        let reply = self.connection.raw_binary(path, w.into_bytes(), 16)?;
        let mut r = BinaryReader::new(&reply, "slab_append_reply");
        let offset = r.read_u64_be()?;
        r.finish()?;
        Ok(offset)
    }

    /// Coalesced 1-RPC batch shard append, automatically splitting only when payload > 1 MiB.
    pub fn append_batch(&self, items: &[SlabAppendItem<'_>]) -> Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        items.iter().try_for_each(check_item)?;
        if items.len() == 1 {
            return Ok(vec![self.post_item(PATH_SLAB_APPEND_STRIPE, &items[0])?]);
        }

        let mut all_offsets = Vec::with_capacity(items.len());
        let mut idx = 0usize;
        while idx < items.len() {
            let mut w = BinaryWriter::with_capacity(64 * 1024);
            w.write_u32_be(0);
            let mut count = 0u32;
            while idx < items.len() {
                let item = &items[idx];
                let item_len =
                    33 + item.segment_header.len() + item.stripe_header.len() + item.data.len();
                if count > 0 && w.len().saturating_add(item_len) > MAX_BATCH_RPC_BYTES {
                    break;
                }
                if w.len().saturating_add(item_len) > MAX_BATCH_RPC_BYTES {
                    return Err(Error::InvalidArgument(
                        "single slab batch item exceeds MAX_MESSAGE".into(),
                    ));
                }
                encode_append_item(&mut w, item)?;
                count += 1;
                idx += 1;
            }
            w.as_mut_vec()[..4].copy_from_slice(&count.to_be_bytes());
            let max_reply = usize::try_from(count).unwrap_or(1024) * 8 + 16;
            let reply =
                self.connection
                    .raw_binary(PATH_SLAB_APPEND_BATCH, w.into_bytes(), max_reply)?;
            let mut r = BinaryReader::new(&reply, "slab_append_batch_reply");
            for _ in 0..count {
                all_offsets.push(r.read_u64_be()?);
            }
            r.finish()?;
        }
        Ok(all_offsets)
    }

    pub fn read_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let len_u32 = u32::try_from(len)
            .map_err(|_| Error::InvalidArgument("slab read length exceeds u32".into()))?;
        let mut w = slab_prefix(37, replica, slab_id, Some(shard_index));
        w.write_u64_be(offset);
        w.write_u32_be(len_u32);
        let reply = self
            .connection
            .raw_binary(PATH_SLAB_READ_RANGE, w.into_bytes(), len)?;
        if reply.len() != len {
            return Err(Error::Corruption(
                "slab peer read_range returned short payload".into(),
            ));
        }
        Ok(reply)
    }

    pub fn repair_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        if data.len() > MAX_INLINE_STRIPE_BYTES {
            return Err(Error::InvalidArgument(
                "slab shard repair exceeds single RPC frame limit".into(),
            ));
        }
        let mut w = slab_prefix(40 + data.len(), replica, slab_id, Some(shard_index));
        w.write_u64_be(offset);
        w.write_bytes_u32(
            data,
            MAX_INLINE_STRIPE_BYTES,
            "slab_repair_data",
            Endian::Big,
        )?;
        let _ = self
            .connection
            .raw_binary(PATH_SLAB_REPAIR_RANGE, w.into_bytes(), 16)?;
        Ok(())
    }

    /// Cold `StripeDir` discovery: read encoded `SlabDescribePayload` for `(replica, slab_id)`.
    pub fn describe_slab(&self, replica: ReplicaId, slab_id: SlabRef) -> Result<Vec<u8>> {
        let w = slab_prefix(24, replica, slab_id, None);
        self.connection.raw_binary(
            PATH_SLAB_DESCRIBE_SLAB,
            w.into_bytes(),
            MAX_DESCRIBE_REPLY_BYTES,
        )
    }

    /// An encoded survey: a state byte, then the description if there is one.
    pub fn survey_slab(&self, replica: ReplicaId, slab_id: SlabRef) -> Result<Vec<u8>> {
        let w = slab_prefix(24, replica, slab_id, None);
        self.connection.raw_binary(
            PATH_SLAB_SURVEY_SLAB,
            w.into_bytes(),
            MAX_DESCRIBE_REPLY_BYTES + 1,
        )
    }

    /// One page of the slabs `replica` holds, above `after`.
    pub fn list_slabs(&self, replica: ReplicaId, after: SlabRef) -> Result<Vec<SlabRef>> {
        let w = slab_prefix(48, replica, after, None);
        let page = self.connection.raw_binary(
            PATH_SLAB_LIST_SLABS,
            w.into_bytes(),
            SLAB_LIST_PAGE * SlabRef::BYTES,
        )?;
        let mut r = BinaryReader::new(&page, "slab_list_reply");
        let mut slabs = Vec::with_capacity(page.len() / SlabRef::BYTES);
        while !r.is_empty() {
            slabs.push(SlabRef::read(&mut r)?);
        }
        Ok(slabs)
    }
}

fn slab_prefix(
    capacity: usize,
    replica: ReplicaId,
    slab_id: SlabRef,
    shard_index: Option<u8>,
) -> BinaryWriter {
    let mut w = BinaryWriter::with_capacity(capacity);
    w.write_bytes(&replica.0);
    w.write_bytes(&slab_id.to_bytes());
    if let Some(idx) = shard_index {
        w.write_u8(idx);
    }
    w
}

fn encode_append_item(w: &mut BinaryWriter, item: &SlabAppendItem<'_>) -> Result<()> {
    w.write_bytes(&item.replica.0);
    w.write_bytes(&item.slab_id.to_bytes());
    w.write_u8(item.shard_index);
    w.write_bytes_u16(
        item.segment_header,
        MAX_SEGMENT_HEADER_BYTES,
        "slab_segment_header",
        Endian::Big,
    )?;
    w.write_bytes_u16(
        item.stripe_header,
        MAX_STRIPE_HEADER_BYTES,
        "slab_stripe_header",
        Endian::Big,
    )?;
    w.write_bytes_u32(
        item.data,
        MAX_INLINE_STRIPE_BYTES,
        "slab_stripe_data",
        Endian::Big,
    )?;
    Ok(())
}
