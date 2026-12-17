pub(crate) mod block;
mod codec;
mod error;
pub(crate) mod files;
pub(crate) mod input;
pub(crate) mod stream;
pub(crate) mod table;

pub(crate) use codec::{Decoder, Encoder};
pub(crate) use error::response as error_response;
pub(crate) const MAX_MESSAGE: usize = 1024 * 1024;
pub(crate) const MAX_STRING: usize = 4096;
pub(crate) const MAX_ERROR: usize = 2048;
pub(crate) const MAX_METADATA: usize = 16 * 1024;
pub(crate) const FRAME_BYTES: usize = 64 * 1024;
pub(crate) const REQUEST_MAGIC: &[u8; 8] = &model::binary::Magic::RpcRequest.as_8();
pub(crate) const RESPONSE_MAGIC: &[u8; 8] = &model::binary::Magic::RpcResponse.as_8();
pub(crate) const STREAM_MAGIC: &[u8; 8] = &model::binary::Magic::RpcStream.as_8();
pub(crate) const VERSION: u16 = 1;
pub(crate) const OBJECT_ACTIVATION_PATH: &str = "/v1/objects/activation";
pub(crate) const OBJECT_CLONE_PATH: &str = "/v1/objects/clone";
const RESPONSE_PREFIX_BYTES: usize = RESPONSE_MAGIC.len() + 2 + 1;
pub(crate) const MAX_OBJECT_ACTIVATION_REPLY: usize = RESPONSE_PREFIX_BYTES + 1 + 32;
pub(crate) const MAX_ERROR_REPLY: usize = RESPONSE_PREFIX_BYTES + 1 + 4 + MAX_ERROR;

pub(crate) fn object_owner_epoch(epoch: u64) -> model::Result<std::num::NonZeroU64> {
    std::num::NonZeroU64::new(epoch).ok_or(model::Error::InvalidArgument(
        "invalid object owner epoch".into(),
    ))
}

pub(crate) const HEAD: u8 = 5;
pub(crate) const DELETE: u8 = 8;
pub(crate) const LIST: u8 = 9;
pub(crate) const RENAME: u8 = 10;
pub(crate) const LOOKUP_PUBLICATION: u8 = 16;
pub(crate) const RANGE: u8 = 21;
pub(crate) const WRITE_OBJECT: u8 = 23;
pub(crate) const WRITE_OBJECT_ONCE: u8 = 24;
pub(crate) const CLONE_OBJECT: u8 = 25;
pub(crate) const MAX_OBJECT_WRITE_HEADER: usize = MAX_STRING + MAX_METADATA + 256;
pub(crate) const MAX_WIRE_OBJECT_BATCH: usize =
    (MAX_MESSAGE - MAX_STRING - 64) / (model::MAX_RESULT_BYTES + 4);
pub(crate) const MAX_SLAB_HEADER_BYTES: usize = 4096;
pub(crate) const MAX_SLAB_INLINE_STRIPE_BYTES: usize = 960 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_magics_are_distinct_and_non_colliding_with_volume() {
        assert_eq!(REQUEST_MAGIC, b"GJRPCREQ");
        assert_eq!(RESPONSE_MAGIC, b"GJRPCRSP");
        assert_eq!(STREAM_MAGIC, b"GJRPCSTM");
        assert_ne!(REQUEST_MAGIC, RESPONSE_MAGIC);
        assert_ne!(REQUEST_MAGIC, STREAM_MAGIC);
        assert_ne!(RESPONSE_MAGIC, STREAM_MAGIC);
    }
}
