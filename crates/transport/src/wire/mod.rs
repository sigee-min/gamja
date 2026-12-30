#[cfg(feature = "block")]
pub(crate) mod block;
mod codec;
mod error;
#[cfg(feature = "files")]
pub(crate) mod files;
#[cfg(feature = "object")]
pub(crate) mod input;
#[cfg(feature = "object")]
pub(crate) mod objects;
pub(crate) mod stream;
#[cfg(feature = "table")]
pub(crate) mod table;

pub(crate) use codec::{Decoder, Encoder};
pub(crate) use error::response as error_response;
pub(crate) const MAX_MESSAGE: usize = 1024 * 1024;
pub(crate) const MAX_STRING: usize = 4096;
pub(crate) const MAX_ERROR: usize = 2048;
pub(crate) const FRAME_BYTES: usize = 64 * 1024;
pub(crate) const REQUEST_MAGIC: &[u8; 8] = &model::binary::Magic::RpcRequest.as_8();
pub(crate) const RESPONSE_MAGIC: &[u8; 8] = &model::binary::Magic::RpcResponse.as_8();
pub(crate) const STREAM_MAGIC: &[u8; 8] = &model::binary::Magic::RpcStream.as_8();
pub(crate) const VERSION: u16 = 1;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ObjectRoute {
    Call,
    Read,
    Write,
    Activation,
    Clone,
}

impl ObjectRoute {
    pub(crate) const fn path(self) -> &'static str {
        match self {
            Self::Call => "/v1/objects",
            Self::Read => "/v1/objects/read",
            Self::Write => "/v1/objects/write",
            Self::Activation => "/v1/objects/activation",
            Self::Clone => "/v1/objects/clone",
        }
    }
}
const RESPONSE_PREFIX_BYTES: usize = RESPONSE_MAGIC.len() + 2 + 1;
/// The largest encoded error reply: the prefix, the kind tag and a length-prefixed detail.
pub(crate) const MAX_ERROR_REPLY: usize = RESPONSE_PREFIX_BYTES + 1 + 4 + MAX_ERROR;
pub(crate) const MAX_SLAB_STRIPE_HEADER_BYTES: usize = 4096;
pub(crate) const MAX_SLAB_INLINE_STRIPE_BYTES: usize = 960 * 1024;

crate::cfg_items! {
    feature = "object" => {
        pub(crate) const MAX_METADATA: usize = 16 * 1024;
        pub(crate) const MAX_OBJECT_ACTIVATION_REPLY: usize = RESPONSE_PREFIX_BYTES + 1 + 32;

        pub(crate) fn object_owner_epoch(epoch: u64) -> model::Result<std::num::NonZeroU64> {
            std::num::NonZeroU64::new(epoch).ok_or(model::Error::InvalidArgument(
                "invalid object owner epoch".into(),
            ))
        }
    }
}
