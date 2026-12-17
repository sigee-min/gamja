//! Shared self-describing BLAKE3-sealed binary RPC framing helpers.

use model::{
    Error, Result,
    binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame},
};
use serde::{Serialize, de::DeserializeOwned};

const RPC_WIRE_VERSION: u16 = 1;

/// Maximum encoded size for promoted `:7000` extension RPC messages (`24 MiB`).
pub const MAX_EXT_RPC_WIRE_BYTES: usize = 24 * 1024 * 1024;

/// Encode a typed RPC payload wrapped in a BLAKE3-sealed `Magic` + version frame.
pub fn encode_rpc_wire<T: Serialize>(magic: Magic, value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value).map_err(Error::backend)?;
    if payload.len() > MAX_EXT_RPC_WIRE_BYTES {
        return Err(Error::InvalidArgument(
            "RPC wire payload exceeds maximum frame bound".into(),
        ));
    }
    seal_versioned_frame(
        magic.as_bytes(),
        RPC_WIRE_VERSION,
        Endian::Big,
        4 + payload.len(),
        |w| {
            w.write_bytes_u32(
                &payload,
                MAX_EXT_RPC_WIRE_BYTES,
                "rpc_wire_payload",
                Endian::Big,
            )
        },
    )
}

/// Decode a typed RPC payload from a BLAKE3-sealed `Magic`-tagged wire frame.
pub fn decode_rpc_wire<T: DeserializeOwned>(magic: Magic, bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_EXT_RPC_WIRE_BYTES + 128 {
        return Err(Error::InvalidArgument(
            "RPC wire frame exceeds maximum bound".into(),
        ));
    }
    let mut r = open_sealed_frame(
        bytes,
        magic.as_bytes(),
        RPC_WIRE_VERSION,
        Endian::Big,
        "rpc_wire",
    )?;
    let payload = r.read_bytes_u32(MAX_EXT_RPC_WIRE_BYTES, "rpc_wire_payload", Endian::Big)?;
    r.finish()?;
    serde_json::from_slice(payload)
        .map_err(|_| Error::Corruption("invalid RPC wire payload".into()))
}

/// Bind typed request/response encode/decode functions to one `Magic` tag.
#[macro_export]
macro_rules! define_rpc_wire_codec {
    (
        magic: $magic:expr,
        req: $req:ty => ($enc_req:ident, $dec_req:ident),
        resp: $resp:ty => ($enc_resp:ident, $dec_resp:ident) $(,)?
    ) => {
        pub fn $enc_req(req: &$req) -> model::Result<Vec<u8>> {
            $crate::rpc_wire::encode_rpc_wire($magic, req)
        }
        pub fn $dec_req(bytes: &[u8]) -> model::Result<$req> {
            $crate::rpc_wire::decode_rpc_wire($magic, bytes)
        }
        pub fn $enc_resp(resp: &$resp) -> model::Result<Vec<u8>> {
            $crate::rpc_wire::encode_rpc_wire($magic, resp)
        }
        pub fn $dec_resp(bytes: &[u8]) -> model::Result<$resp> {
            $crate::rpc_wire::decode_rpc_wire($magic, bytes)
        }
    };
}
