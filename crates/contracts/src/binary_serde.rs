#![forbid(unsafe_code)]
//! Single-authority bounded Serde binary representation over `model::binary` primitives.
//!
//! Owns structural field order, endianness, bounded length prefixes, recursion depth,
//! duplicate map-key rejection, pre-allocation caps, and zero-allocation wire sizing.

mod adapters;
mod decode;
mod encode;
mod wire;

pub use adapters::{
    RawBytesOwned, RawBytesRef, canonical_map_u16, opt_raw_bytes, opt_str_u32, opt_usize_u32,
    raw_bytes, str_63, str_u32, usize_u32, vec_raw_bytes, vec_u8_len,
};
pub use decode::{BinaryDeserializer, decode_exact, decode_prefix};
pub use encode::{
    BinarySerializer, StructSerializer, encode_into, encoded_len, skip_none_in_human_readable,
};
pub use wire::{LenWidth, WireConfig, WireError, WireInput, WireSink};

use model::{
    Result,
    binary::{open_sealed_frame, seal_versioned_frame, seal_versioned_frame_with_prefix},
};
use serde::{Deserialize, Serialize};

/// Encode `value` into a BLAKE3-sealed versioned frame using `config`'s endianness.
pub fn encode_sealed<T: Serialize + ?Sized>(
    magic: &[u8],
    version: u16,
    hint: usize,
    value: &T,
    config: WireConfig,
) -> Result<Vec<u8>> {
    seal_versioned_frame(magic, version, config.endian, hint, |w| {
        encode_into(w.as_mut_vec(), value, config)
    })
}

/// Encode `value` into a BLAKE3-sealed versioned frame preceded by `prefix`.
pub fn encode_sealed_with_prefix<T: Serialize + ?Sized>(
    prefix: &[u8],
    magic: &[u8],
    version: u16,
    hint: usize,
    value: &T,
    config: WireConfig,
) -> Result<Vec<u8>> {
    seal_versioned_frame_with_prefix(prefix, magic, version, config.endian, hint, |w| {
        encode_into(w.as_mut_vec(), value, config)
    })
}

/// Verify and decode a BLAKE3-sealed versioned frame using `config`.
pub fn decode_sealed<'a, T: Deserialize<'a>>(
    bytes: &'a [u8],
    magic: &[u8],
    version: u16,
    config: WireConfig,
) -> Result<T> {
    let reader = open_sealed_frame(bytes, magic, version, config.endian, config.label)?;
    decode_exact(WireInput::from_slice(reader.remaining()), config)
}
