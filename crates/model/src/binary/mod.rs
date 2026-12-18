//! Zero-panic big-endian and little-endian byte-slice readers, checked binary codecs,
//! and sealed BLAKE3 frames.
#![forbid(unsafe_code)]

mod codec;
pub mod contract;
pub mod der;
pub mod frame;
pub mod magic;
mod primitives;
mod reader;
mod writer;

pub use codec::{
    Decode, Encode, decode_sealed_frame, encode_sealed_frame, open_sealed_frame,
    seal_versioned_frame, seal_versioned_frame_with_prefix,
};
pub use contract::{
    assert_codec_contract, assert_rejects_legacy_json, assert_sealed_codec_contract,
    assert_unchecksummed_codec_contract,
};
pub use frame::{FrameScanStep, TailPolicy, on_tail, truncate};
pub use magic::Magic;
pub use primitives::{
    BLAKE3_TRAILER_LEN, ByteCursor, Endian, checked_u8_len, checked_u16_len, checked_u32_len,
    prefix_end, read_bytes, read_u16_be, read_u16_le, read_u32_be, read_u32_le, read_u64_be,
    read_u64_le, read_u128_be, read_u128_le, seal_blake3_frame, seal_blake3_frame_with,
    verify_blake3_frame,
};
pub use reader::BinaryReader;
pub use writer::BinaryWriter;
