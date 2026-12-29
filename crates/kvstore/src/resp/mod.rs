//! Streaming zero-copy RESP2 and RESP3 wire codec.

mod decoder;
pub mod encoder;
mod parse;
mod value;

pub use decoder::{MAX_FRAME_BYTES, RespDecodeError, RespDecoder};
pub use encoder::{encode_frame, encoded_len};
pub use value::{RespValue, RespVersion};
