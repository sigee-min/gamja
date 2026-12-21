//! Legacy `2012-11-05` AWS Query (`application/x-www-form-urlencoded` -> XML) wire codec.

mod parse;
mod render;

pub(super) use parse::decode_query_request;
pub use render::encode_xml_response;
