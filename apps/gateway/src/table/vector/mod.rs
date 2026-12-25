//! Vector, hybrid, and multi-vector HTTP adapters, JSON codecs, and multi-partition pushdown.

pub(crate) mod codec;
pub(crate) mod embedding;
pub(crate) mod http;
pub(crate) mod pipeline;
pub(crate) mod pushdown;

pub use http::{VectorGatewayBackend, handle_target_compact_vectors};
pub(crate) use pipeline::{SearchMode, dispatch_search};
