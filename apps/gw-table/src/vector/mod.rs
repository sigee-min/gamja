//! Vector, hybrid, and multi-vector HTTP adapters, JSON codecs, and multi-partition pushdown.

pub(crate) mod codec;
pub(crate) mod http;
pub(crate) mod hybrid;
pub(crate) mod pipeline;
pub(crate) mod pushdown;

#[cfg(test)]
pub use http::handle_target_query_vectors;
pub(crate) use http::handle_target_query_vectors_with_branch;
pub use http::{VectorGatewayBackend, handle_target_compact_vectors};
pub(crate) use hybrid::{
    handle_target_hybrid_search_with_branch, handle_target_multivec_search_with_branch,
};
