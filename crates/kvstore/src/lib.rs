//! Stateless L5 KVStore protocol crate: zero-copy RESP2/RESP3 streaming codec
//! and single-authority `TablePort` DDB command engine.

#![forbid(unsafe_code)]

mod auth;
pub mod control;
pub mod engine;
pub mod pubsub;
pub mod resp;

pub use auth::StaticPasswordAuth;
pub use control::{
    CLUSTER_STATUS_AVAILABLE, ClusterEndpoint, ClusterPage, CreateClusterInput,
    DEFAULT_KVSTORE_PORT, KvstoreClusterRecord, KvstoreControlStore, MAX_CLUSTER_TAGS,
    ModifyClusterInput, validate_cluster_id, validate_tag_keys, validate_tags,
};
pub use engine::{Keyspace, KvEngine, SessionState};
pub use pubsub::{PubSubBroker, PubSubConfig, SubscriberHandle};
pub use resp::{RespDecoder, RespValue, RespVersion, encode_frame, encoded_len};
