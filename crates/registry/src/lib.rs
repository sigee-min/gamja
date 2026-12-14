#![forbid(unsafe_code)]
//! Embedded OCI Distribution protocol adapter over object/state service contracts.
pub mod authentication;
mod blob;
pub mod console;
mod discovery;
pub mod ecr;
mod manifest;
mod server;
mod storage;
mod upload;
pub mod wire;
pub use authentication::{Action, Authorizer, ClientPeer, EcrAuthzRequest, EcrGrant};
pub use contracts::stream_admission::{PlaneAdmissionHook, PlaneThrottleError};
pub use server::{Config, Gateway, MemoryReserve, PersistentState};
