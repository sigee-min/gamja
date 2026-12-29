#![forbid(unsafe_code)]
//! NFSv4.0 over TCP. Persistent filesystem identities are provided by the backend.
#[cfg(test)]
extern crate self as nfs;
pub mod filesystem;
pub mod remote;
mod replay_log;
mod rpc;
mod server;
mod state;
pub mod wire;

pub use filesystem::{FileSystem, PreparedWriteBatch};
pub use server::{Config, RunningServer, Server};
pub use state::HandoffToken;
pub use wire::{NfsError, Result};
