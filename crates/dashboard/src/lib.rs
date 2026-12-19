#![forbid(unsafe_code)]
//! Embedded monochrome operations console. Rendering stays in the browser; telemetry is bounded.
pub mod assets;
pub mod data_source;
#[cfg(feature = "admin-ui")]
mod history;
#[cfg(feature = "admin-ui")]
pub mod management;
#[cfg(feature = "admin-ui")]
pub mod model;
#[cfg(feature = "admin-ui")]
pub mod provider;
pub mod rdb;
#[cfg(feature = "admin-ui")]
mod sampler;
pub mod usage;

#[cfg(feature = "admin-ui")]
pub use sampler::{Dashboard, Settings};
