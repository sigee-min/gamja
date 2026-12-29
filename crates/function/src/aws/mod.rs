//! AWS Lambda REST-JSON protocol surface (`2015-03-31` functions, `2017-03-31` tags).

pub mod dlq_router;
pub mod error;
pub mod esm_router;
pub mod esm_types;
mod execute;
mod plane_classify;
pub(crate) mod policy_router;
pub mod router;
pub mod types;
pub mod validation;
pub mod wire;

pub use execute::{dispatch, execute};
pub use router::classify_request;
pub use wire::{LambdaHttpRequest, LambdaHttpResponse};
