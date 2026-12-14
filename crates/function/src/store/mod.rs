//! Durable Function metadata and code bundle adapters.
#![forbid(unsafe_code)]

mod alias_target;
mod children;
mod cleanup;
mod code;
mod esm;
pub(crate) use esm::Checkpoint;
mod event_invoke_config;
mod invocations;
mod legacy_guard;
mod metadata;
mod policy;
mod rows;
mod sqs_queue;
mod sqs_redrive;

pub use code::ObjectCodeBundleStore;
pub use legacy_guard::verify_no_legacy_lambda_tables;
pub use metadata::PlatformFunctionMetadataStore;
pub use sqs_queue::{FUNCTION_INTERNAL_SQS_NAMESPACE, SqsAsyncInvocationQueue};

fn service_error(error: impl std::fmt::Display) -> crate::FunctionError {
    crate::FunctionError::Service(error.to_string())
}
