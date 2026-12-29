//! Event Source Mapping (ESM) records, source-agnostic supervisor, and source adapters.
#![forbid(unsafe_code)]

mod poller;
mod pull;
pub mod record;
pub mod schedule;
mod sqs;
mod sqs_codec;
mod supervisor;
pub mod table_stream;
mod worker;

pub use poller::{EventSourcePoller, PollOutcome};
pub use pull::dispatch_sqs_destination;
pub use record::{
    EsmLease, EventSource, EventSourceMappingRecord, LeasedEventSourceMapping, Schedule,
};
pub use sqs::{SqsEventSourcePoller, SqsPollerConfig, SqsPollerRuntime};
pub use supervisor::{EsmSupervisor, EsmSupervisorConfig};
