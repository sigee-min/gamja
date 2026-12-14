//! Event Source Mapping (ESM) records, source-agnostic supervisor, and source adapters.
#![forbid(unsafe_code)]

pub mod poller;
mod pull;
pub mod record;
pub mod schedule;
pub mod sqs;
pub mod sqs_codec;
pub mod supervisor;
pub mod table_stream;
mod worker;

pub use poller::{EventSourcePoller, PollOutcome};
pub use pull::dispatch_sqs_destination;
pub use record::{
    EsmLease, EventSource, EventSourceMappingRecord, EventSourceMappingState, FunctionResponseType,
    LeasedEventSourceMapping, Schedule,
};
pub use sqs::{SqsEventSourcePoller, SqsPollerConfig, SqsPollerRuntime};
pub use sqs_codec::{
    SqsWireMessage, SqsWireMessageAttribute, build_sqs_event_payload, compute_deletable_messages,
};
pub use supervisor::{EsmSupervisor, EsmSupervisorConfig};
