#![forbid(unsafe_code)]
//! Gamja SQS storage-side engine: `_gamja.sqs.*` catalog over `TablePort`, sharded queue cells
//! over `OverlayWal` (`volume::Store::commit_kv_ops`) + `Arc<dyn SlabPort>`, O(1) timing wheel +
//! reactive `Notify` Long Polling, `.fifo` per-group lanes + 5m dedup, DLQ redrive & move tasks,
//! and `:7000` `/v1/sqs/*` `RpcServiceExtension`.

pub mod catalog;
pub mod cell;
pub mod engine;
pub mod extended;
pub mod md5;
pub mod rpc;
mod rpc_authz;

pub use cell::{
    store::{
        SingleSqsStoreRouter, SqsExtentRootVisitor, SqsStoreRouter, visit_sqs_snapshot_extents,
    },
    wheel::TimerMetricsSnapshot,
};
pub use engine::{SqsConfig, SqsEngine};
pub use rpc::SqsRpcExtension;
pub use transport::SqsRpcClient;
