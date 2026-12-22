#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
#[path = "integration/block_import.rs"]
mod block_import;
#[path = "integration/common.rs"]
mod common;
#[path = "integration/multi_group_routing.rs"]
mod multi_group_routing;
#[path = "integration/multiplex_agent.rs"]
mod multiplex_agent;
#[path = "integration/owner_paths.rs"]
mod owner_paths;
#[path = "integration/table_rpc.rs"]
mod table_rpc;

#[test]
fn public_client_wire_error_contract() {
    use transport::public_client::AwsErrorCode as C;
    let f = |raw: &str| {
        let g = C::from_wire(raw);
        let nf = g.is_not_found() as u8;
        let cf = (g.is_conflict() as u8) << 1;
        let th = (g.is_throttling() as u8) << 2;
        (g, nf | cf | th)
    };
    assert_eq!(
        f("  ns#ResourceNotFoundException: x "),
        (C::ResourceNotFoundException, 1)
    );
    assert_eq!(
        f("AWS.SimpleQueueService.NonExistentQueue;S"),
        (C::QueueDoesNotExist, 1)
    );
    assert_eq!(f("QueueAlreadyExists"), (C::QueueNameExists, 2));
    assert_eq!(
        f("AWS.SimpleQueueService.QueueDeletedRecently"),
        (C::QueueDeletedRecently, 2)
    );
    assert_eq!(
        f("AWS.SimpleQueueService.PurgeQueueInProgress"),
        (C::PurgeQueueInProgress, 2)
    );
    assert_eq!(
        f("TransactionCanceledException"),
        (C::TransactionCanceledException, 0)
    );
    assert_eq!(f("SlowDown"), (C::SlowDown, 4));
    assert_eq!(f("notfound"), (C::Unknown, 0));
    assert_eq!(f("Secret\nLeak"), (C::Unknown, 0));
}
