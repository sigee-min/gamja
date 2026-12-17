use super::*;
use crate::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use model::Result;

#[test]
fn agent_dto_validation_enforces_bounds() -> Result<()> {
    assert_eq!(
        (
            NodeState::Active.code(),
            NodeState::Fenced.as_str(),
            NodeState::Degraded.code(),
            NodeState::Degraded.as_str()
        ),
        (0, "fenced", 5, "degraded")
    );
    assert_eq!(
        (
            MaintenanceKind::AutoSealer.as_str(),
            MaintenanceKind::VectorCompact.to_string().as_str()
        ),
        ("auto_sealer", "vector_compact")
    );
    OnlineGcRequest::default().validate()?;
    for t in [0, MAX_ONLINE_GC_TIMEOUT_MS + 1] {
        assert!(
            OnlineGcRequest {
                mark_timeout_ms: t,
                dry_run: false
            }
            .validate()
            .is_err()
        );
    }
    let (group, replica) = (ReplicaGroupId([1; 16]), ReplicaId([2; 16]));
    StepDownRequest {
        group,
        expected_term: AuthorityTerm(2),
        drain_timeout_ms: 5_000,
    }
    .validate()?;
    assert!(
        StepDownRequest {
            group,
            expected_term: AuthorityTerm::ZERO,
            drain_timeout_ms: 5_000
        }
        .validate()
        .is_err()
    );
    PromoteTermRequest {
        group,
        new_term: AuthorityTerm(3),
        min_required_order: 42,
        peers: vec![PromotePeer {
            replica,
            node: "node-b".into(),
            rpc_addr: "10.0.0.2:7000".into(),
        }],
        force_subquorum: false,
    }
    .validate()?;
    NodeStateRequest {
        state: NodeState::Cordoned,
        reason: "planned upgrade".into(),
    }
    .validate()?;
    assert!(
        NodeStateRequest {
            state: NodeState::Draining,
            reason: "x".repeat(MAX_AGENT_REASON_BYTES + 1)
        }
        .validate()
        .is_err()
    );
    Ok(())
}

#[test]
fn promote_stale_term_sentinel_keeps_wire_text() {
    let error = PromoteTermRequest::stale_term_error(AuthorityTerm(3), AuthorityTerm(5));
    assert_eq!(
        error.message(),
        Some("cannot promote replica to term 3; current durable term is 5")
    );
    assert!(PromoteTermRequest::is_stale_term_error(&error));
    assert!(!PromoteTermRequest::is_stale_term_error(
        &model::Error::Conflict("replica metadata not initialized".into())
    ));
    assert!(!PromoteTermRequest::is_stale_term_error(
        &model::Error::InvalidArgument(PromoteTermRequest::STALE_TERM_MARKER.into())
    ));
}
