use super::{TableServices, require_directory, require_platform_ensure};
use crate::table_2pc::decision::DecisionStore;
use contracts::table::decision::{DecisionPort, DecisionReply, DecisionRequest};
use model::{Error, Result};
use pki::PeerRole;

pub(super) fn dispatch(
    services: &TableServices,
    role: Option<PeerRole>,
    allow_platform: bool,
    request: &DecisionRequest,
) -> Result<DecisionReply> {
    if allow_platform || !matches!(role, Some(PeerRole::GatewayTable | PeerRole::Agent)) {
        return Err(Error::Unauthorized);
    }
    if let DecisionRequest::Branch { authority, .. } = request {
        // Only a routed Agent can address a branch reservation. The receiver
        // rechecks bucket placement and term and cannot forward a bound request.
        if role != Some(PeerRole::Agent) || authority.is_none() {
            return Err(Error::Unauthorized);
        }
        return services
            .gateway_decisions
            .as_ref()
            .ok_or_else(|| Error::outcome_unknown("branch decision router unavailable"))?
            .decision(request);
    }
    // The gateway bootstrap group need not own the decision bucket.
    // Only unbound gateway requests may forward. Agent RPCs terminate locally.
    if role == Some(PeerRole::GatewayTable) && request.id().is_some_and(|id| id.authority.is_none())
    {
        return services
            .gateway_decisions
            .as_ref()
            .ok_or_else(|| Error::outcome_unknown("decision router unavailable"))?
            .decision(request);
    }
    DecisionStore {
        clock: &model::time::SystemClock,
        table: services.table.as_ref(),
        directory: require_directory(services)?,
        ensure: require_platform_ensure(services)?,
    }
    .decision(request)
}
