//! Service-specific publication frames reuse the ordinary mTLS routes.
use super::{AgentPool, sqs::*};
use crate::wire;
use contracts::stack_rpc::{
    self,
    mutation::{Action, Kind, ServiceCall, ServiceReply},
};
use model::Result;
use pki::PeerRole;

pub(crate) fn destination(call: &ServiceCall) -> (PeerRole, &'static str) {
    let c = &call.evaluation.context;
    match c.kind {
        Kind::IamPolicy | Kind::IamRole => (PeerRole::Console, wire::table::PATH_PLATFORM_RPC),
        Kind::Function | Kind::FunctionCode => {
            (PeerRole::GatewayFunction, wire::table::PATH_PLATFORM_RPC)
        }
        Kind::KvCluster => (PeerRole::GatewayKvstore, wire::table::PATH_PLATFORM_RPC),
        Kind::RdbDatabase | Kind::RdbRole => (PeerRole::GatewayRdb, wire::table::PATH_PLATFORM_RPC),
        Kind::Table => (PeerRole::GatewayTable, wire::table::PATH_OP),
        Kind::Queue => (
            PeerRole::GatewaySqs,
            match c.action {
                Action::Create => PATH_SQS_CREATE_QUEUE,
                Action::Update(_) => PATH_SQS_SET_QUEUE_ATTRIBUTES,
                Action::Delete(_) => PATH_SQS_DELETE_QUEUE,
                Action::Recover => PATH_SQS_GET_QUEUE_ATTRIBUTES,
            },
        ),
        Kind::Bucket | Kind::BucketPolicy | Kind::AutoIndex => {
            (PeerRole::GatewayS3, wire::catalog::PATH)
        }
    }
}

impl AgentPool {
    pub async fn publish_stack_resource(&self, call: &ServiceCall) -> Result<ServiceReply> {
        let (_, path) = destination(call);
        let c = &call.evaluation.context;
        let connection = if c.kind == Kind::Queue {
            self.connection_for_key(&format_sqs_shard_key(&c.target.account, &c.name))?
        } else {
            self.primary_connection()?
        };
        let reply = connection
            .raw_binary_async(path, stack_rpc::encode(call)?, wire::MAX_MESSAGE)
            .await?;
        stack_rpc::decode(&reply)
    }
}
