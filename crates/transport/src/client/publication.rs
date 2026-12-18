//! Service-specific publication frames reuse the ordinary mTLS routes.
use super::{AgentPool, sqs::format_sqs_shard_key};
use crate::wire;
use contracts::{
    sqs::SqsOperation,
    stack_rpc::{
        self,
        iam::{Observation, Observe},
        mutation::{Action, Evaluated, Kind, PublicationRequest, ServiceCall, ServiceReply},
    },
};
use model::Result;
use pki::PeerRole;

pub(crate) fn destination<P: std::borrow::Borrow<ServiceCall>>(
    request: &PublicationRequest<P>,
) -> (PeerRole, &'static str) {
    let iam = (PeerRole::Console, wire::table::PATH_PLATFORM_RPC);
    let function = (PeerRole::GatewayFunction, wire::table::PATH_PLATFORM_RPC);
    let c = match request {
        PublicationRequest::ObserveFunction(_) => return function,
        PublicationRequest::ObserveIam(_) => return iam,
        PublicationRequest::Publish(call) => &call.borrow().evaluation.context,
    };
    match c.kind {
        Kind::IamPolicy | Kind::IamRole => iam,
        Kind::Function | Kind::FunctionCode | Kind::EventSourceMapping => function,
        Kind::KvCluster => (PeerRole::GatewayKvstore, wire::table::PATH_PLATFORM_RPC),
        Kind::RdbDatabase | Kind::RdbRole => (PeerRole::GatewayRdb, wire::table::PATH_PLATFORM_RPC),
        Kind::Table => (PeerRole::GatewayTable, wire::table::PATH_OP),
        Kind::Queue => (
            PeerRole::GatewaySqs,
            match c.action {
                Action::Create => SqsOperation::CreateQueue.rpc_path(),
                Action::Update(_) => SqsOperation::SetQueueAttributes.rpc_path(),
                Action::Delete(_) => SqsOperation::DeleteQueue.rpc_path(),
                Action::Recover => SqsOperation::GetQueueAttributes.rpc_path(),
            },
        ),
        Kind::Bucket | Kind::BucketPolicy | Kind::Trigger | Kind::AutoIndex => {
            (PeerRole::GatewayS3, crate::server::catalog::PATH)
        }
    }
}

impl AgentPool {
    async fn call_publication<P, Resp>(
        &self,
        connection: super::Connection,
        request: &PublicationRequest<P>,
    ) -> Result<Resp>
    where
        P: std::borrow::Borrow<ServiceCall> + serde::Serialize,
        Resp: serde::de::DeserializeOwned,
    {
        let (_, path) = destination(request);
        connection
            .call_raw_binary_async(
                path,
                stack_rpc::encode(request)?,
                wire::MAX_MESSAGE,
                stack_rpc::decode,
            )
            .await
    }

    pub async fn observe_stack_function(
        &self,
        read: Evaluated<stack_rpc::function::Observe>,
    ) -> Result<Option<stack_rpc::function::LiveRow>> {
        let request = PublicationRequest::<ServiceCall>::ObserveFunction(Box::new(read));
        self.call_publication(self.primary_connection()?, &request)
            .await
    }

    pub async fn observe_stack_iam(
        &self,
        read: Evaluated<Observe>,
    ) -> Result<Option<Observation<Vec<u8>>>> {
        let request = PublicationRequest::<ServiceCall>::ObserveIam(Box::new(read));
        self.call_publication(self.primary_connection()?, &request)
            .await
    }

    pub async fn publish_stack_resource(&self, call: &ServiceCall) -> Result<ServiceReply> {
        let request = PublicationRequest::Publish(call);
        let c = &call.evaluation.context;
        let connection = if c.kind == Kind::Queue {
            self.connection_for_key(&format_sqs_shard_key(&c.target.account, &c.name))?
        } else {
            self.primary_connection()?
        };
        self.call_publication(connection, &request).await
    }
}
