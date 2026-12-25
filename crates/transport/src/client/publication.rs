//! Service-specific publication frames reuse the ordinary mTLS routes.
use super::AgentPool;
#[cfg(feature = "sqs")]
use super::sqs::format_sqs_shard_key;
use crate::wire;
#[cfg(feature = "sqs")]
use contracts::sqs::SqsOperation;
#[cfg(feature = "sqs")]
use contracts::stack_rpc::mutation::Action;
use contracts::{
    public_api::ServiceId,
    stack_rpc::{
        self,
        iam::{Observation, Observe},
        mutation::{Evaluated, Kind, PublicationRequest, ServiceCall, ServiceReply},
    },
};
use model::Result;
use pki::PeerRole;

pub(crate) fn destination<P: std::borrow::Borrow<ServiceCall>>(
    request: &PublicationRequest<P>,
) -> Result<(PeerRole, &'static str)> {
    let (service, action) = match request {
        PublicationRequest::ObserveFunction(_) => (ServiceId::Lambda, None),
        PublicationRequest::ObserveIam(_) => (ServiceId::Iam, None),
        PublicationRequest::Publish(call) => {
            let c = &call.borrow().evaluation.context;
            (c.service(), Some(&c.action))
        }
    };
    Ok(match (service, action) {
        (ServiceId::Iam, _) => (PeerRole::Console, wire::table::PATH_PLATFORM_RPC),
        (ServiceId::Lambda, _) => (PeerRole::GatewayFunction, wire::table::PATH_PLATFORM_RPC),
        (ServiceId::Kvstore, _) => (PeerRole::GatewayKvstore, wire::table::PATH_PLATFORM_RPC),
        (ServiceId::RdsData, _) => (PeerRole::GatewayRdb, wire::table::PATH_PLATFORM_RPC),
        (ServiceId::DynamoDb, _) => (PeerRole::GatewayTable, wire::table::PATH_OP),
        #[cfg(feature = "sqs")]
        (ServiceId::Sqs, Some(action)) => (
            PeerRole::GatewaySqs,
            match action {
                Action::Create => SqsOperation::CreateQueue.rpc_path(),
                Action::Update(_) => SqsOperation::SetQueueAttributes.rpc_path(),
                Action::Delete(_) => SqsOperation::DeleteQueue.rpc_path(),
                Action::DisableRetain(_) => return Err(model::Error::Unauthorized),
                Action::Recover => SqsOperation::GetQueueAttributes.rpc_path(),
            },
        ),
        #[cfg(not(feature = "sqs"))]
        (ServiceId::Sqs, Some(_)) => return Err(model::Error::FeatureNotActive),
        (ServiceId::S3, _) => (PeerRole::GatewayS3, crate::server::catalog::PATH),
        _ => unreachable!("mutation service has no publication route"),
    })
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
        let (_, path) = destination(request)?;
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
            #[cfg(feature = "sqs")]
            {
                self.connection_for_key(&format_sqs_shard_key(&c.target.account, &c.name))?
            }
            #[cfg(not(feature = "sqs"))]
            return Err(model::Error::FeatureNotActive);
        } else {
            self.primary_connection()?
        };
        self.call_publication(connection, &request).await
    }
}
