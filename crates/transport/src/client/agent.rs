//! Remote `contracts::agent::AgentAdmin` client over `/v1/agent/{status,telemetry,admin}`.

use super::{ClientConfig, Connection};
use crate::wire::agent as agent_wire;
use contracts::{
    agent::{
        AgentAdmin, AgentStatus, AgentTelemetry, CapacityAnalysisDto, DeviceOpOutcome,
        DeviceOpRequest, NodeState, NodeStateRequest, OnlineGcReport, OnlineGcRequest,
        PromoteTermReply, PromoteTermRequest, SealSegmentReport, SealSegmentRequest, StepDownReply,
        StepDownRequest,
    },
    replication::{ReconcileReport, ReplicationStatus},
};
use model::Result;

#[derive(Clone)]
pub struct AgentClient {
    connection: Connection,
}

impl AgentClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::with_tls_config(config, Some(tls))
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<pki::tls::ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    pub(crate) fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.connection.shares_transport(&other.connection)
    }
}

impl AgentAdmin for AgentClient {
    fn status(&self) -> Result<AgentStatus> {
        self.connection.message(
            agent_wire::PATH_STATUS,
            agent_wire::encode_empty_request(agent_wire::CMD_STATUS),
            agent_wire::decode_json_response,
        )
    }

    fn telemetry(&self) -> Result<AgentTelemetry> {
        self.connection.message(
            agent_wire::PATH_TELEMETRY,
            agent_wire::encode_empty_request(agent_wire::CMD_TELEMETRY),
            agent_wire::decode_json_response,
        )
    }

    fn replication_status(&self) -> Result<Option<ReplicationStatus>> {
        self.connection.message(
            agent_wire::PATH_TELEMETRY,
            agent_wire::encode_empty_request(agent_wire::CMD_REPLICATION_STATUS),
            agent_wire::decode_json_response,
        )
    }

    fn trigger_online_gc(&self, request: OnlineGcRequest) -> Result<OnlineGcReport> {
        request.validate()?;
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_json_request(agent_wire::CMD_TRIGGER_ONLINE_GC, &request)?,
            agent_wire::decode_json_response,
        )
    }

    fn trigger_reconcile(&self) -> Result<ReconcileReport> {
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_empty_request(agent_wire::CMD_TRIGGER_RECONCILE),
            agent_wire::decode_json_response,
        )
    }

    fn set_node_state(&self, request: NodeStateRequest) -> Result<NodeState> {
        request.validate()?;
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_json_request(agent_wire::CMD_SET_NODE_STATE, &request)?,
            agent_wire::decode_json_response,
        )
    }

    fn planned_step_down(&self, request: StepDownRequest) -> Result<StepDownReply> {
        request.validate()?;
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_json_request(agent_wire::CMD_PLANNED_STEP_DOWN, &request)?,
            agent_wire::decode_json_response,
        )
    }

    fn promote_term(&self, request: PromoteTermRequest) -> Result<PromoteTermReply> {
        request.validate()?;
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_json_request(agent_wire::CMD_PROMOTE_TERM, &request)?,
            agent_wire::decode_json_response,
        )
    }

    fn seal_segment(&self, request: SealSegmentRequest) -> Result<SealSegmentReport> {
        request.validate()?;
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_json_request(agent_wire::CMD_SEAL_SEGMENT, &request)?,
            agent_wire::decode_json_response,
        )
    }

    fn analyze_capacity(&self) -> Result<CapacityAnalysisDto> {
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_empty_request(agent_wire::CMD_ANALYZE_CAPACITY),
            agent_wire::decode_json_response,
        )
    }

    fn device_op(&self, request: DeviceOpRequest) -> Result<DeviceOpOutcome> {
        self.connection.message(
            agent_wire::PATH_ADMIN,
            agent_wire::encode_json_request(agent_wire::CMD_DEVICE_OP, &request)?,
            agent_wire::decode_json_response,
        )
    }
}
