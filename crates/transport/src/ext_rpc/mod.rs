//! Typed BLAKE3-sealed binary `:7000` extension RPC clients and Shield wire DTOs
//! for branch, table-branch, projection, AutoRAG, and Shield services.

mod branch_client;
mod clients;
pub mod handlers;
pub mod live_events;
pub mod rdb;
pub mod stack;

pub use branch_client::BranchClient;
pub use clients::{AutoRagClient, ProjectionClient};
pub use live_events::{
    AsyncLiveEventPublisher, LiveEventsClient, LiveEventsRpcExtension, LiveEventsRpcHandler,
    PATH_LIVE_EVENTS_POLL, PATH_LIVE_EVENTS_PUBLISH,
};

use crate::{
    client::Connection,
    control::{RestoreWormRequest, SealWormRequest},
};
use contracts::{
    events::CloudEvent,
    rpc_wire::{MAX_EXT_RPC_WIRE_BYTES, decode_rpc_wire, encode_rpc_wire},
    security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply},
    table::{
        BranchTableRpcReqRef, BranchTableRpcResp, PATH_BRANCH_TABLE_CALL,
        decode_branch_table_rpc_resp, encode_branch_table_rpc_req,
    },
};
use model::{Error, Result, binary::Magic};
use serde::{Deserialize, Serialize};

pub const PATH_AUTORAG_READ: &str = "/v1/autorag/read";
pub const PATH_AUTORAG_EVENT: &str = "/v1/autorag/event";
pub const PATH_AUTORAG_ADMIN: &str = "/v1/autorag/admin";

pub const PATH_SHIELD_READ: &str = "/v1/shield/read";
pub const PATH_SHIELD_EVENT: &str = "/v1/shield/event";
pub const PATH_SHIELD_ADMIN: &str = "/v1/shield/admin";

/// Typed binary-framed request routed to `/v1/shield/*`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ShieldRpcReq {
    Status,
    GetPolicy,
    ListQuarantine,
    ListEvents,
    RecordEvent(CloudEvent),
    UpdatePolicy(ShieldPolicy),
    Quarantine(QuarantinedPrincipal),
    Unquarantine { principal_id: String },
    ReplaceQuarantineList(Vec<QuarantinedPrincipal>),
    WormSeal(SealWormRequest),
    WormRestore(RestoreWormRequest),
    WormDelete { lock_id: String },
}

/// Typed binary-framed reply returned by `/v1/shield/*`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum ShieldRpcResp {
    Status(ShieldStatusReply<()>),
    Policy(ShieldPolicy),
    QuarantineList(Vec<QuarantinedPrincipal>),
    Events(Vec<CloudEvent>),
    Unit,
}

pub fn encode_shield_rpc_req(req: &ShieldRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::ShieldRpcWire, req)
}

pub fn decode_shield_rpc_req(bytes: &[u8]) -> Result<ShieldRpcReq> {
    decode_rpc_wire(Magic::ShieldRpcWire, bytes)
}

pub fn encode_shield_rpc_resp(resp: &ShieldRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::ShieldRpcWire, resp)
}

pub fn decode_shield_rpc_resp(bytes: &[u8]) -> Result<ShieldRpcResp> {
    decode_rpc_wire(Magic::ShieldRpcWire, bytes)
}

#[derive(Clone)]
pub(super) enum RpcTarget {
    Direct(Connection),
    Pooled(crate::AgentPool),
}

impl RpcTarget {
    pub(super) fn connection(&self) -> Result<Connection> {
        match self {
            Self::Direct(conn) => Ok(conn.clone()),
            Self::Pooled(pool) => pool.primary_connection(),
        }
    }

    pub(super) fn connection_for_key(&self, key: &[u8]) -> Result<Connection> {
        match self {
            Self::Direct(conn) => Ok(conn.clone()),
            Self::Pooled(pool) => pool.connection_for_key(key),
        }
    }

    pub(super) fn all_connections(&self) -> Result<Vec<Connection>> {
        match self {
            Self::Direct(conn) => Ok(vec![conn.clone()]),
            Self::Pooled(pool) => pool.all_group_leader_connections(),
        }
    }

    pub(super) fn shares_connection(&self, other: &Self) -> bool {
        match (self.connection(), other.connection()) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }
}

fn binary_call_on<Resp>(
    connection: &Connection,
    path: &str,
    body: Vec<u8>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Resp> {
    let reply = connection.raw_binary(path, body, MAX_EXT_RPC_WIRE_BYTES)?;
    decode(&reply)
}

pub(super) fn binary_call<Req, Resp>(
    target: &RpcTarget,
    path: &str,
    req: &Req,
    encode: fn(&Req) -> Result<Vec<u8>>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Resp> {
    let body = encode(req)?;
    let connection = target.connection()?;
    binary_call_on(&connection, path, body, decode)
}

pub(super) fn binary_call_keyed<Req, Resp>(
    target: &RpcTarget,
    key: &[u8],
    path: &str,
    req: &Req,
    encode: fn(&Req) -> Result<Vec<u8>>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Resp> {
    let body = encode(req)?;
    let connection = target.connection_for_key(key)?;
    binary_call_on(&connection, path, body, decode)
}

pub(super) fn fanout_binary_call<Req, Resp: Send + 'static>(
    target: &RpcTarget,
    path: &'static str,
    req: &Req,
    encode: fn(&Req) -> Result<Vec<u8>>,
    decode: fn(&[u8]) -> Result<Resp>,
) -> Result<Vec<Resp>> {
    let conns = target.all_connections()?;
    let body = encode(req)?;
    if conns.len() <= 1 {
        let conn = conns
            .into_iter()
            .next()
            .ok_or_else(|| Error::ResourceExhausted("no gamja-agent endpoints available".into()))?;
        return Ok(vec![binary_call_on(&conn, path, body, decode)?]);
    }
    let results: Vec<Result<Resp>> = model::exec::global_fanout_pool().map(conns, move |conn| {
        binary_call_on(&conn, path, body.clone(), decode)
    })?;
    results.into_iter().collect()
}

pub(super) fn keyed_bytes(prefix: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + tail.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(tail);
    key
}

/// Keep-alive binary RPC client for `/v1/branch/table`.
#[derive(Clone)]
pub struct BranchTableClient {
    target: RpcTarget,
}

impl BranchTableClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn call<'a>(&self, req: impl Into<BranchTableRpcReqRef<'a>>) -> Result<BranchTableRpcResp> {
        let req = req.into();
        binary_call(
            &self.target,
            PATH_BRANCH_TABLE_CALL,
            &req,
            |r| encode_branch_table_rpc_req(*r),
            decode_branch_table_rpc_resp,
        )
    }
}

/// Keep-alive binary RPC client for `/v1/shield/{read,event,admin}`.
#[derive(Clone)]
pub struct ShieldClient {
    target: RpcTarget,
}

impl ShieldClient {
    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RpcTarget::Pooled(pool),
        }
    }

    pub fn call(&self, req: &ShieldRpcReq) -> Result<ShieldRpcResp> {
        let path = match req {
            ShieldRpcReq::Status
            | ShieldRpcReq::GetPolicy
            | ShieldRpcReq::ListQuarantine
            | ShieldRpcReq::ListEvents => PATH_SHIELD_READ,
            ShieldRpcReq::RecordEvent(_) => PATH_SHIELD_EVENT,
            ShieldRpcReq::UpdatePolicy(_)
            | ShieldRpcReq::Quarantine(_)
            | ShieldRpcReq::Unquarantine { .. }
            | ShieldRpcReq::ReplaceQuarantineList(_)
            | ShieldRpcReq::WormSeal(_)
            | ShieldRpcReq::WormRestore(_)
            | ShieldRpcReq::WormDelete { .. } => PATH_SHIELD_ADMIN,
        };
        binary_call(
            &self.target,
            path,
            req,
            encode_shield_rpc_req,
            decode_shield_rpc_resp,
        )
    }
}

pub fn unexpected_rpc_reply(expected: &'static str) -> Error {
    Error::Corruption(format!("unexpected RPC reply variant: expected {expected}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::contract::assert_codec_contract;

    #[test]
    fn shield_rpc_wire_codec_contract() {
        assert_codec_contract(
            &ShieldRpcReq::Status,
            encode_shield_rpc_req,
            decode_shield_rpc_req,
        );
        assert_codec_contract(
            &ShieldRpcResp::Unit,
            encode_shield_rpc_resp,
            decode_shield_rpc_resp,
        );
    }
}
