//! KV gateway operations on one stack member. Only the Agent resolves the physical branch.
use super::{
    BatchGetReq, GetItemReq, MAX_PLATFORM_WIRE_FRAME_BYTES, QueryReq, TableRpcRequest,
    TableRpcResponse, TransactWriteReq, decode_rpc_request, encode_rpc_request,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selector {
    pub owner: String,
    pub namespace: String,
    pub region: String,
    pub cluster: String,
    pub stack: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub selector: Selector,
    pub incarnation: String,
}

pub enum Read {
    Check,
    Get(GetItemReq),
    Batch(BatchGetReq),
    Query(QueryReq),
}

pub trait KvBranchPort: Send + Sync {
    fn bind(&self, selector: &Selector) -> Result<String>;
    fn read(&self, binding: &Binding, read: Read) -> Result<TableRpcResponse>;
    fn transact(&self, binding: &Binding, req: &TransactWriteReq) -> Result<()>;
}

pub const PREFIX: &[u8] = model::binary::Magic::KvBranchRpcWire.as_bytes();
#[derive(Serialize, Deserialize)]
pub enum Operation {
    Bind(Selector),
    Read(Binding),
    Transact(Binding),
}

// Keep binary row values and the KV engine's normal item and transaction limits.
impl Operation {
    pub fn encode(&self, body: Option<TableRpcRequest>) -> Result<Vec<u8>> {
        let mut out = PREFIX.to_vec();
        serde_json::to_writer(&mut out, self).map_err(Error::backend)?;
        out.push(b'\n');
        if let Some(body) = body {
            out.extend(encode_rpc_request(&body)?);
        }
        if out.len() > MAX_PLATFORM_WIRE_FRAME_BYTES {
            return Err(Error::InvalidArgument("KV branch frame too large".into()));
        }
        Ok(out)
    }

    pub fn decode(frame: &[u8]) -> Result<(Self, Option<TableRpcRequest>)> {
        let bytes = frame.strip_prefix(PREFIX).ok_or(Error::Unauthorized)?;
        let end = bytes
            .iter()
            .position(|b| *b == b'\n')
            .filter(|len| *len <= 8192)
            .ok_or(Error::Unauthorized)?;
        let op = serde_json::from_slice(&bytes[..end]).map_err(|_| Error::Unauthorized)?;
        let raw = &bytes[end + 1..];
        Ok((
            op,
            (!raw.is_empty())
                .then(|| decode_rpc_request(raw))
                .transpose()?,
        ))
    }
}

impl Read {
    pub fn into_body(self) -> Option<TableRpcRequest> {
        Some(match self {
            Self::Check => return None,
            Self::Get(r) => TableRpcRequest::GetItem(r),
            Self::Batch(r) => TableRpcRequest::BatchGet(r),
            Self::Query(r) => TableRpcRequest::Query(r),
        })
    }
    pub fn from_body(body: Option<TableRpcRequest>) -> Result<Self> {
        Ok(match body {
            None => Self::Check,
            Some(TableRpcRequest::GetItem(r)) => Self::Get(r),
            Some(TableRpcRequest::BatchGet(r)) => Self::Batch(r),
            Some(TableRpcRequest::Query(r)) => Self::Query(r),
            _ => return Err(Error::Unauthorized),
        })
    }
}
