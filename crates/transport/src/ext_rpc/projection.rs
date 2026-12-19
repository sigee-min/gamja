//! Projection routing and owner discovery over the shared extension RPC transport.

use super::{ExtRpcBinding, ExtRpcClient, unexpected_rpc_reply};
use crate::client::{Connection, shard_key};
use contracts::{
    projection_rpc::{
        ProjectionRpcReq, ProjectionRpcResp, decode_projection_rpc_req, decode_projection_rpc_resp,
        encode_projection_rpc_req, encode_projection_rpc_resp,
    },
    rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
};
use model::{Error, Result};
use std::collections::BTreeMap;

ext_rpc_service!(
    ProjectionClient,
    ProjectionService,
    ProjectionRpcReq,
    ProjectionRpcResp,
    encode_projection_rpc_req,
    decode_projection_rpc_req,
    encode_projection_rpc_resp,
    decode_projection_rpc_resp
);

impl ProjectionClient {
    /// The ready set is a transport optimization only. A positive reply
    /// requires durable placement at the receiver. Never send a mutation
    /// while searching for the unique endpoint.
    fn locate(&self, request: &ProjectionRpcReq) -> Result<(Connection, ProjectionRpcResp)> {
        let connections = self.target.all_group_leaders()?;
        let path = ProjectionService::rpc_path(request);
        let bytes = ProjectionService::encode_req(request)?;
        let mut result = None;
        for conn in connections {
            let response = conn.call_raw_binary(
                path,
                bytes.clone(),
                MAX_EXT_RPC_WIRE_BYTES,
                ProjectionService::decode_resp,
            )?;
            match (request, &response) {
                (ProjectionRpcReq::Origin(_), ProjectionRpcResp::Origin(None))
                | (ProjectionRpcReq::Inspect(_), ProjectionRpcResp::Inspect(None))
                | (ProjectionRpcReq::Get(_), ProjectionRpcResp::Get(None)) => continue,
                (ProjectionRpcReq::Origin(id), ProjectionRpcResp::Origin(Some(o)))
                    if &o.branch.branch_id == id => {}
                (ProjectionRpcReq::Get(id), ProjectionRpcResp::Get(Some(p)))
                    if &p.projection_id == id => {}
                (ProjectionRpcReq::Inspect(id), ProjectionRpcResp::Inspect(Some(p)))
                    if &p.projection.projection_id == id => {}
                _ => return Err(unexpected_rpc_reply("projection owner")),
            }
            if result.replace((conn, response)).is_some() {
                return Err(Error::conflict("ambiguous projection owner"));
            }
        }
        result.ok_or(Error::NotFound)
    }

    pub fn call(&self, req: &ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        match req {
            ProjectionRpcReq::List => {
                let mut by_id = BTreeMap::new();
                for items in fanout_pages!(self, req, ProjectionRpcResp::List, "ProjectionList") {
                    for item in items? {
                        if by_id.insert(item.projection_id.clone(), item).is_some() {
                            return Err(Error::conflict("multiple projection owners"));
                        }
                    }
                }
                Ok(ProjectionRpcResp::List(by_id.into_values().collect()))
            }
            ProjectionRpcReq::Origin(_) | ProjectionRpcReq::Inspect(_) => {
                self.locate(req).map(|(_, v)| v)
            }
            ProjectionRpcReq::Get(_) if self.target.is_multi_group() => match self.locate(req) {
                Ok((_, v)) => Ok(v),
                Err(Error::NotFound) => Ok(ProjectionRpcResp::Get(None)),
                Err(e) => Err(e),
            },
            ProjectionRpcReq::CreateOverlay(_, proof) => {
                let (conn, observed) =
                    self.locate(&ProjectionRpcReq::Origin(proof.branch.branch_id.clone()))?;
                if observed != ProjectionRpcResp::Origin(Some(proof.clone())) {
                    return Err(Error::conflict("projection origin changed"));
                }
                ProjectionService::call_on(&conn, req)
            }
            ProjectionRpcReq::DeleteBound(delete, expected) => {
                let (conn, observed) =
                    self.locate(&ProjectionRpcReq::Inspect(delete.projection_id.clone()))?;
                if !matches!(observed, ProjectionRpcResp::Inspect(Some(mount)) if mount.incarnation == *expected)
                {
                    return Err(Error::conflict("projection replaced"));
                }
                ProjectionService::call_on(&conn, req)
            }
            other => {
                let id = match other {
                    ProjectionRpcReq::Get(id) => id,
                    ProjectionRpcReq::Create(r) => &r.spec.projection_id,
                    ProjectionRpcReq::Delete(r) => &r.projection_id,
                    _ => unreachable!(),
                };
                ProjectionService::call_keyed(
                    &self.target,
                    &shard_key(&[b"projection", id.as_str().as_bytes()]),
                    req,
                )
            }
        }
    }
}
