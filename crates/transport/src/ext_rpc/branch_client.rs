//! Multi-`ReplicaGroup` sharded binary RPC client for Branch and Stack Branch RPCs.

use super::{
    RpcTarget, binary_call, binary_call_keyed, fanout_binary_call, keyed_bytes,
    unexpected_rpc_reply,
};
use crate::client::Connection;
use contracts::{
    branch::BranchFrameFormat,
    branch_rpc::{
        BranchRpcReq, BranchRpcResp, PATH_BRANCH_CALL, PATH_BRANCH_STACK, StackBranchRpcReq,
        StackBranchRpcResp, decode_branch_rpc_resp, decode_stack_branch_rpc_resp,
        encode_branch_rpc_req, encode_stack_branch_rpc_req,
    },
    branch_stack::{
        Admitted, CreateRestorePoint, CreateStackReq, DeleteRestorePoint, ListRestorePoints,
        ListStackReq, MergePreview, MergeReq, Page, PreviewReq, Promote, RestorePoint,
        RollbackReport, RollbackReq, StackAuthContext, StackBranchError, StackBranchPort,
        StackBranchResult, StackDiffPage, StackDiffReq, StackRef,
    },
    rpc_wire::MAX_EXT_RPC_WIRE_BYTES,
};
use model::{Error, Result};
use std::{borrow::Cow, collections::BTreeMap};

fn probe_branch_frame_format(connection: &Connection, body: Vec<u8>) -> Result<BranchFrameFormat> {
    let reply = match connection.raw_binary(PATH_BRANCH_CALL, body, MAX_EXT_RPC_WIRE_BYTES) {
        Ok(reply) => reply,
        Err(err) if is_legacy_frame_probe_rejection(&err) => return Ok(BranchFrameFormat::Gjbr01),
        Err(err) => return Err(err),
    };
    match decode_branch_rpc_resp(&reply)? {
        BranchRpcResp::FrameFormat(format) => Ok(format),
        _ => Err(unexpected_rpc_reply("FrameFormat")),
    }
}

fn is_legacy_frame_probe_rejection(err: &Error) -> bool {
    let message = match err {
        // Released agents reject the unknown request enum variant during wire deserialization.
        Error::Corruption(message) => return message == "invalid RPC wire payload",
        Error::InvalidArgument(message) => Cow::Borrowed(message.as_ref()),
        Error::Backend(cause) => Cow::Owned(cause.to_string()),
        _ => return false,
    };
    message.eq_ignore_ascii_case("unimplemented") || message.eq_ignore_ascii_case("unknown method")
}

/// Keep-alive binary RPC client for `/v1/branch/call`.
#[derive(Clone)]
pub struct BranchClient {
    target: RpcTarget,
}

impl BranchClient {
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

    pub fn shares_connection(&self, other: &Self) -> bool {
        self.target.shares_connection(&other.target)
    }

    pub fn call(&self, req: &BranchRpcReq) -> Result<BranchRpcResp> {
        match req {
            BranchRpcReq::OwnerInventory => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_BRANCH_CALL,
                    req,
                    encode_branch_rpc_req,
                    decode_branch_rpc_resp,
                )?;
                let mut expected = None;
                let mut seen = BTreeMap::new();
                let mut result = contracts::branch_rpc::UnresolvedOwners::default();
                for page in pages {
                    let BranchRpcResp::InventoryPart {
                        coverage,
                        local,
                        unresolved,
                    } = page
                    else {
                        return Err(unexpected_rpc_reply("InventoryPart"));
                    };
                    if expected.as_ref().is_some_and(|prior| *prior != coverage)
                        || seen.insert(local.group, local).is_some()
                    {
                        return Err(Error::conflict("inconsistent branch inventory"));
                    }
                    expected = Some(coverage);
                    result.frames.extend(unresolved.frames);
                    result.stacks.extend(unresolved.stacks);
                }
                if expected.is_none_or(|e| seen.is_empty() || seen.into_values().ne(e.groups)) {
                    return Err(Error::conflict("incomplete branch inventory"));
                }
                Ok(BranchRpcResp::Inventory(result))
            }
            BranchRpcReq::ListBranches { .. } => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_BRANCH_CALL,
                    req,
                    encode_branch_rpc_req,
                    decode_branch_rpc_resp,
                )?;
                let mut by_id = BTreeMap::new();
                for page in pages {
                    match page {
                        BranchRpcResp::Branches(items) => {
                            for item in items {
                                // Partitioned forks can report different local generations
                                // and overlay counts, but must agree on identity.
                                use std::collections::btree_map::Entry;
                                let prior = match by_id.entry(item.branch_id.clone()) {
                                    Entry::Vacant(slot) => {
                                        slot.insert(item);
                                        continue;
                                    }
                                    Entry::Occupied(slot) => slot.into_mut(),
                                };
                                if prior.owner != item.owner
                                    || prior.scope != item.scope
                                    || prior.parent_branch != item.parent_branch
                                    || prior.created_at_ms != item.created_at_ms
                                    || prior.status != item.status
                                {
                                    return Err(Error::conflict("conflicting branch identity"));
                                }
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("Branches")),
                    }
                }
                Ok(BranchRpcResp::Branches(by_id.into_values().collect()))
            }
            BranchRpcReq::ListBlockVolumes => {
                let pages = fanout_binary_call(
                    &self.target,
                    PATH_BRANCH_CALL,
                    req,
                    encode_branch_rpc_req,
                    decode_branch_rpc_resp,
                )?;
                let mut by_key = BTreeMap::new();
                for page in pages {
                    match page {
                        BranchRpcResp::BlockVolumes(items) => {
                            for item in items {
                                by_key
                                    .entry((item.volume_id.clone(), item.shard.0))
                                    .or_insert(item);
                            }
                        }
                        _ => return Err(unexpected_rpc_reply("BlockVolumes")),
                    }
                }
                Ok(BranchRpcResp::BlockVolumes(by_key.into_values().collect()))
            }
            BranchRpcReq::ResolveAsOf(_) => binary_call(
                &self.target,
                PATH_BRANCH_CALL,
                req,
                encode_branch_rpc_req,
                decode_branch_rpc_resp,
            ),
            BranchRpcReq::GetFrameFormat => self.frame_format().map(BranchRpcResp::FrameFormat),
            other => {
                let key = branch_shard_key(other);
                binary_call_keyed(
                    &self.target,
                    &key,
                    PATH_BRANCH_CALL,
                    req,
                    encode_branch_rpc_req,
                    decode_branch_rpc_resp,
                )
            }
        }
    }

    fn frame_format(&self) -> Result<BranchFrameFormat> {
        let mut connections = self.target.all_connections()?;
        let body = encode_branch_rpc_req(&BranchRpcReq::GetFrameFormat)?;
        if connections.len() <= 1 {
            let connection = connections.pop().ok_or_else(|| {
                Error::ResourceExhausted("no gamja-agent endpoints available".into())
            })?;
            return probe_branch_frame_format(&connection, body);
        }
        let formats = model::exec::global_fanout_pool().map(connections, move |connection| {
            probe_branch_frame_format(&connection, body.clone())
        })?;
        let mut fleet_format = BranchFrameFormat::Gjbr02;
        for format in formats {
            if format? == BranchFrameFormat::Gjbr01 {
                fleet_format = BranchFrameFormat::Gjbr01;
            }
        }
        Ok(fleet_format)
    }

    pub fn stack_call(&self, req: &StackBranchRpcReq) -> Result<StackBranchRpcResp> {
        binary_call(
            &self.target,
            PATH_BRANCH_STACK,
            req,
            encode_stack_branch_rpc_req,
            decode_stack_branch_rpc_resp,
        )
    }
}

macro_rules! stack_reply {
    ($client:expr,$wire:expr,$variant:ident) => {
        match $client.stack_call(&$wire) {
            Ok(StackBranchRpcResp::$variant(res)) => res,
            Ok(_) => Err(StackBranchError::Internal(
                "unexpected stack branch RPC reply variant".into(),
            )),
            Err(e) => Err(StackBranchError::Internal(e.to_string())),
        }
    };
}

impl StackBranchPort for BranchClient {
    fn create(&self, ctx: &StackAuthContext, req: CreateStackReq) -> StackBranchResult<StackRef> {
        let wire = StackBranchRpcReq::Create {
            ctx: ctx.clone(),
            req,
        };
        stack_reply!(self, wire, Stack)
    }

    fn get(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<StackRef> {
        let wire = StackBranchRpcReq::Get {
            ctx: ctx.clone(),
            name: name.to_owned(),
        };
        stack_reply!(self, wire, Stack)
    }

    fn list(&self, ctx: &StackAuthContext, req: ListStackReq) -> StackBranchResult<Page<StackRef>> {
        let wire = StackBranchRpcReq::List {
            ctx: ctx.clone(),
            req,
        };
        stack_reply!(self, wire, Page)
    }

    fn delete(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<()> {
        let wire = StackBranchRpcReq::Delete {
            ctx: ctx.clone(),
            name: name.to_owned(),
        };
        stack_reply!(self, wire, Unit)
    }
    fn preview(&self, req: Admitted<PreviewReq>) -> StackBranchResult<MergePreview> {
        stack_reply!(self, StackBranchRpcReq::Preview(req), Preview)
    }
    fn diff(&self, req: Admitted<StackDiffReq>) -> StackBranchResult<StackDiffPage> {
        stack_reply!(self, StackBranchRpcReq::Diff(req), Diff)
    }
    fn merge(&self, req: Admitted<MergeReq>) -> StackBranchResult<StackRef> {
        stack_reply!(self, StackBranchRpcReq::Merge(req), Stack)
    }
    fn promote(&self, req: Admitted<Promote>) -> StackBranchResult<()> {
        stack_reply!(self, StackBranchRpcReq::Promote(req), Unit)
    }
    fn create_restore_point(
        &self,
        req: Admitted<CreateRestorePoint>,
    ) -> StackBranchResult<RestorePoint> {
        stack_reply!(
            self,
            StackBranchRpcReq::CreateRestorePoint(req),
            RestorePoint
        )
    }
    fn list_restore_points(
        &self,
        req: Admitted<ListRestorePoints>,
    ) -> StackBranchResult<Page<RestorePoint>> {
        stack_reply!(
            self,
            StackBranchRpcReq::ListRestorePoints(req),
            RestorePoints
        )
    }
    fn delete_restore_point(&self, req: Admitted<DeleteRestorePoint>) -> StackBranchResult<()> {
        stack_reply!(self, StackBranchRpcReq::DeleteRestorePoint(req), Unit)
    }
    fn fork_restore_point(
        &self,
        req: Admitted<contracts::branch_stack::ForkRestorePoint>,
    ) -> StackBranchResult<StackRef> {
        stack_reply!(self, StackBranchRpcReq::ForkRestorePoint(req), Stack)
    }
    fn rollback(&self, req: Admitted<RollbackReq>) -> StackBranchResult<RollbackReport> {
        stack_reply!(self, StackBranchRpcReq::Rollback(req), Rollback)
    }
}

fn branch_shard_key(req: &BranchRpcReq) -> Vec<u8> {
    match req {
        BranchRpcReq::InspectOrphan(row) => keyed_bytes(b"branch\0", row.id.as_bytes()),
        BranchRpcReq::FinalizeOrphan(hold) | BranchRpcReq::ConfirmRetirement(hold) => {
            keyed_bytes(b"branch\0", hold.observation.id.as_bytes())
        }
        BranchRpcReq::GetBranch(id) => keyed_bytes(b"branch\0", id.as_bytes()),
        BranchRpcReq::CreateBranch(r) => keyed_bytes(b"branch\0", r.branch_id.as_bytes()),
        BranchRpcReq::DiffBranches(r) => keyed_bytes(b"branch\0", r.source_branch.as_bytes()),
        BranchRpcReq::MergeBranch(r) => keyed_bytes(b"branch\0", r.source_branch.as_bytes()),
        BranchRpcReq::DeleteBranch(r) => keyed_bytes(b"branch\0", r.branch_id.as_bytes()),
        BranchRpcReq::AdoptLegacyOwner { branch_id, .. } => {
            keyed_bytes(b"branch\0", branch_id.as_bytes())
        }
        BranchRpcReq::GetBlockVolume(vol) => keyed_bytes(b"block\0", vol.to_hex().as_bytes()),
        BranchRpcReq::CreateBlockSnapshot(r) => {
            keyed_bytes(b"block\0", r.source_volume.to_hex().as_bytes())
        }
        BranchRpcReq::RestoreBlockSnapshot(r) => keyed_bytes(b"block\0", r.volume_id.as_bytes()),
        BranchRpcReq::ListBranches { .. }
        | BranchRpcReq::ListBlockVolumes
        | BranchRpcReq::ResolveAsOf(_)
        | BranchRpcReq::OwnerInventory
        | BranchRpcReq::GetFrameFormat => Vec::new(),
    }
}
