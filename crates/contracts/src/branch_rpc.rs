//! Typed `:7000` RPC wire contract for `/v1/branch/call` and `/v1/branch/stack`.

use crate::{
    block::{
        BlockBranchCloneReq, BlockBranchCloneResp, BlockVolumeInfo, BlockVolumeRestoreReq,
        BlockVolumeRestoreResp, VolumeId,
    },
    branch::{
        AsOfPoint, BranchId, BranchRef, BranchScope, CreateBranchReq, DeleteBranchReq,
        DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
    },
    branch_stack::{
        CreateStackReq, DeleteStackReq, ListStackReq, Page, StackAuthContext, StackBranchResult,
        StackRef,
    },
};
use model::binary::Magic;
use serde::{Deserialize, Serialize};

/// Canonical `:7000` multiplexed RPC path for store & block branch operations.
pub const PATH_BRANCH_CALL: &str = "/v1/branch/call";

/// Canonical `:7000` multiplexed RPC path for multi-resource stack branch operations.
pub const PATH_BRANCH_STACK: &str = "/v1/branch/stack";

/// Typed binary-framed request routed to `/v1/branch/call`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchRpcReq {
    ListBranches { scope: Option<BranchScope> },
    GetBranch(BranchId),
    ResolveAsOf(AsOfPoint),
    CreateBranch(CreateBranchReq),
    DiffBranches(DiffBranchReq),
    MergeBranch(MergeBranchReq),
    DeleteBranch(DeleteBranchReq),
    ListBlockVolumes,
    GetBlockVolume(VolumeId),
    CreateBlockSnapshot(BlockBranchCloneReq),
    RestoreBlockSnapshot(BlockVolumeRestoreReq),
}

impl BranchRpcReq {
    /// Canonical `:7000` RPC route path for store and block branch operations.
    pub const fn rpc_path(&self) -> &'static str {
        PATH_BRANCH_CALL
    }
}

/// Typed binary-framed reply returned by `/v1/branch/call`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchRpcResp {
    Branches(Vec<BranchRef>),
    Branch(Option<BranchRef>),
    ResolvedGen(u64),
    CreatedBranch(BranchRef),
    Diff(DiffPage),
    Merge(MergeReport),
    Unit,
    BlockVolumes(Vec<BlockVolumeInfo>),
    BlockVolume(Option<BlockVolumeInfo>),
    BlockSnapshot(BlockBranchCloneResp),
    BlockRestore(BlockVolumeRestoreResp),
}

crate::define_rpc_wire_codec! {
    magic: Magic::BranchRpcWire,
    req: BranchRpcReq => (encode_branch_rpc_req, decode_branch_rpc_req),
    resp: BranchRpcResp => (encode_branch_rpc_resp, decode_branch_rpc_resp),
}

/// Typed binary-framed request routed to `/v1/branch/stack`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StackBranchRpcReq {
    Preview(crate::branch_stack::Admitted<crate::branch_stack::PreviewReq>),
    Diff(crate::branch_stack::Admitted<crate::branch_stack::StackDiffReq>),
    Merge(crate::branch_stack::Admitted<crate::branch_stack::MergeReq>),
    Promote(crate::branch_stack::Admitted<crate::branch_stack::Promote>),
    CreateRestorePoint(crate::branch_stack::Admitted<crate::branch_stack::CreateRestorePoint>),
    Rollback(crate::branch_stack::Admitted<crate::branch_stack::RollbackReq>),

    Create {
        ctx: StackAuthContext,
        req: CreateStackReq,
    },
    Get {
        ctx: StackAuthContext,
        name: String,
    },
    List {
        ctx: StackAuthContext,
        req: ListStackReq,
    },
    Delete {
        ctx: StackAuthContext,
        req: DeleteStackReq,
    },
    ListRestorePoints(crate::branch_stack::Admitted<crate::branch_stack::ListRestorePoints>),
    DeleteRestorePoint(crate::branch_stack::Admitted<crate::branch_stack::DeleteRestorePoint>),
    ForkRestorePoint(crate::branch_stack::Admitted<crate::branch_stack::ForkRestorePoint>),
}

impl StackBranchRpcReq {
    /// Canonical `:7000` RPC route path for stack branch operations.
    pub const fn rpc_path(&self) -> &'static str {
        PATH_BRANCH_STACK
    }
}

/// Typed binary-framed reply returned by `/v1/branch/stack`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum StackBranchRpcResp {
    Preview(StackBranchResult<crate::branch_stack::MergePreview>),
    Diff(StackBranchResult<crate::branch_stack::StackDiffPage>),
    RestorePoint(StackBranchResult<crate::branch_stack::RestorePoint>),
    Rollback(StackBranchResult<crate::branch_stack::RollbackReport>),
    Stack(StackBranchResult<StackRef>),
    Page(StackBranchResult<Page<StackRef>>),
    Unit(StackBranchResult<()>),
    RestorePoints(StackBranchResult<Page<crate::branch_stack::RestorePoint>>),
}

crate::define_rpc_wire_codec! {
    magic: Magic::BranchStackRpcWire,
    req: StackBranchRpcReq => (encode_stack_branch_rpc_req, decode_stack_branch_rpc_req),
    resp: StackBranchRpcResp => (encode_stack_branch_rpc_resp, decode_stack_branch_rpc_resp),
}

