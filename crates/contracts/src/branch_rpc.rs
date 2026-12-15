//! Typed `:7000` RPC wire contract for `/v1/branch/call` and `/v1/branch/stack`.

use crate::{
    block::{
        BlockBranchCloneReq, BlockBranchCloneResp, BlockVolumeInfo, BlockVolumeRestoreReq,
        BlockVolumeRestoreResp, VolumeId,
    },
    branch::{
        AsOfPoint, BranchFrameFormat, BranchId, BranchOwner, BranchRef, BranchScope,
        CreateBranchReq, DeleteBranchReq, DiffBranchReq, DiffPage, MergeBranchReq, MergeReport,
    },
    branch_stack::{
        CreateStackReq, ListStackReq, Page, StackAuthContext, StackBranchResult, StackRef,
    },
    rpc_wire::{decode_rpc_wire, encode_rpc_wire},
};
use model::{Result, binary::Magic};
use serde::{Deserialize, Serialize};

/// Canonical `:7000` multiplexed RPC path for store & block branch operations.
pub const PATH_BRANCH_CALL: &str = "/v1/branch/call";

/// Canonical `:7000` multiplexed RPC path for multi-resource stack branch operations.
pub const PATH_BRANCH_STACK: &str = "/v1/branch/stack";

pub use crate::branch::UnresolvedOwners;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerCoverage {
    pub epoch: u64,
    pub revision: u64,
    pub groups: Vec<crate::table::decision::DecisionAuthority>,
}

/// Typed binary-framed request routed to `/v1/branch/call`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum BranchRpcReq {
    ListBranches {
        scope: Option<BranchScope>,
    },
    GetBranch(BranchId),
    ResolveAsOf(AsOfPoint),
    CreateBranch(CreateBranchReq),
    DiffBranches(DiffBranchReq),
    MergeBranch(MergeBranchReq),
    DeleteBranch(DeleteBranchReq),
    AdoptLegacyOwner {
        branch_id: BranchId,
        owner: BranchOwner,
    },
    GetFrameFormat,
    ListBlockVolumes,
    GetBlockVolume(VolumeId),
    CreateBlockSnapshot(BlockBranchCloneReq),
    RestoreBlockSnapshot(BlockVolumeRestoreReq),
    OwnerInventory,
    InspectOrphan(crate::branch::LegacyObservation),
    FinalizeOrphan(Box<crate::branch::OrphanHold>),
    ConfirmRetirement(Box<crate::branch::OrphanHold>),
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
    FrameFormat(BranchFrameFormat),
    BlockVolumes(Vec<BlockVolumeInfo>),
    BlockVolume(Option<BlockVolumeInfo>),
    BlockSnapshot(BlockBranchCloneResp),
    BlockRestore(BlockVolumeRestoreResp),
    InventoryPart {
        coverage: OwnerCoverage,
        local: crate::table::decision::DecisionAuthority,
        unresolved: UnresolvedOwners,
    },
    Inventory(UnresolvedOwners),
    Orphan(Option<Box<crate::branch::OrphanHold>>),
}

pub fn encode_branch_rpc_req(req: &BranchRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchRpcWire, req)
}

pub fn decode_branch_rpc_req(bytes: &[u8]) -> Result<BranchRpcReq> {
    decode_rpc_wire(Magic::BranchRpcWire, bytes)
}

pub fn encode_branch_rpc_resp(resp: &BranchRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchRpcWire, resp)
}

pub fn decode_branch_rpc_resp(bytes: &[u8]) -> Result<BranchRpcResp> {
    decode_rpc_wire(Magic::BranchRpcWire, bytes)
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
        name: String,
    },
    ListRestorePoints(crate::branch_stack::Admitted<crate::branch_stack::ListRestorePoints>),
    DeleteRestorePoint(crate::branch_stack::Admitted<crate::branch_stack::DeleteRestorePoint>),
    ForkRestorePoint(crate::branch_stack::Admitted<crate::branch_stack::ForkRestorePoint>),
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

pub fn encode_stack_branch_rpc_req(req: &StackBranchRpcReq) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchStackRpcWire, req)
}

pub fn decode_stack_branch_rpc_req(bytes: &[u8]) -> Result<StackBranchRpcReq> {
    decode_rpc_wire(Magic::BranchStackRpcWire, bytes)
}

pub fn encode_stack_branch_rpc_resp(resp: &StackBranchRpcResp) -> Result<Vec<u8>> {
    encode_rpc_wire(Magic::BranchStackRpcWire, resp)
}

pub fn decode_stack_branch_rpc_resp(bytes: &[u8]) -> Result<StackBranchRpcResp> {
    decode_rpc_wire(Magic::BranchStackRpcWire, bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::branch_stack::{MemberService, MemberSpec, StackBranchError, StackState};
    use model::binary::contract::assert_codec_contract;

    #[test]
    fn branch_rpc_wire_codec_contract() {
        let req = BranchRpcReq::ListBranches { scope: None };
        let resp = BranchRpcResp::ResolvedGen(42);
        assert_codec_contract(&req, encode_branch_rpc_req, decode_branch_rpc_req);
        assert_codec_contract(&resp, encode_branch_rpc_resp, decode_branch_rpc_resp);

        let adopt_req = BranchRpcReq::AdoptLegacyOwner {
            branch_id: BranchId::parse("feat-1").unwrap(),
            owner: BranchOwner::parse("v1 https://issuer.test root sub alice").unwrap(),
        };
        assert_codec_contract(&adopt_req, encode_branch_rpc_req, decode_branch_rpc_req);
        assert_codec_contract(
            &BranchRpcReq::GetFrameFormat,
            encode_branch_rpc_req,
            decode_branch_rpc_req,
        );
        assert_codec_contract(
            &BranchRpcResp::FrameFormat(BranchFrameFormat::Gjbr02),
            encode_branch_rpc_resp,
            decode_branch_rpc_resp,
        );
    }

    #[test]
    fn branch_rpc_resp_owner_roundtrip_and_invalid_owner_rejected() {
        use crate::branch::BranchStatus;

        for owner in [
            None,
            Some(BranchOwner::parse("v1 https://issuer.test root sub user:alice").unwrap()),
        ] {
            let meta = BranchRef {
                branch_id: BranchId::parse("feat-owner").unwrap(),
                parent_branch: None,
                scope: BranchScope::Bucket("data".into()),
                base_generation: 7,
                base_timestamp_ms: 1_000,
                created_at_ms: 1_000,
                overlay_key_count: 2,
                status: BranchStatus::Active,
                owner,
            };
            let resp = BranchRpcResp::Branch(Some(meta));
            assert_codec_contract(&resp, encode_branch_rpc_resp, decode_branch_rpc_resp);
        }

        // Synthesize a wire frame whose BranchRef owner string violates BranchOwner::parse
        // (empty / whitespace / anonymous) and verify decode_branch_rpc_resp rejects it.
        #[derive(Serialize)]
        struct RawBranchRef<'a> {
            branch_id: &'a str,
            parent_branch: Option<&'a str>,
            scope: BranchScope,
            base_generation: u64,
            base_timestamp_ms: u64,
            created_at_ms: u64,
            overlay_key_count: u64,
            status: BranchStatus,
            owner: Option<&'a str>,
        }
        #[derive(Serialize)]
        enum RawBranchRpcResp<'a> {
            Branches(Vec<RawBranchRef<'a>>),
            Branch(Option<RawBranchRef<'a>>),
        }
        let empty = RawBranchRpcResp::Branches(Vec::new());
        let empty_bytes = encode_rpc_wire(Magic::BranchRpcWire, &empty).unwrap();
        assert_eq!(
            decode_branch_rpc_resp(&empty_bytes).unwrap(),
            BranchRpcResp::Branches(Vec::new())
        );
        for bad_owner in ["", "bad space", "anonymous", "ctl\0byte"] {
            let raw = RawBranchRpcResp::Branch(Some(RawBranchRef {
                branch_id: "feat-bad",
                parent_branch: None,
                scope: BranchScope::Bucket("data".into()),
                base_generation: 1,
                base_timestamp_ms: 1,
                created_at_ms: 1,
                overlay_key_count: 0,
                status: BranchStatus::Active,
                owner: Some(bad_owner),
            }));
            let bytes = encode_rpc_wire(Magic::BranchRpcWire, &raw).unwrap();
            let err = decode_branch_rpc_resp(&bytes).unwrap_err();
            assert!(
                matches!(err, model::Error::Corruption(_)),
                "expected Corruption for bad owner {bad_owner:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn stack_branch_rpc_wire_codec_contract() {
        let req = StackBranchRpcReq::Create {
            ctx: StackAuthContext::new(
                "alice",
                crate::branch::BranchOwner::parse("v1 https://issuer.test root sub alice").unwrap(),
                "us-east-1",
            ),
            req: CreateStackReq {
                name: "s1".into(),
                members: vec![MemberSpec::new(MemberService::S3, "bucket-a")],
                as_of: AsOfPoint::Latest,
            },
        };
        let resp = StackBranchRpcResp::Stack(Err(StackBranchError::StackBusy {
            state: StackState::Creating,
        }));
        assert_codec_contract(
            &req,
            encode_stack_branch_rpc_req,
            decode_stack_branch_rpc_req,
        );
        assert_codec_contract(
            &resp,
            encode_stack_branch_rpc_resp,
            decode_stack_branch_rpc_resp,
        );
    }
}
