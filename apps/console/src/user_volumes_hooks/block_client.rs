#![forbid(unsafe_code)]
//! Real `gamja-agent` block volume & COW snapshot client over typed `:7000` `/v1/branch/call` RPCs.

use crate::shared::controller_unavailable;
use contracts::{
    block::{
        BlockBranchCloneReq, BlockBranchCloneResp, BlockVolumeInfo, BlockVolumeRestoreReq,
        BlockVolumeRestoreResp, VolumeId,
    },
    branch_rpc::{BranchRpcReq, BranchRpcResp},
};
use model::Result;
use transport::{BranchClient, unexpected_rpc_reply};

/// Live `gamja-agent` block volume & COW snapshot client (fail-closed when unconfigured).
pub(crate) struct BlockVolumeCatalog {
    client: Option<BranchClient>,
}

impl BlockVolumeCatalog {
    pub(crate) fn new(client: Option<BranchClient>) -> Self {
        Self { client }
    }

    fn client(&self) -> Result<&BranchClient> {
        self.client.as_ref().ok_or_else(controller_unavailable)
    }

    pub(crate) fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
        match self.client()?.call(&BranchRpcReq::ListBlockVolumes)? {
            BranchRpcResp::BlockVolumes(v) => Ok(v),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockVolumes")),
        }
    }

    pub(crate) fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
        let parsed = VolumeId::from_hex(volume_id)?;
        match self.client()?.call(&BranchRpcReq::GetBlockVolume(parsed))? {
            BranchRpcResp::BlockVolume(v) => Ok(v),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockVolume")),
        }
    }

    pub(crate) fn create_snapshot(
        &self,
        req: &BlockBranchCloneReq,
    ) -> Result<BlockBranchCloneResp> {
        req.source_volume.validate()?;
        match self
            .client()?
            .call(&BranchRpcReq::CreateBlockSnapshot(req.clone()))?
        {
            BranchRpcResp::BlockSnapshot(r) => Ok(r),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockSnapshot")),
        }
    }

    pub(crate) fn restore_snapshot(
        &self,
        req: &BlockVolumeRestoreReq,
    ) -> Result<BlockVolumeRestoreResp> {
        let _ = VolumeId::from_hex(&req.volume_id)?;
        match self
            .client()?
            .call(&BranchRpcReq::RestoreBlockSnapshot(req.clone()))?
        {
            BranchRpcResp::BlockRestore(r) => Ok(r),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockRestore")),
        }
    }
}
