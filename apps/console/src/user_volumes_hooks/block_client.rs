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
use std::sync::Arc;
use transport::{BranchClient, unexpected_rpc_reply};

/// Storage-backed block volume & COW snapshot port backed by `gamja-agent`.
pub(crate) trait BlockVolumePort: Send + Sync {
    fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>>;
    fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>>;
    fn create_snapshot(&self, req: &BlockBranchCloneReq) -> Result<BlockBranchCloneResp>;
    fn restore_snapshot(&self, req: &BlockVolumeRestoreReq) -> Result<BlockVolumeRestoreResp>;
}

/// Typed `:7000` `/v1/branch/call` client forwarding to `gamja-agent`'s block/branch handler.
pub(crate) struct RpcBlockVolumeBackend {
    client: BranchClient,
}

impl RpcBlockVolumeBackend {
    pub(crate) fn new(client: BranchClient) -> Self {
        Self { client }
    }
}

impl BlockVolumePort for RpcBlockVolumeBackend {
    fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
        match self.client.call(&BranchRpcReq::ListBlockVolumes)? {
            BranchRpcResp::BlockVolumes(v) => Ok(v),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockVolumes")),
        }
    }

    fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
        let parsed = VolumeId::from_hex(volume_id)?;
        match self.client.call(&BranchRpcReq::GetBlockVolume(parsed))? {
            BranchRpcResp::BlockVolume(v) => Ok(v),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockVolume")),
        }
    }

    fn create_snapshot(&self, req: &BlockBranchCloneReq) -> Result<BlockBranchCloneResp> {
        req.source_volume.validate()?;
        match self
            .client
            .call(&BranchRpcReq::CreateBlockSnapshot(req.clone()))?
        {
            BranchRpcResp::BlockSnapshot(r) => Ok(r),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockSnapshot")),
        }
    }

    fn restore_snapshot(&self, req: &BlockVolumeRestoreReq) -> Result<BlockVolumeRestoreResp> {
        let _ = VolumeId::from_hex(&req.volume_id)?;
        match self
            .client
            .call(&BranchRpcReq::RestoreBlockSnapshot(req.clone()))?
        {
            BranchRpcResp::BlockRestore(r) => Ok(r),
            _ => Err(unexpected_rpc_reply("BranchRpcResp::BlockRestore")),
        }
    }
}

/// Fail-closed block volume backend used when no agent branch store is configured.
#[derive(Default)]
pub(crate) struct UnavailableBlockVolumeBackend;

impl BlockVolumePort for UnavailableBlockVolumeBackend {
    fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
        Err(controller_unavailable())
    }

    fn get_volume(&self, _volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
        Err(controller_unavailable())
    }

    fn create_snapshot(&self, _req: &BlockBranchCloneReq) -> Result<BlockBranchCloneResp> {
        Err(controller_unavailable())
    }

    fn restore_snapshot(&self, _req: &BlockVolumeRestoreReq) -> Result<BlockVolumeRestoreResp> {
        Err(controller_unavailable())
    }
}

/// Facade over the live `gamja-agent` block volume & COW snapshot port.
pub(crate) struct BlockVolumeCatalog {
    backend: Arc<dyn BlockVolumePort>,
}

impl BlockVolumeCatalog {
    pub(crate) fn new(client: Option<BranchClient>) -> Self {
        let backend: Arc<dyn BlockVolumePort> = match client {
            Some(c) => Arc::new(RpcBlockVolumeBackend::new(c)),
            None => Arc::new(UnavailableBlockVolumeBackend),
        };
        Self { backend }
    }

    pub(crate) fn list_volumes(&self) -> Result<Vec<BlockVolumeInfo>> {
        self.backend.list_volumes()
    }

    pub(crate) fn get_volume(&self, volume_id: &str) -> Result<Option<BlockVolumeInfo>> {
        self.backend.get_volume(volume_id)
    }

    pub(crate) fn create_snapshot(
        &self,
        req: &BlockBranchCloneReq,
    ) -> Result<BlockBranchCloneResp> {
        self.backend.create_snapshot(req)
    }

    pub(crate) fn restore_snapshot(
        &self,
        req: &BlockVolumeRestoreReq,
    ) -> Result<BlockVolumeRestoreResp> {
        self.backend.restore_snapshot(req)
    }
}
