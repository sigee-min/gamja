use super::NativeBlob;
use contracts::OperationAllocator;
use model::{DatasetId, Error, OperationId, Result};

pub(crate) fn mint() -> Result<OperationId> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(Error::backend)?;
    Ok(OperationId(u128::from_be_bytes(nonce) | (1 << 127)))
}

impl OperationAllocator for NativeBlob {
    fn allocate_operation(&self, _: DatasetId) -> Result<OperationId> {
        mint()
    }
}
