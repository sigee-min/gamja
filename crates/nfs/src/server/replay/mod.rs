//! Shape-only preflight. Authorization and all state/filesystem checks remain in dispatch.
use crate::{
    rpc::{self, BorrowedCall},
    wire::{BADXDR, Decoder, NfsError, Result, StateId},
};
mod cache;
pub(super) use cache::Cache;

/// Only this exact v4.0 AUTH_SYS compound may bypass the mutation replay cache.
pub(super) struct Read<'a> {
    pub call: BorrowedCall<'a>,
    pub tag: &'a [u8],
    pub handle: &'a [u8],
    pub state: StateId,
    pub offset: u64,
    pub count: u32,
}

impl<'a> Read<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let call = rpc::decode_borrowed(bytes).map_err(|_| NfsError(BADXDR))?;
        // The common decoder permits AUTH_NONE only for procedure zero.
        if call.procedure != 1 {
            return Err(NfsError(BADXDR));
        }
        let mut input = Decoder::new(call.body);
        let tag = input.opaque(1024)?;
        if input.u32() != Ok(0) || input.u32() != Ok(2) || input.u32() != Ok(22) {
            return Err(NfsError(BADXDR));
        }
        let handle = input.opaque(128)?;
        if handle.len() != 32 || input.u32() != Ok(25) {
            return Err(NfsError(BADXDR));
        }
        let state = StateId::decode(&mut input)?;
        let offset = input.u64()?;
        let count = input.u32()?;
        input.finish()?;
        Ok(Self {
            call,
            tag,
            handle,
            state,
            offset,
            count,
        })
    }
}

