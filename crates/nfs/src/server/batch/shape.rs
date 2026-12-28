use super::super::Config;
use crate::{rpc, wire::*};

pub(in crate::server) struct Write<'a> {
    pub xid: u32,
    pub principal: rpc::Principal,
    pub tag: &'a [u8],
    pub handle: &'a [u8],
    pub stateid: StateId,
    pub offset: u64,
    pub data: &'a [u8],
    pub attributes: Option<&'a [u8]>,
}

pub(in crate::server) fn parse<'a>(bytes: &'a [u8], config: &Config) -> Option<Write<'a>> {
    fn decode<'a>(bytes: &'a [u8], config: &Config) -> Result<Write<'a>> {
        if bytes.len() < config.max_io_bytes as usize
            || bytes.len() > config.max_io_bytes as usize + 1024
        {
            return Err(NfsError(BADXDR));
        }
        let call = rpc::decode(bytes, config.root_squash)?;
        if call.procedure != 1 {
            return Err(NfsError(BADXDR));
        }
        let mut input = Decoder::new(call.body);
        let tag = input.opaque(1024)?;
        let minor = input.u32()?;
        let count = input.u32()?;
        if minor != 0 || !(2..=3).contains(&count) || input.u32()? != 22 {
            return Err(NfsError(BADXDR));
        }
        let handle = input.opaque(128)?;
        if handle.len() != 32 || input.u32()? != 38 {
            return Err(NfsError(BADXDR));
        }
        let stateid = StateId::decode(&mut input)?;
        let offset = input.u64()?;
        if input.u32()? > 2 {
            return Err(NfsError(BADXDR));
        }
        let data = input.opaque(config.max_io_bytes as usize)?;
        if data.len() != config.max_io_bytes as usize
            || !offset.is_multiple_of(config.max_io_bytes as u64)
            || offset
                .checked_add(data.len() as u64)
                .is_none_or(|end| end > i64::MAX as u64)
        {
            return Err(NfsError(BADXDR));
        }
        let attributes = if count == 3 {
            if input.u32()? != 9 {
                return Err(NfsError(BADXDR));
            }
            let start = input.position();
            input.bitmap()?;
            Some(input.slice(start, input.position()))
        } else {
            None
        };
        input.finish()?;
        Ok(Write {
            xid: call.xid,
            principal: call.principal,
            tag,
            handle,
            stateid,
            offset,
            data,
            attributes,
        })
    }
    decode(bytes, config).ok()
}
