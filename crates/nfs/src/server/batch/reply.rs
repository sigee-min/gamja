use super::{
    super::{Shared, compound, operations},
    shape::Write,
};
use crate::{rpc, state::State, wire::*};

pub(in crate::server) fn encode(
    write: &Write<'_>,
    handle: operations::Handle,
    result: Result<usize>,
    shared: &Shared,
    state: &mut State,
) -> Vec<u8> {
    encode_inner(write, handle, result, shared, state, None)
}

pub(in crate::server) fn encode_cached(
    write: &Write<'_>,
    handle: operations::Handle,
    result: Result<usize>,
    shared: &Shared,
    state: &mut State,
    post: &mut Option<operations::getattr::Snapshot>,
) -> Vec<u8> {
    encode_inner(write, handle, result, shared, state, Some(post))
}

fn encode_inner(
    write: &Write<'_>,
    handle: operations::Handle,
    result: Result<usize>,
    shared: &Shared,
    state: &mut State,
    post: Option<&mut Option<operations::getattr::Snapshot>>,
) -> Vec<u8> {
    let mut out = Encoder::default();
    out.u32(22);
    out.u32(OK);
    out.u32(38);
    let mut status = result.as_ref().err().map_or(OK, |e| e.0);
    out.u32(status);
    if let Ok(count) = result {
        out.u32(count as u32);
        out.u32(2); // Both writes are FILE_SYNC4 before either success is encoded.
        out.fixed(&state.verifier);
    }
    let mut count = 2;
    if status == OK
        && let Some(attributes) = write.attributes
    {
        let result = Decoder::new(attributes)
            .bitmap()
            .and_then(|requested| {
                operations::getattr::encode(
                    requested,
                    Some(handle),
                    shared.fs.as_ref(),
                    (&*state).into(),
                    &shared.config,
                    post,
                )
            })
            .map_err(operations::Failure::from);
        out.u32(9);
        match result {
            Ok(body)
                if out.bytes.len() + body.bytes.len() + 4 + write.tag.len() + 64
                    <= shared.config.max_reply_bytes =>
            {
                out.u32(OK);
                out.fixed(&body.bytes);
            }
            Ok(_) => {
                status = RESOURCE;
                out.u32(status);
            }
            Err(error) => {
                status = error.status;
                out.u32(status);
                out.fixed(&error.body);
            }
        }
        count += 1;
    }
    rpc::accepted(
        write.xid,
        0,
        &compound::response(status, write.tag, count, &out.bytes),
    )
}
