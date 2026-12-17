//! Server handlers for `/v1/files`, `/v1/files/read`, and `/v1/files/write`
//! (`contracts::files::FilesPort`, commands `60..=79`).

mod io;
#[cfg(test)]
mod tests;

pub(super) use io::{read, write};

use crate::{
    server::{ResponseBody, ServerState, dispatch::RpcRequest, work},
    wire::{Decoder, Encoder, files as files_wire},
};
use contracts::files::{EntryCondition, FilesPort, MAX_DIR_PAGE_LIMIT};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::sync::{Arc, atomic::AtomicBool};

pub(super) async fn call(
    request: RpcRequest,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let principal = match crate::server::extract_caller_principal(request.headers()) {
        Ok(p) => p,
        Err(e) => return crate::server::reply_error(e),
    };
    work::message_class(request.into_body(), state, Class::Nfs, move |bytes| {
        contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
            let _lease = lease;
            dispatch(port.as_ref(), bytes)
        })
    })
    .await
}

macro_rules! dispatch_simple_files_op {
    (
        $( empty $e_cmd:literal, $e_const:ident, $e_fn:ident => $e_resp:ty; )*
        $( inode $i_cmd:literal, $i_const:ident, $i_fn:ident => $i_resp:ty; )*
    ) => {
        fn try_dispatch_simple(port: &dyn FilesPort, cmd: u8, d: &mut Decoder<'_>) -> Option<Result<Vec<u8>>> {
            match cmd {
                $(
                    $e_cmd => Some((|| {
                        d.finish_ref()?;
                        Encoder::json_response(&port.$e_fn())
                    })()),
                )*
                $(
                    $i_cmd => Some((|| {
                        let inode = d.u64()?;
                        d.finish_ref()?;
                        Encoder::json_response(&port.$i_fn(inode))
                    })()),
                )*
                _ => None,
            }
        }
    };
}

macro_rules! dispatch_json_files_op {
    (
        $( $cmd:literal, $const:ident, $fn:ident, ( $( $arg:ident : $arg_ty:ty ),* ) => $wire_ty:ty => $resp:ty, |$p:ident, $pat:pat_param| $body:expr; )*
    ) => {
        fn try_dispatch_json(port: &dyn FilesPort, cmd: u8, d: &mut Decoder<'_>) -> Option<Result<Vec<u8>>> {
            match cmd {
                $(
                    $cmd => Some((|| {
                        let $pat: $wire_ty = d.json_request()?;
                        d.finish_ref()?;
                        let $p = port;
                        Encoder::json_response(&$body)
                    })()),
                )*
                _ => None,
            }
        }
    };
}

files_wire::for_each_files_simple_op!(dispatch_simple_files_op);
files_wire::for_each_files_json_op!(dispatch_json_files_op);

pub(super) fn dispatch(port: &dyn FilesPort, bytes: &[u8]) -> Result<Vec<u8>> {
    let (cmd, mut d) = Decoder::request(bytes)?;
    if let Some(res) = try_dispatch_simple(port, cmd, &mut d) {
        return res;
    }
    if let Some(res) = try_dispatch_json(port, cmd, &mut d) {
        return res;
    }
    match cmd {
        files_wire::CMD_READDIR => {
            let req: files_wire::ReaddirReq = d.json_request()?;
            d.finish()?;
            if req.limit == 0 || req.limit > MAX_DIR_PAGE_LIMIT {
                return Err(Error::InvalidArgument("invalid files readdir limit".into()));
            }
            if let Some(after_cookie) = req.after_cookie {
                let page = if req.include_attrs {
                    port.readdir_plus(req.directory, after_cookie, req.limit)
                } else {
                    port.readdir(req.directory, after_cookie, req.limit)
                };
                Encoder::json_response(&page)
            } else {
                Encoder::json_response(&port.readdir_names(
                    req.directory,
                    req.after_name.as_deref(),
                    req.limit,
                ))
            }
        }
        files_wire::CMD_REMOVE => {
            let (dir, name, cond): (u64, String, Option<EntryCondition>) = d.json_request()?;
            d.finish()?;
            let res = match cond {
                None => port.remove(dir, &name),
                Some(c) => port.remove_checked(dir, &name, c),
            };
            Encoder::json_response(&res)
        }
        files_wire::CMD_RENAME => {
            let (sd, src, td, dst, conds): (
                u64,
                String,
                u64,
                String,
                Option<(EntryCondition, EntryCondition)>,
            ) = d.json_request()?;
            d.finish()?;
            let res = match conds {
                None => port.rename(sd, &src, td, &dst),
                Some((sc, tc)) => port.rename_checked(sd, &src, td, &dst, sc, tc),
            };
            Encoder::json_response(&res)
        }
        files_wire::CMD_COMMIT => {
            let (inode, offset, count): (u64, u64, u32) = d.json_request()?;
            d.finish()?;
            Encoder::json_response(&port.commit(inode, offset, count))
        }
        files_wire::CMD_TREE_COPY_MOVE => {
            let req: files_wire::TreeOpReq = d.json_request()?;
            d.finish()?;
            match req {
                files_wire::TreeOpReq::TreeEpoch => Encoder::json_response(&port.tree_epoch()),
                files_wire::TreeOpReq::TreeEdit(edit) => {
                    Encoder::json_response(&port.tree_edit(&edit, &AtomicBool::new(false)))
                }
                files_wire::TreeOpReq::MetadataForVersion {
                    inode,
                    generation,
                    change,
                } => Encoder::json_response(&port.metadata_for_version(inode, generation, change)),
            }
        }
        _ => Err(Error::InvalidArgument("unknown files RPC command".into())),
    }
}
