use super::{ResponseBody, ServerState, dispatch::RpcRequest, limits, reply_error, work};
use crate::wire::{Encoder, block};
use contracts::block::{Access, Attachment, BlockAdmin, BlockOwner, RelocationRequest, SECTOR_BYTES};
use hyper::Response;
use model::{
    Error, Result,
    io::{
        Class,
        trace::{self, Operation, Stage},
    },
};
use pki::PeerRole;
use std::sync::Arc;
use tokio::sync::Notify;

mod ready;
pub(super) use ready::ReadyLane;

pub(super) fn start_checkpoint(state: &ServerState) -> Option<tokio::task::JoinHandle<Result<()>>> {
    let owner = state.services.data.block.as_ref()?.owner.clone();
    start_background(state, move || owner.checkpoint_background())
}

pub(super) fn start_attachment_recovery(
    state: &ServerState,
) -> Option<tokio::task::JoinHandle<Result<()>>> {
    let admin = state.block_admin()?.owner.clone();
    start_background(state, move || admin.recover_attachment_capacity())
}

fn start_background(
    state: &ServerState,
    operation: impl FnOnce() -> Result<()> + Send + 'static,
) -> Option<tokio::task::JoinHandle<Result<()>>> {
    // A background job leaves capacity for a new foreground request.
    let permit = state.workers.clone().try_acquire_owned().ok()?;
    if state.workers.available_permits() == 0 {
        return None;
    }
    Some(tokio::task::spawn_blocking(move || {
        let _permit = permit;
        model::io::with_class(Class::Background, operation)
    }))
}

pub(super) fn background_result(
    job: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    match job.map_err(|_| Error::OutcomeUnknown("Block background worker stopped".into()))? {
        Err(Error::ResourceExhausted(_) | Error::Conflict(_)) => Ok(()),
        result => result,
    }
}

fn notify_checkpoint(checkpoint: Option<Arc<Notify>>, owner: &dyn BlockOwner) {
    if let Some(checkpoint) = checkpoint
        && owner.background_checkpoint_due()
    {
        checkpoint.notify_one();
    }
}

fn writer(request: &RpcRequest, local: Option<[u8; 16]>) -> Result<[u8; 16]> {
    request.peer().map(|p| p.fingerprint()).or(local).ok_or(Error::Unauthorized)
}

pub(super) async fn admin(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(admin) = state.block_admin().filter(|admin| {
        if admin.identity != [0; 16] {
            request.peer().is_some_and(|peer| peer.fingerprint() == admin.identity)
        } else {
            // Identity-less BlockAdminPeer is only permitted in role-based mTLS modes
            // where RBAC already verified CsiController | Controller | CliAdmin.
            matches!(role, Some(PeerRole::CsiController | PeerRole::Controller | PeerRole::CliAdmin))
        }
    }) else {
        return reply_error(Error::Unauthorized);
    };
    let input_reserved = admin.input_reserved;
    let admin = admin.owner.clone();
    let Some(recovery_wake) = state.attachment_recovery.clone() else {
        return work::message_class(request.into_body(), state, Class::Control, move |bytes| {
            dispatch_admin(admin.as_ref(), bytes, input_reserved, &mut false)
        })
        .await;
    };
    let (prepared, bytes) = super::or_reply!(
        work::prepare_message_class(request.into_body(), state, Class::Control).await
    );
    work::run_message_then(
        prepared,
        move || {
            let mut recovery = false;
            let reply = dispatch_admin(admin.as_ref(), &bytes, input_reserved, &mut recovery);
            Ok((reply, recovery))
        },
        move |result| {
            let (reply, recovery) = result?;
            if recovery {
                recovery_wake.notify_one();
            }
            reply
        },
    )
    .await
}

macro_rules! admin_arm {
    ($admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, Create, $bytes:expr) => {
        $admin.create($vol, $ep, $bytes)?
    };
    ($admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, Grant, $att:expr) => {{
        let r = $admin.grant($vol, $ep, $att);
        if r.as_ref().is_err_and(Error::is_reserve_exhausted) {
            *$rec = true;
        }
        r?
    }};
    ($admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, Revoke, $att:expr) => {
        $admin.revoke($vol, $ep, $att)?
    };
    ($admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, Delete) => {
        $admin.delete($vol, $ep)?
    };
    ($admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, VerifyRelocation, $proof:expr) => {
        $admin.verify_relocation($vol, $ep, $proof)?
    };
    ($admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, ActivateRelocation, $proof:expr, $writer:expr) => {
        $admin.activate_relocation($vol, $ep, $proof, Attachment { generation: $proof.writer_generation, writer: $writer })?
    };
    ($admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, Relocate, $action:expr, $id:expr, $target_pool:expr, $attachment:expr) => {
        model::io::with_class(Class::Background, || {
            $admin.relocate(RelocationRequest { id: $id, target_pool: $target_pool, source: Access { volume: $vol, shard: $shard, owner_epoch: $ep, attachment: $attachment } }, $action)
        })?
    };
    ($admin:ident, $imp:expr, $res:ident, BeginImport, $resume:expr) => {
        $admin.begin_import($imp, $resume)?
    };
    ($admin:ident, $imp:expr, $res:ident, ImportRows, $rev:expr, $after:expr) => {
        $admin.import_rows($imp, $rev, $after)?
    };
    ($admin:ident, $imp:expr, $res:ident, ImportBatch, $rev:expr, $seq:expr, $changes:expr) => {
        if $res {
            $admin.import_reserved_batch($imp, $rev, $seq, &$changes)?
        } else {
            $admin.import_batch($imp, $rev, $seq, &$changes)?
        }
    };
    ($admin:ident, $imp:expr, $res:ident, CheckImport, $rev:expr, $seq:expr) => {
        $admin.check_import($imp, $rev, $seq)?
    };
    ($admin:ident, $imp:expr, $res:ident, PublishImport, $rev:expr, $seq:expr) => {
        $admin.publish_import($imp, $rev, $seq)?
    };
}

macro_rules! gen_dispatch {
    ($($tag:literal => $name:ident, $grp:ident, ($($f:ident : $k:ident),*) => $reply:ident;)*) => {
        fn dispatch_admin(admin: &dyn BlockAdmin, bytes: &[u8], input_reserved: bool, recovery: &mut bool) -> Result<Vec<u8>> {
            let (cmd, vol, shard, ep, mut d) = block::decode_admin_head(bytes, admin.shard(), admin.pool_id())?;
            let mut response = Encoder::response();
            match cmd {
                $( $tag => gen_dispatch!(@step admin, vol, shard, ep, input_reserved, recovery, d, response, $name, $grp, ($($f : $k),*), $reply), )*
                _ => return Err(Error::InvalidArgument("unknown Block administration command".into())),
            }
            response.finish()
        }
    };
    (@step $admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, $d:ident, $resp:ident, $name:ident, admin, ($($f:ident : $k:ident),*), $reply:ident) => {{
        $( let $f = block::dec_field!(&mut $d, $k); )*
        $d.finish()?;
        let out = admin_arm!($admin, $vol, $shard, $ep, $res, $rec, $name $(, $f)*);
        block::enc_reply!(&mut $resp, $reply, out);
    }};
    (@step $admin:ident, $vol:ident, $shard:ident, $ep:ident, $res:ident, $rec:ident, $d:ident, $resp:ident, $name:ident, import, ($($f:ident : $k:ident),*), $reply:ident) => {{
        let import = block::decode_import(&mut $d, $vol, $ep)?;
        let target = $admin.import().ok_or(Error::InvalidArgument("owner does not support Block import".into()))?;
        model::io::with_class(Class::Background, || {
            $( let $f = block::dec_field!(&mut $d, $k); )*
            $d.finish()?;
            let out = admin_arm!(target, import, $res, $name $(, $f)*);
            block::enc_reply!(&mut $resp, $reply, out);
            Ok::<(), Error>(())
        })?;
    }};
}
block::for_each_admin_op!(gen_dispatch);

pub(super) async fn call(
    request: RpcRequest,
    owner: Arc<dyn BlockOwner>,
    local: Option<[u8; 16]>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let writer = super::or_reply!(writer(&request, local));
    let maximum = block::io_limit(owner.max_io_bytes(), state.config.max_stream_bytes);
    let checkpoint = state.block_checkpoint.clone();
    let (prepared, bytes) = super::or_reply!(
        work::prepare_message_class(request.into_body(), state, Class::Block).await
    );
    if let Some(lane) = &state.block_ready
        && bytes.get(10) == Some(&block::WRITE_AND_FLUSH)
    {
        match block::decode_io(&bytes, writer, maximum) {
            Ok((block::WRITE_AND_FLUSH, Some((access, Some((offset, SECTOR_BYTES)))), _)) => {
                return lane.submit(owner, checkpoint, prepared, bytes, (access, offset)).await;
            }
            Ok(_) => {}
            Err(error) => return work::observed_reply(reply_error(error), prepared.trace()),
        }
    }
    work::run_message_then(
        prepared,
        move || {
            let (cmd, target, data_at) = block::decode_io(&bytes, writer, maximum)?;
            if trace::enabled()
                && let Some(trace) = trace::current()
            {
                trace.set_operation(match cmd {
                    block::WRITE | block::WRITE_AND_FLUSH => Operation::Write,
                    block::FLUSH => Operation::Flush,
                    _ => Operation::Other,
                });
            }
            let mut response = Encoder::response();
            let Some((access, range)) = target else {
                response.u32(maximum as u32);
                return response.finish().map(|bytes| (bytes, None));
            };
            let Some((offset, length)) = range else {
                owner.flush(access)?;
                return response
                    .finish()
                    .map(|bytes| (bytes, checkpoint.filter(|_| owner.background_checkpoint_due())));
            };
            match cmd {
                block::WRITE | block::WRITE_AND_FLUSH => {
                    let flush = cmd == block::WRITE_AND_FLUSH;
                    if length == SECTOR_BYTES && owner.coalesces_sector_writes() {
                        let data = bytes::Bytes::from(bytes).slice(data_at..);
                        if flush {
                            owner.write_buffered_and_flush(access, offset, data)?;
                        } else {
                            owner.write_buffered(access, offset, data)?;
                        }
                    } else if flush {
                        owner.write_and_flush(access, offset, &bytes[data_at..])?;
                    } else {
                        owner.write(access, offset, &bytes[data_at..])?;
                    }
                }
                block::DISCARD => owner.discard(access, offset, length)?,
                _ => return Err(Error::InvalidArgument("unknown block RPC command".into())),
            }
            response
                .finish()
                .map(|bytes| (bytes, checkpoint.filter(|_| owner.background_checkpoint_due())))
        },
        |result| {
            let (bytes, wake) = result?;
            if let Some(checkpoint) = wake {
                checkpoint.notify_one();
            }
            Ok(bytes)
        },
    )
    .await
}

pub(super) async fn read(
    request: RpcRequest,
    owner: Arc<dyn BlockOwner>,
    local: Option<[u8; 16]>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let writer = super::or_reply!(writer(&request, local));
    let mut permit = super::or_reply!(work::admit_class(state, Class::Block, 128).await);
    // A read has only an authorization envelope, offset and count.
    let bytes =
        super::or_reply!(limits::body(request.into_body(), 128, state.config.request_timeout).await);
    if let Some(trace) = &permit.trace {
        trace.set_operation(Operation::Read);
        trace.mark(Stage::BodyReady);
    }
    let limit = block::io_limit(owner.max_io_bytes(), state.config.max_stream_bytes);
    let (block::READ, Some((access, Some((offset, length)))), _) =
        super::or_reply!(block::decode_io(&bytes, writer, limit))
    else {
        return reply_error(Error::InvalidArgument("invalid block read command".into()));
    };
    // Each data frame contains at most the requested range, even when the
    // channel can hold two frames and the producer is constructing a third.
    let frame_payload = length.min(crate::wire::FRAME_BYTES);
    let framed = 3 * frame_payload.max(crate::wire::MAX_ERROR + 8);
    if let Err(error) = permit.extend(state, length + framed + 128) {
        return reply_error(error);
    }
    if length <= crate::wire::FRAME_BYTES {
        return work::single_frame_stream(permit, length, move |output| {
            owner.read(access, offset, output)
        });
    }
    work::stream(permit, length as u64, move |output| {
        let mut bytes = vec![0; length];
        owner.read(access, offset, &mut bytes)?;
        output.write_all(&bytes)?;
        Ok(())
    })
}
