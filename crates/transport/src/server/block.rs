use super::{ResponseBody, ServerState, dispatch::RpcRequest, limits, reply_error, work};
use crate::wire::{Decoder, Encoder, block};
use contracts::block::{BlockOwner, SECTOR_BYTES};
use hyper::Response;
use model::io::{
    Class,
    trace::{self, Operation, Stage},
};
use model::{Error, Result};
use pki::PeerRole;
use std::sync::Arc;

mod ready;
mod staging;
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
        model::io::with_class(model::io::Class::Background, operation)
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

fn authorize(d: &mut Decoder<'_>, writer: [u8; 16]) -> Result<contracts::block::Access> {
    let access = block::decode(d)?;
    if access.attachment.writer != writer {
        return Err(Error::Unauthorized);
    }
    Ok(access)
}

fn writer(request: &RpcRequest, local: Option<[u8; 16]>) -> Result<[u8; 16]> {
    request
        .peer()
        .map(|p| p.fingerprint())
        .or(local)
        .ok_or(Error::Unauthorized)
}

pub(super) async fn admin(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(admin) = state.block_admin().filter(|admin| {
        if admin.identity != [0; 16] {
            request
                .peer()
                .is_some_and(|peer| peer.fingerprint() == admin.identity)
        } else {
            // Identity-less BlockAdminPeer is only permitted in role-based mTLS modes
            // where RBAC already verified CsiController | Controller | CliAdmin.
            matches!(
                role,
                Some(PeerRole::CsiController | PeerRole::Controller | PeerRole::CliAdmin)
            )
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
    let (prepared, bytes) =
        match work::prepare_message_class(request.into_body(), state, Class::Control).await {
            Ok(message) => message,
            Err(error) => return reply_error(error),
        };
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

fn dispatch_admin(
    admin: &dyn contracts::block::BlockAdmin,
    bytes: &[u8],
    input_reserved: bool,
    recovery: &mut bool,
) -> Result<Vec<u8>> {
    let (command, mut decoder) = Decoder::request(bytes)?;
    let volume = contracts::block::VolumeId(model::binary::read_bytes(decoder.take(16)?)?);
    volume.validate()?;
    let shard = contracts::routing::ShardId(decoder.u32()?);
    let epoch = contracts::routing::OwnerEpoch(decoder.u64()?);
    let pool: [u8; 16] = model::binary::read_bytes(decoder.take(16)?)?;
    if epoch.0 == 0 || shard != admin.shard() || pool != admin.pool_id() {
        return Err(Error::InvalidArgument(
            "Block administration scope does not match owner".into(),
        ));
    }
    match command {
        block::RELOCATE => {
            let action = block::decode_action(&mut decoder)?;
            let id = model::binary::read_bytes(decoder.take(16)?)?;
            let target_pool = model::binary::read_bytes(decoder.take(16)?)?;
            let attachment = contracts::block::Attachment {
                generation: decoder.u64()?,
                writer: model::binary::read_bytes(decoder.take(16)?)?,
            };
            attachment.validate()?;
            decoder.finish()?;
            let request = contracts::block::RelocationRequest {
                id,
                target_pool,
                source: contracts::block::Access {
                    volume,
                    shard,
                    owner_epoch: epoch,
                    attachment,
                },
            };
            let result = model::io::with_class(model::io::Class::Background, || {
                admin.relocate(request, action)
            })?;
            let mut response = Encoder::response();
            block::encode_state(&mut response, result);
            return response.finish();
        }
        block::BEGIN_IMPORT
        | block::IMPORT_ROWS
        | block::IMPORT_BATCH
        | block::CHECK_IMPORT
        | block::PUBLISH_IMPORT => {
            let import = block::decode_import(&mut decoder, volume, epoch)?;
            let target = admin.import().ok_or(Error::InvalidArgument(
                "owner does not support Block import".into(),
            ))?;
            return model::io::with_class(model::io::Class::Background, || {
                staging::dispatch(target, command, import, decoder, input_reserved)
            });
        }
        block::CREATE => {
            let capacity = decoder.u64()?;
            decoder.finish()?;
            admin.create(volume, epoch, capacity)?;
        }
        block::GRANT | block::REVOKE => {
            let attachment = contracts::block::Attachment {
                generation: decoder.u64()?,
                writer: model::binary::read_bytes(decoder.take(16)?)?,
            };
            attachment.validate()?;
            decoder.finish()?;
            if command == block::GRANT {
                let result = admin.grant(volume, epoch, attachment);
                if result
                    .as_ref()
                    .is_err_and(|error| error.is_reserve_exhausted())
                {
                    *recovery = true;
                }
                result?;
            } else {
                admin.revoke(volume, epoch, attachment)?;
            }
        }
        block::VERIFY_RELOCATION | block::ACTIVATE_RELOCATION => {
            let proof = contracts::block::Relocation {
                source_pool: model::binary::read_bytes(decoder.take(16)?)?,
                bytes: decoder.u64()?,
                writer_generation: decoder.u64()?,
            };
            if command == block::ACTIVATE_RELOCATION {
                let attachment = contracts::block::Attachment {
                    generation: proof.writer_generation,
                    writer: model::binary::read_bytes(decoder.take(16)?)?,
                };
                decoder.finish()?;
                admin.activate_relocation(volume, epoch, proof, attachment)?;
            } else {
                decoder.finish()?;
                admin.verify_relocation(volume, epoch, proof)?;
            }
        }
        block::DELETE => {
            decoder.finish()?;
            admin.delete(volume, epoch)?;
        }
        _ => {
            return Err(Error::InvalidArgument(
                "unknown Block administration command".into(),
            ));
        }
    }
    Encoder::response().finish()
}

pub(super) async fn call(
    request: RpcRequest,
    owner: Arc<dyn BlockOwner>,
    local: Option<[u8; 16]>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let writer = match writer(&request, local) {
        Ok(writer) => writer,
        Err(e) => return reply_error(e),
    };
    let maximum = owner
        .max_io_bytes()
        .min(block::WIRE_LIMIT)
        .min(state.config.max_stream_bytes.min(usize::MAX as u64) as usize);
    let checkpoint = state.block_checkpoint.clone();
    let ready_owner = state.block_ready.as_ref().map(|_| owner.clone());
    let dispatch = move |bytes: Vec<u8>| {
        let (command, mut d) = Decoder::request(&bytes)?;
        if trace::enabled()
            && let Some(trace) = trace::current()
        {
            trace.set_operation(match command {
                block::WRITE | block::WRITE_AND_FLUSH => Operation::Write,
                block::FLUSH => Operation::Flush,
                _ => Operation::Other,
            });
        }
        let mut response = Encoder::response();
        if command == block::LIMIT {
            d.finish()?;
            response.u32(maximum as u32);
            return response.finish().map(|bytes| (bytes, None));
        }
        let access = authorize(&mut d, writer)?;
        if command == block::FLUSH {
            d.finish()?;
            owner.flush(access)?;
        } else {
            let offset = d.u64()?;
            let length = d.u32()? as usize;
            block::bounds(offset, length, maximum)?;
            match command {
                block::WRITE | block::WRITE_AND_FLUSH => {
                    let data = d.take(length)?;
                    d.finish()?;
                    if length == SECTOR_BYTES && owner.coalesces_sector_writes() {
                        let at = bytes.len() - length;
                        let data = bytes::Bytes::from(bytes).slice(at..);
                        if command == block::WRITE_AND_FLUSH {
                            owner.write_buffered_and_flush(access, offset, data)?;
                        } else {
                            owner.write_buffered(access, offset, data)?;
                        }
                    } else if command == block::WRITE_AND_FLUSH {
                        owner.write_and_flush(access, offset, data)?;
                    } else {
                        owner.write(access, offset, data)?;
                    }
                }
                block::DISCARD => {
                    d.finish()?;
                    owner.discard(access, offset, length)?;
                }
                _ => return Err(Error::InvalidArgument("unknown block RPC command".into())),
            }
        }
        let wake = checkpoint.filter(|_| owner.background_checkpoint_due());
        response.finish().map(|bytes| (bytes, wake))
    };
    let (prepared, bytes) =
        match work::prepare_message_class(request.into_body(), state, Class::Block).await {
            Ok(message) => message,
            Err(error) => return reply_error(error),
        };
    if let (Some(lane), Some(owner)) = (&state.block_ready, ready_owner) {
        match ready_sector(&bytes, writer, maximum) {
            Ok(Some(sector)) => {
                return lane
                    .submit(
                        owner,
                        state.block_checkpoint.clone(),
                        prepared,
                        bytes,
                        sector,
                    )
                    .await;
            }
            Ok(None) => {}
            Err(error) => return work::observed_reply(reply_error(error), prepared.trace()),
        }
    }
    work::run_message_then(
        prepared,
        move || dispatch(bytes),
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
    let writer = match writer(&request, local) {
        Ok(writer) => writer,
        Err(e) => return reply_error(e),
    };
    let mut permit = match work::admit_class(state, Class::Block, 128).await {
        Ok(permit) => permit,
        Err(e) => return reply_error(e),
    };
    // A read has only an authorization envelope, offset and count.
    let bytes = match limits::body(request.into_body(), 128, state.config.request_timeout).await {
        Ok(bytes) => bytes,
        Err(e) => return reply_error(e),
    };
    if let Some(trace) = &permit.trace {
        trace.set_operation(Operation::Read);
        trace.mark(Stage::BodyReady);
    }
    let parsed = (|| {
        let (command, mut d) = Decoder::request(&bytes)?;
        if command != block::READ {
            return Err(Error::InvalidArgument("invalid block read command".into()));
        }
        let access = authorize(&mut d, writer)?;
        let offset = d.u64()?;
        let length = d.u32()? as usize;
        d.finish()?;
        let limit = owner
            .max_io_bytes()
            .min(block::WIRE_LIMIT)
            .min(state.config.max_stream_bytes.min(usize::MAX as u64) as usize);
        block::bounds(offset, length, limit)?;
        Ok((access, offset, length))
    })();
    let (access, offset, length) = match parsed {
        Ok(parsed) => parsed,
        Err(e) => return reply_error(e),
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

fn ready_sector(
    bytes: &[u8],
    writer: [u8; 16],
    maximum: usize,
) -> Result<Option<(contracts::block::Access, u64)>> {
    let (command, mut d) = Decoder::request(bytes)?;
    if command != block::WRITE_AND_FLUSH {
        return Ok(None);
    }
    let access = authorize(&mut d, writer)?;
    let offset = d.u64()?;
    let length = d.u32()? as usize;
    if length != SECTOR_BYTES {
        return Ok(None);
    }
    block::bounds(offset, length, maximum)?;
    d.take(length)?;
    d.finish()?;
    Ok(Some((access, offset)))
}
