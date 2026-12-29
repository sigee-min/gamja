//! Multiplexed Hyper server handlers for `/v1/repl/quorum/*`.

use super::wire as repl_wire;
use crate::{
    server::{
        ResponseBody, ServerState, dispatch::RpcRequest, limits, reply_error,
        routes::ReplicationRoute, work,
    },
    wire,
};
use contracts::{
    replication::Ballot,
    replication::{Fetch, QuorumReplica, ReadFenceRequest},
};
use hyper::Response;
use model::{Error, io::Class};
use std::sync::Arc;

pub(crate) async fn handle(
    route: ReplicationRoute,
    request: RpcRequest,
    state: &ServerState,
) -> Response<ResponseBody> {
    let Some(quorum) = state.services.replication.quorum.clone() else {
        return reply_error(Error::InvalidArgument(
            "replication listener does not serve Tier 1 quorum".into(),
        ));
    };
    let Some(peer) = request.peer() else {
        return reply_error(Error::Unauthorized);
    };
    let node = peer.principal().node_id.clone();
    let owners = quorum.clone();
    let authorize = move |id| owners.require_owner(id, &node);
    match route {
        ReplicationRoute::Replicate => replicate_batch(request, quorum, state, authorize).await,
        ReplicationRoute::Fence => {
            work::message_class(request.into_body(), state, Class::Control, move |bytes| {
                let req: ReadFenceRequest =
                    repl_wire::decode_cmd_req(bytes, repl_wire::CMD_READ_FENCE)?;
                authorize(req.leader)?;
                req.validate()?;
                repl_wire::encode_read_fence_reply(quorum.read_fence(req)?)
            })
            .await
        }
        ReplicationRoute::Vote => {
            work::message_class(request.into_body(), state, Class::Control, move |bytes| {
                let req: Ballot = repl_wire::decode_cmd_req(bytes, repl_wire::CMD_REQUEST_VOTE)?;
                authorize(req.sender())?;
                req.group().validate()?;
                repl_wire::encode_resp(&quorum.ballot(req)?)
            })
            .await
        }
        ReplicationRoute::Fetch => fetch_log(request, quorum, state, authorize).await,
    }
}

async fn replicate_batch(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
    authorize: impl Fn(contracts::replication::ReplicaId) -> model::Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let max_stream_bytes = state.config.max_stream_bytes;
    let memory_reserve = state.config.memory_reserve.clone();
    work::upload_class(
        request.into_body(),
        state,
        Class::Control,
        repl_wire::REPLICATE_ENVELOPE_OVERHEAD,
        move |input| {
            let mut header = [0u8; repl_wire::REQUEST_HEADER_BYTES];
            input.read_exact(&mut header)?;
            repl_wire::verify_request_header(&header, repl_wire::CMD_REPLICATE_BATCH)?;
            let mut leases = Vec::new();
            let batch = repl_wire::read_batch_body(
                input,
                max_stream_bytes,
                memory_reserve.as_ref(),
                &mut leases,
            )?;
            let mut trailing = [0u8; 1];
            if input.read(&mut trailing)? != 0 {
                return Err(Error::InvalidArgument(
                    "trailing bytes in ReplicateBatch".into(),
                ));
            }
            authorize(batch.leader)?;
            let reply = quorum.replicate_batch(&batch)?;
            drop(batch);
            drop(leases);
            repl_wire::encode_replicate_reply(reply)
        },
    )
    .await
}

async fn fetch_log(
    request: RpcRequest,
    quorum: Arc<dyn QuorumReplica>,
    state: &ServerState,
    authorize: impl Fn(contracts::replication::ReplicaId) -> model::Result<()> + Send + 'static,
) -> Response<ResponseBody> {
    let permit = match work::admit_class(state, Class::Control, 4 * wire::FRAME_BYTES).await {
        Ok(permit) => permit,
        Err(error) => return reply_error(error),
    };
    let bytes = match limits::body(
        request.into_body(),
        wire::MAX_MESSAGE,
        state.config.request_timeout,
    )
    .await
    {
        Ok(bytes) => bytes,
        Err(error) => return reply_error(error),
    };
    let req = match repl_wire::decode_cmd_req(&bytes, repl_wire::CMD_FETCH_LOG) {
        Ok(Fetch::Entries(req)) => {
            if let Err(e) = authorize(req.requester) {
                return reply_error(e);
            }
            req
        }
        Ok(Fetch::Checkpoint(req)) => {
            if let Err(e) = authorize(req.learner.replica) {
                return reply_error(e);
            }
            let mut permit = permit;
            if let Err(err) = permit.extend(state, wire::MAX_MESSAGE) {
                return reply_error(err);
            }
            let job = tokio::task::spawn_blocking(move || {
                let encoded = quorum
                    .checkpoint_page(req)
                    .and_then(|page| repl_wire::encode_resp(&page));
                (encoded, permit)
            });
            return match job.await {
                Ok((Ok(bytes), _permit)) => crate::server::response(200, bytes),
                Ok((Err(e), _)) => reply_error(e),
                Err(_) => reply_error(Error::backend_message("checkpoint read worker failed")),
            };
        }
        Err(err) => return reply_error(err),
    };
    if let Err(err) = req.validate() {
        return reply_error(err);
    }
    let max_stream_bytes = state.config.max_stream_bytes;
    // The job owns the admission: a waiter that goes away must not free a running read.
    let job = tokio::task::spawn_blocking(move || (quorum.fetch_log(req), permit));
    let (reply, mut permit) = match job.await {
        Ok((Ok(reply), permit)) => (reply, permit),
        Ok((Err(error), _)) => return reply_error(error),
        Err(_) => return reply_error(Error::backend_message("FetchLog RPC worker failed")),
    };
    let (wire_len, payload_bytes) = match repl_wire::fetch_log_reply_wire_len(&reply) {
        Ok(sizes) => sizes,
        Err(error) => return reply_error(error),
    };
    if payload_bytes > max_stream_bytes {
        return reply_error(Error::ResourceExhausted(
            "FetchLog reply exceeds RPC server stream limit".into(),
        ));
    }
    let charge = (wire_len as usize).min(repl_wire::MAX_FETCH_LOG_WIRE_BYTES as usize);
    if let Err(error) = permit.extend(state, charge) {
        return reply_error(error);
    }
    work::stream(permit, wire_len, move |output| {
        repl_wire::write_fetch_log_reply(&reply, output)
    })
}
