use super::{
    ResponseBody, ServerState, dispatch::RpcRequest, limits, limits::InboundBody, reply_error,
    response, work,
};
use crate::wire::{
    self, Encoder,
    objects::{self, Op},
};
use contracts::{
    ObjectService,
    s3_events::{ObjectCreatedKind, S3EventOwner},
    shard::ReadRequest,
};
use hyper::{HeaderMap, Response};
use model::{Error, ObjectVersion, Result, io::Class};
use std::{io::Read, num::NonZeroU64, sync::Arc};

pub(super) fn check_epoch(headers: &HeaderMap, expected: NonZeroU64) -> Result<()> {
    let value = super::single_header(
        headers,
        contracts::headers::OWNER_EPOCH,
        "invalid object owner epoch",
        "invalid object owner epoch",
    )?
    .ok_or(Error::InvalidArgument("missing object owner epoch".into()))?;
    let epoch = value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse::<NonZeroU64>().ok())
        .flatten()
        .ok_or(Error::InvalidArgument("invalid object owner epoch".into()))?;
    if epoch != expected {
        return Err(Error::Conflict("object owner epoch differs".into()));
    }
    Ok(())
}

pub(super) fn activation(body: &InboundBody, digest: Option<[u8; 32]>) -> Response<ResponseBody> {
    if !body.is_end_stream() {
        return reply_error(Error::InvalidArgument(
            "object activation probe requires an empty body".into(),
        ));
    }
    let mut reply = Encoder::response();
    reply.u8(u8::from(digest.is_some()));
    if let Some(d) = digest {
        reply.fixed(&d);
    }
    reply
        .finish()
        .map_or_else(reply_error, |b| response(200, b))
}

fn pub_kind(h: &HeaderMap) -> Result<Option<ObjectCreatedKind>> {
    super::single_header(
        h,
        contracts::headers::S3_PUBLICATION_KIND,
        "duplicate S3 publication kind",
        "invalid S3 publication kind",
    )?
    .map(ObjectCreatedKind::from_wire_name)
    .transpose()
}

pub(super) fn publication_owner(req: &RpcRequest) -> Result<S3EventOwner> {
    let invalid = || Error::InvalidArgument("invalid S3 publication owner".into());
    if !req
        .headers()
        .contains_key(contracts::headers::S3_PUBLICATION_OWNER)
    {
        return Ok(S3EventOwner::Unverified);
    }
    if !req
        .peer()
        .is_some_and(|p| p.principal().role == pki::PeerRole::GatewayS3)
    {
        return Err(Error::Unauthorized);
    }
    let raw = super::single_header(
        req.headers(),
        contracts::headers::S3_PUBLICATION_OWNER,
        "invalid S3 publication owner",
        "invalid S3 publication owner",
    )?
    .ok_or_else(invalid)?;
    let (ns, gen_str) = raw.split_once(':').ok_or_else(invalid)?;
    contracts::authz::validate_namespace(ns)?;
    let mut fields = gen_str.split(':');
    if !(0..3).all(|_| fields.next().is_some_and(|f| f.parse::<u64>().is_ok()))
        || fields.next().is_some()
    {
        return Err(invalid());
    }
    Ok(S3EventOwner::Verified {
        namespace: ns.to_owned(),
        bucket_generation: gen_str.to_owned(),
    })
}

fn with_ctx<T>(
    principal: Option<&str>,
    owner: S3EventOwner,
    kind: Option<ObjectCreatedKind>,
    f: impl FnOnce() -> T,
) -> T {
    contracts::shield::with_optional_caller_principal(principal, || {
        contracts::s3_events::with_publication_owner(owner, || {
            contracts::s3_events::with_publication_kind(kind, f)
        })
    })
}

fn clone_svc(s: &dyn ObjectService) -> Result<&dyn contracts::ObjectCloning> {
    s.cloning().ok_or(Error::InvalidArgument(
        "owner has no object cloning capability".into(),
    ))
}
fn pub_svc(s: &dyn ObjectService) -> Result<&dyn contracts::ObjectPublication> {
    s.publication().ok_or(Error::InvalidArgument(
        "owner has no durable publication capability".into(),
    ))
}

fn dispatch(
    rt: u8,
    svc: &dyn ObjectService,
    bytes: &[u8],
    inp: Option<&mut dyn Read>,
) -> Result<Vec<u8>> {
    let mut res = Encoder::response();
    let obj = match (objects::decode(rt, bytes)?, inp) {
        (Op::Head(ds, k), _) => svc.head_object(ds, &k)?,
        (Op::CloneObj(d, s, t, c, m), _) => clone_svc(svc)?.clone_object(d, &s, &t, c, &m)?,
        (Op::Compose((d, s), t, c, m), _) => clone_svc(svc)?.compose_objects(d, &s, &t, c, &m)?,
        (Op::ComposeOnce(r, (d, s)), _) => pub_svc(svc)?.put_composed_once(&r, d, &s)?,
        (Op::Write(ds, k, c, m), Some(i)) => svc.put_object(ds, &k, i, c, &m)?.into_info(),
        (Op::WriteOnce(r), Some(i)) => pub_svc(svc)?.put_object_once(&r, i)?.into_info(),
        (Op::Delete(ds, k, c), _) => {
            svc.delete_object(ds, &k, c)?;
            return res.finish();
        }
        (Op::Rename(ds, a, b), _) => {
            svc.rename_object(ds, &a, &b)?;
            return res.finish();
        }
        (Op::List(ds, p, a, l), _) => {
            let max = objects::check_list_limit(usize::from(l))?;
            objects::encode_page(&mut res, svc.list_objects(ds, &p, a.as_deref(), max)?, max)?;
            return res.finish();
        }
        (Op::Lookup(r), _) => {
            let o = pub_svc(svc)?.lookup_publication(&r)?;
            res.u8(u8::from(o.is_some()));
            let Some(o) = o else {
                return res.finish();
            };
            o
        }
        (Op::Probe(), _) => {
            let c = svc.cloning();
            res.u8(u8::from(c.is_some()));
            if let Some(c) = c {
                res.fixed(&c.domain_id());
                res.u64(c.max_bytes());
            }
            return res.finish();
        }
        _ => return Err(Error::InvalidArgument("invalid object command".into())),
    };
    res.publication_result(&obj)?;
    res.finish()
}

pub(super) async fn call(
    req: RpcRequest,
    svc: Arc<dyn ObjectService>,
    state: &ServerState,
    owner: S3EventOwner,
) -> Response<ResponseBody> {
    let principal = super::or_reply!(super::extract_caller_principal(req.headers()));
    let kind = super::or_reply!(pub_kind(req.headers()));
    work::message_class(req.into_body(), state, Class::S3, move |b| {
        with_ctx(principal.as_deref(), owner, kind, || {
            dispatch(0, svc.as_ref(), b, None)
        })
    })
    .await
}
pub(super) async fn clone_op(
    req: RpcRequest,
    svc: Arc<dyn ObjectService>,
    state: &ServerState,
    owner: S3EventOwner,
) -> Response<ResponseBody> {
    let principal = super::or_reply!(super::extract_caller_principal(req.headers()));
    work::message_class(req.into_body(), state, Class::S3, move |b| {
        with_ctx(principal.as_deref(), owner, None, || {
            dispatch(1, svc.as_ref(), b, None)
        })
    })
    .await
}
pub(super) async fn write(
    req: RpcRequest,
    svc: Arc<dyn ObjectService>,
    state: &ServerState,
    owner: S3EventOwner,
) -> Response<ResponseBody> {
    let principal = super::or_reply!(super::extract_caller_principal(req.headers()));
    let kind = super::or_reply!(pub_kind(req.headers()));
    let max_stream = state.config.max_stream_bytes;
    work::upload_class(
        req.into_body(),
        state,
        Class::S3,
        4 + objects::MAX_WRITE_HEADER,
        move |input| {
            with_ctx(principal.as_deref(), owner, kind, || {
                let hdr = objects::read_write_header(input)?;
                let mut bounded = wire::input::BoundedInput::new(input, max_stream);
                dispatch(2, svc.as_ref(), &hdr, Some(&mut bounded))
            })
        },
    )
    .await
}
pub(super) async fn read(
    req: RpcRequest,
    svc: Arc<dyn ObjectService>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let principal = super::or_reply!(super::extract_caller_principal(req.headers()));
    let permit = super::or_reply!(work::admit_class(state, Class::S3, wire::MAX_MESSAGE).await);
    let bytes = super::or_reply!(
        limits::body(
            req.into_body(),
            wire::MAX_MESSAGE,
            state.config.request_timeout
        )
        .await
    );
    let Op::Range(dataset, key, version, offset, length) =
        super::or_reply!(objects::decode(3, &bytes))
    else {
        return reply_error(Error::InvalidArgument(
            "invalid object range command".into(),
        ));
    };
    if length > state.config.max_stream_bytes || offset.checked_add(length).is_none() {
        return reply_error(Error::InvalidArgument("invalid object range".into()));
    }
    work::stream(permit, length, move |output| {
        contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
            let reply = contracts::shard::read(
                &svc,
                ReadRequest {
                    dataset,
                    key: &key,
                    expected_version: Some(ObjectVersion(version)),
                },
            )?;
            if offset + length > reply.object.size {
                return Err(Error::InvalidArgument(
                    "object range exceeds its version".into(),
                ));
            }
            reply.body.copy(offset, length, output)
        })
    })
}
