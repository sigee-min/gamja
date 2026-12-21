//! Canonical framing and bounded codecs for `/v1/objects*` RPC commands.

use super::{Decoder, Encoder, MAX_MESSAGE, MAX_STRING, ObjectRoute};
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, ObjectVersion,
    PublicationRequest, Result,
    binary::{checked_u16_len, checked_u32_len, read_bytes},
};
use std::io::Read;

pub(crate) type Cmd = (ObjectRoute, Encoder);
pub(crate) type Sources<'a> = ([u8; 16], &'a [ObjectInfo]);
pub(crate) const MAX_WRITE_HEADER: usize = MAX_STRING + super::MAX_METADATA + 256;
pub(crate) const MAX_WIRE_BATCH: usize =
    (MAX_MESSAGE - MAX_STRING - 64) / (model::MAX_RESULT_BYTES + 4);
const CLONE_CMD: u8 = 25;
const MAX_COMPOSE_SOURCES: usize = 10_000;

macro_rules! for_each_object_op {
    ($cb:ident) => {
        $cb! {
            Call,  5,  head,               Head(ds: ds, key: str);
            Call,  8,  delete,             Delete(ds: ds, key: str, c: cond);
            Call,  9,  list,               List(ds: ds, p: str, a: opt_str, l: u16);
            Call,  10, rename,             Rename(ds: ds, src: str, dst: str);
            Call,  16, lookup_publication, Lookup(r: pub_req);
            Clone, 0,  probe_cloning,      Probe();
            Clone, 1,  clone_object,       CloneObj(d: b16, s: obj, t: str, c: cond, m: meta);
            Clone, 2,  compose_objects,    Compose(s: sources, t: str, c: cond, m: meta);
            Clone, 3,  put_composed_once,  ComposeOnce(r: pub_req, s: sources);
            Write, 23, write_object,       Write(ds: ds, key: str, c: cond, m: meta);
            Write, 24, write_object_once,  WriteOnce(r: pub_req);
            Read,  21, range,              Range(ds: ds, key: str, v: b32, o: u64, n: u64);
        }
    };
}

macro_rules! f {
    (b $a:lifetime obj) => { &ObjectInfo };
    (o $a:lifetime obj) => { ObjectInfo };
    (b $a:lifetime sources) => { Sources<'_> };
    (o $a:lifetime sources) => { ([u8; 16], Vec<ObjectInfo>) };
    (b $a:lifetime pub_req) => { &PublicationRequest };
    (o $a:lifetime pub_req) => { PublicationRequest };
    ($m:ident $a:lifetime str) => { &$a str };
    ($m:ident $a:lifetime opt_str) => { Option<&$a str> };
    ($m:ident $a:lifetime meta) => { &$a [u8] };
    ($m:ident $a:lifetime ds) => { DatasetId };
    ($m:ident $a:lifetime c32) => { ChunkId };
    ($m:ident $a:lifetime u16) => { u16 };
    ($m:ident $a:lifetime u64) => { u64 };
    ($m:ident $a:lifetime b16) => { [u8; 16] };
    ($m:ident $a:lifetime b32) => { [u8; 32] };
    ($m:ident $a:lifetime cond) => { ObjectCondition };
    (e $e:expr, ds, $v:expr) => { $e.u64($v.0) };
    (e $e:expr, c32, $v:expr) => { $e.fixed(&$v.0) };
    (e $e:expr, str, $v:expr) => { $e.string($v)? };
    (e $e:expr, opt_str, $v:expr) => { encode_opt_str($e, *$v)? };
    (e $e:expr, u16, $v:expr) => { $e.u16(*$v) };
    (e $e:expr, u64, $v:expr) => { $e.u64(*$v) };
    (e $e:expr, b16, $v:expr) => { $e.fixed($v) };
    (e $e:expr, b32, $v:expr) => { $e.fixed($v) };
    (e $e:expr, cond, $v:expr) => { encode_cond($e, *$v) };
    (e $e:expr, meta, $v:expr) => { encode_meta($e, $v)? };
    (e $e:expr, obj, $v:expr) => { encode_obj($e, $v)? };
    (e $e:expr, sources, $v:expr) => { encode_sources($e, *$v)? };
    (e $e:expr, pub_req, $v:expr) => { encode_pub_req($e, $v)? };
    (d $d:expr, ds) => { DatasetId($d.u64()?) };
    (d $d:expr, c32) => { ChunkId(read_bytes($d.take(32)?)?) };
    (d $d:expr, str) => { decode_str($d)? };
    (d $d:expr, opt_str) => { decode_opt_str($d)? };
    (d $d:expr, u16) => { $d.u16()? };
    (d $d:expr, u64) => { $d.u64()? };
    (d $d:expr, b16) => { read_bytes($d.take(16)?)? };
    (d $d:expr, b32) => { read_bytes($d.take(32)?)? };
    (d $d:expr, cond) => { decode_cond($d)? };
    (d $d:expr, meta) => { decode_bytes($d, super::MAX_METADATA, || bad_arg("RPC object metadata exceeds 16 KiB"))? };
    (d $d:expr, obj) => { decode_obj($d)? };
    (d $d:expr, sources) => { decode_sources($d)? };
    (d $d:expr, pub_req) => { decode_pub_req($d)? };
    (p $d:expr, str) => { decode_str($d)?.to_owned() };
    (p $d:expr, meta) => { f!(d $d, meta).to_vec() };
    (p $d:expr, $k:ident) => { f!(d $d, $k) };
}

macro_rules! pub_req_codec {
    ($($field:ident: $k:ident),+ $(,)?) => {
        fn encode_pub_req(e: &mut Encoder, r: &PublicationRequest) -> Result<()> {
            r.validate()?;
            $(f!(e e, $k, &r.$field);)+
            Ok(())
        }
        fn decode_pub_req(d: &mut Decoder<'_>) -> Result<PublicationRequest> {
            let r = PublicationRequest { $($field: f!(p d, $k),)+ };
            r.validate()?;
            Ok(r)
        }
    };
}
pub_req_codec!(
    dataset_id: ds,
    key: str,
    request_id: c32,
    signature: c32,
    condition: cond,
    application_metadata: meta,
);

macro_rules! define_codec {
    ($( $rt:ident, $tag:literal, $fn:ident, $var:ident($($f:ident: $k:ident),*); )*) => {
        pub(crate) enum Op<'a> { $( $var($(f!(o 'a $k)),*), )* }
        $(
            #[allow(unused_mut)]
            pub(crate) fn $fn($($f: f!(b '_ $k)),*) -> Result<Cmd> {
                let rt = ObjectRoute::$rt;
                let mut e = Encoder::request(if rt == ObjectRoute::Clone { CLONE_CMD } else { $tag });
                if rt == ObjectRoute::Clone { e.u8($tag); }
                $( f!(e &mut e, $k, &$f); )*
                Ok((rt, e))
            }
        )*
        pub(crate) fn decode<'a>(rt: ObjectRoute, bytes: &'a [u8]) -> Result<Op<'a>> {
            let (cmd, mut d) = Decoder::request(bytes)?;
            let tag = match rt {
                ObjectRoute::Clone if cmd != CLONE_CMD => {
                    return Err(bad_arg("invalid object clone command"));
                }
                ObjectRoute::Clone => d.u8()?,
                _ => cmd,
            };
            let op = match (rt, tag) {
                $( (ObjectRoute::$rt, $tag) => Op::$var($( { let _ = stringify!($f); f!(d &mut d, $k) } ),*), )*
                (ObjectRoute::Call, _) => return Err(bad_arg("unknown object command")),
                (ObjectRoute::Clone, _) => return Err(bad_arg("unknown object clone sub-operation")),
                (ObjectRoute::Write, _) => return Err(bad_arg("unknown object write command")),
                _ => return Err(bad_arg("invalid object range command")),
            };
            d.finish_ref()?;
            Ok(op)
        }
    };
}
for_each_object_op!(define_codec);

fn bad_arg(m: &'static str) -> Error {
    Error::InvalidArgument(m.into())
}
fn corrupt(m: &'static str) -> Error {
    Error::Corruption(m.into())
}
fn encode_bytes(e: &mut Encoder, b: &[u8], label: &'static str) -> Result<()> {
    e.u32(checked_u32_len(b.len(), label)?);
    e.raw_slice(b);
    Ok(())
}
fn decode_bytes<'a>(
    d: &mut Decoder<'a>,
    max: usize,
    err: impl FnOnce() -> Error,
) -> Result<&'a [u8]> {
    let n = d.u32()? as usize;
    if n > max {
        return Err(err());
    }
    d.take(n)
}
fn decode_str<'a>(d: &mut Decoder<'a>) -> Result<&'a str> {
    let b = decode_bytes(d, MAX_STRING, || bad_arg("RPC string exceeds limit"))?;
    std::str::from_utf8(b).map_err(|_| bad_arg("RPC string is not UTF-8"))
}
fn encode_cond(e: &mut Encoder, c: ObjectCondition) {
    match c {
        ObjectCondition::Any => e.u8(0),
        ObjectCondition::Missing => e.u8(1),
        ObjectCondition::Version(v) => {
            e.u8(2);
            e.fixed(&v.0);
        }
    }
}
fn decode_cond(d: &mut Decoder<'_>) -> Result<ObjectCondition> {
    match d.u8()? {
        0 => Ok(ObjectCondition::Any),
        1 => Ok(ObjectCondition::Missing),
        2 => Ok(ObjectCondition::Version(ObjectVersion(read_bytes(
            d.take(32)?,
        )?))),
        _ => Err(bad_arg("invalid RPC object condition")),
    }
}
fn encode_meta(e: &mut Encoder, b: &[u8]) -> Result<()> {
    if b.len() > super::MAX_METADATA {
        return Err(bad_arg("RPC object metadata exceeds 16 KiB"));
    }
    encode_bytes(e, b, "RPC object metadata")
}
pub(crate) fn encode_obj(e: &mut Encoder, o: &ObjectInfo) -> Result<()> {
    encode_bytes(
        e,
        &model::encode_publication_result(o)?,
        "RPC publication result",
    )
}
pub(crate) fn decode_obj(d: &mut Decoder<'_>) -> Result<ObjectInfo> {
    model::decode_publication_result(decode_bytes(d, model::MAX_RESULT_BYTES, || {
        corrupt("remote publication result exceeds limit")
    })?)
}
fn encode_opt_str(e: &mut Encoder, s: Option<&str>) -> Result<()> {
    e.u8(u8::from(s.is_some()));
    if let Some(s) = s {
        e.string(s)?;
    }
    Ok(())
}
fn decode_opt_str<'a>(d: &mut Decoder<'a>) -> Result<Option<&'a str>> {
    match d.u8()? {
        0 => Ok(None),
        1 => decode_str(d).map(Some),
        _ => Err(bad_arg("invalid optional string tag")),
    }
}
pub(crate) fn decode_opt<T>(
    d: &mut Decoder<'_>,
    err: &'static str,
    f: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
) -> Result<Option<T>> {
    match d.u8()? {
        0 => Ok(None),
        1 => f(d).map(Some),
        _ => Err(corrupt(err)),
    }
}
fn check_sources(n: usize) -> Result<usize> {
    (1..=MAX_COMPOSE_SOURCES)
        .contains(&n)
        .then_some(n)
        .ok_or_else(|| bad_arg("invalid compose source count"))
}
fn encode_sources(e: &mut Encoder, (dom, srcs): Sources<'_>) -> Result<()> {
    e.fixed(&dom);
    e.u16(check_sources(srcs.len())? as u16);
    srcs.iter().try_for_each(|s| encode_obj(e, s))
}
fn decode_sources(d: &mut Decoder<'_>) -> Result<([u8; 16], Vec<ObjectInfo>)> {
    let dom = read_bytes(d.take(16)?)?;
    let n = check_sources(usize::from(d.u16()?))?;
    let mut srcs = Vec::with_capacity(n);
    for _ in 0..n {
        srcs.push(decode_obj(d)?);
    }
    Ok((dom, srcs))
}
pub(crate) fn check_list_limit(n: usize) -> Result<usize> {
    (1..=contracts::MAX_OBJECT_BATCH)
        .contains(&n)
        .then(|| n.min(MAX_WIRE_BATCH))
        .ok_or_else(|| bad_arg("invalid object list limit"))
}
pub(crate) fn encode_page(e: &mut Encoder, page: ObjectPage, max: usize) -> Result<()> {
    if page.objects.len() > max {
        return Err(corrupt("backend object batch exceeds contract"));
    }
    e.u16(checked_u16_len(
        page.objects.len(),
        "object list page count",
    )?);
    for o in &page.objects {
        encode_obj(e, o)?;
    }
    encode_opt_str(e, page.next_cursor.as_deref())
}
pub(crate) fn decode_page(
    d: &mut Decoder<'_>,
    ds: DatasetId,
    pfx: &str,
    after: Option<&str>,
    max: usize,
) -> Result<ObjectPage> {
    let n = usize::from(d.u16()?);
    if n > max {
        return Err(corrupt("remote object batch exceeds limit"));
    }
    let (mut objects, mut bound) = (Vec::with_capacity(n), after);
    for _ in 0..n {
        let o = decode_obj(d)?;
        if o.dataset_id != ds
            || !o.key.starts_with(pfx)
            || bound.is_some_and(|k| o.key.as_str() <= k)
        {
            return Err(corrupt("remote object page is outside its ordered range"));
        }
        objects.push(o);
        bound = objects.last().map(|o| o.key.as_str());
    }
    let next_cursor = decode_opt_str(d)?.map(str::to_owned);
    if next_cursor
        .as_deref()
        .is_some_and(|c| objects.last().is_none_or(|l| l.key != c))
    {
        return Err(corrupt("remote object page cursor is invalid"));
    }
    Ok(ObjectPage {
        objects,
        next_cursor,
    })
}
pub(crate) fn write_prefix(req: Encoder) -> Result<Vec<u8>> {
    let hdr = req.finish()?;
    if hdr.len() > MAX_WRITE_HEADER {
        return Err(bad_arg("oversized object RPC header"));
    }
    Ok([
        &checked_u32_len(hdr.len(), "object RPC header")?.to_le_bytes()[..],
        &hdr,
    ]
    .concat())
}
pub(crate) fn read_write_header(input: &mut dyn Read) -> Result<Vec<u8>> {
    let mut buf = [0u8; 4];
    input.read_exact(&mut buf)?;
    let len = u32::from_le_bytes(buf) as usize;
    if len > MAX_WRITE_HEADER {
        return Err(bad_arg("oversized object RPC header"));
    }
    let mut hdr = vec![0; len];
    input.read_exact(&mut hdr)?;
    Ok(hdr)
}
pub(crate) fn verify(obj: ObjectInfo, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
    (obj.dataset_id == ds && obj.key == key)
        .then_some(obj)
        .ok_or_else(|| corrupt("remote object identity differs"))
}
