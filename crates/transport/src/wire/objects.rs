//! Canonical framing and bounded codecs for `/v1/objects*` RPC commands.

use super::{Decoder, Encoder, MAX_MESSAGE, MAX_STRING};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
    binary::{checked_u16_len, checked_u32_len, read_bytes},
};
use std::io::Read;

pub(crate) const PATH: &str = "/v1/objects";
pub(crate) const PATH_READ: &str = "/v1/objects/read";
pub(crate) const PATH_WRITE: &str = "/v1/objects/write";
pub(crate) const PATH_CLONE: &str = super::OBJECT_CLONE_PATH;
pub(crate) const CLONE_CMD: u8 = 25;
pub(crate) const MAX_WRITE_HEADER: usize = MAX_STRING + super::MAX_METADATA + 256;
pub(crate) const MAX_WIRE_BATCH: usize =
    (MAX_MESSAGE - MAX_STRING - 64) / (model::MAX_RESULT_BYTES + 4);
pub(crate) const MAX_COMPOSE_SOURCES: usize = 10_000;
pub(crate) type Sources<'a> = ([u8; 16], &'a [ObjectInfo]);

macro_rules! for_each_object_op {
    ($cb:ident) => {
        $cb! {
            0, 5,  head,               Head(ds: ds, key: str);
            0, 8,  delete,             Delete(ds: ds, key: str, c: cond);
            0, 9,  list,               List(ds: ds, p: str, a: opt_str, l: u16);
            0, 10, rename,             Rename(ds: ds, src: str, dst: str);
            0, 16, lookup_publication, Lookup(r: pub_req);
            1, 0,  probe_cloning,      Probe();
            1, 1,  clone_object,       CloneObj(d: b16, s: obj, t: str, c: cond, m: meta);
            1, 2,  compose_objects,    Compose(s: sources, t: str, c: cond, m: meta);
            1, 3,  put_composed_once,  ComposeOnce(r: pub_req, s: sources);
            2, 23, write_object,       Write(ds: ds, key: str, c: cond, m: meta);
            2, 24, write_object_once,  WriteOnce(r: pub_req);
            3, 21, range,              Range(ds: ds, key: str, v: b32, o: u64, n: u64);
        }
    };
}

macro_rules! f {
    (b str) => { &str }; (o str) => { String };
    (b opt_str) => { Option<&str> }; (o opt_str) => { Option<String> };
    (b meta) => { &[u8] }; (o meta) => { Vec<u8> };
    (b obj) => { &ObjectInfo }; (o obj) => { ObjectInfo };
    (b sources) => { Sources<'_> }; (o sources) => { ([u8; 16], Vec<ObjectInfo>) };
    (b pub_req) => { &PublicationRequest }; (o pub_req) => { PublicationRequest };
    ($m:ident ds) => { DatasetId }; ($m:ident u16) => { u16 }; ($m:ident u64) => { u64 };
    ($m:ident b16) => { [u8; 16] }; ($m:ident b32) => { [u8; 32] }; ($m:ident cond) => { ObjectCondition };
    (e $e:expr, ds, $v:expr) => { $e.dataset($v) }; (e $e:expr, str, $v:expr) => { $e.string($v)? };
    (e $e:expr, opt_str, $v:expr) => { $e.optional_string($v)? };
    (e $e:expr, u16, $v:expr) => { $e.u16($v) }; (e $e:expr, u64, $v:expr) => { $e.u64($v) };
    (e $e:expr, b16, $v:expr) => { $e.fixed(&$v) }; (e $e:expr, b32, $v:expr) => { $e.fixed(&$v) };
    (e $e:expr, cond, $v:expr) => { $e.condition($v) }; (e $e:expr, meta, $v:expr) => { $e.metadata($v)? };
    (e $e:expr, obj, $v:expr) => { $e.publication_result($v)? };
    (e $e:expr, sources, $v:expr) => { encode_sources($e, $v)? };
    (e $e:expr, pub_req, $v:expr) => { $e.publication_request($v)? };
    (d $d:expr, ds) => { $d.dataset()? }; (d $d:expr, str) => { $d.string()? };
    (d $d:expr, opt_str) => { $d.optional_string()? };
    (d $d:expr, u16) => { $d.u16()? }; (d $d:expr, u64) => { $d.u64()? };
    (d $d:expr, b16) => { read_bytes($d.take(16)?)? }; (d $d:expr, b32) => { read_bytes($d.take(32)?)? };
    (d $d:expr, cond) => { $d.condition()? }; (d $d:expr, meta) => { $d.metadata()? };
    (d $d:expr, obj) => { $d.publication_result()? };
    (d $d:expr, sources) => { decode_sources($d)? }; (d $d:expr, pub_req) => { $d.publication_request()? };
}

macro_rules! define_codec {
    ($( $rt:literal, $tag:literal, $fn:ident, $var:ident($($f:ident: $k:ident),*); )*) => {
        pub(crate) enum Op { $( $var($(f!(o $k)),*), )* }
        $(
            #[allow(unused_mut)]
            pub(crate) fn $fn($($f: f!(b $k)),*) -> Result<Encoder> {
                let mut e = if $rt == 1 { let mut e = Encoder::request(CLONE_CMD); e.u8($tag); e } else { Encoder::request($tag) };
                $( f!(e &mut e, $k, $f); )*
                Ok(e)
            }
        )*
        pub(crate) fn decode(rt: u8, bytes: &[u8]) -> Result<Op> {
            let (cmd, mut d) = Decoder::request(bytes)?;
            let tag = match rt { 1 if cmd != CLONE_CMD => return Err(bad_arg("invalid object clone command")), 1 => d.u8()?, _ => cmd };
            let op = match (rt, tag) {
                $( ($rt, $tag) => Op::$var($( { let _ = stringify!($f); f!(d &mut d, $k) } ),*), )*
                (0, _) => return Err(bad_arg("unknown object command")),
                (1, _) => return Err(bad_arg("unknown object clone sub-operation")),
                (2, _) => return Err(bad_arg("unknown object write command")),
                _ => return Err(bad_arg("invalid object range command")),
            };
            d.finish()?;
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
fn check_sources(n: usize) -> Result<usize> {
    (1..=MAX_COMPOSE_SOURCES)
        .contains(&n)
        .then_some(n)
        .ok_or_else(|| bad_arg("invalid compose source count"))
}
fn encode_sources(e: &mut Encoder, (dom, srcs): Sources<'_>) -> Result<()> {
    e.fixed(&dom);
    e.u16(check_sources(srcs.len())? as u16);
    srcs.iter().try_for_each(|s| e.publication_result(s))
}
fn decode_sources(d: &mut Decoder<'_>) -> Result<([u8; 16], Vec<ObjectInfo>)> {
    let dom = read_bytes(d.take(16)?)?;
    let n = check_sources(usize::from(d.u16()?))?;
    let mut srcs = Vec::with_capacity(n);
    for _ in 0..n {
        srcs.push(d.publication_result()?);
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
    for o in page.objects {
        e.publication_result(&o)?;
    }
    e.optional_string(page.next_cursor.as_deref())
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
        let o = d.publication_result()?;
        if o.dataset_id != ds
            || !o.key.starts_with(pfx)
            || bound.is_some_and(|k| o.key.as_str() <= k)
        {
            return Err(corrupt("remote object page is outside its ordered range"));
        }
        objects.push(o);
        bound = objects.last().map(|o| o.key.as_str());
    }
    let next_cursor = d.optional_string()?;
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
