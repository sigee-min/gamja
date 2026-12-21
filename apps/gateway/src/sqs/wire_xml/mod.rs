//! Legacy `2012-11-05` AWS Query (`application/x-www-form-urlencoded` -> XML) wire codec.

mod parse;

use super::{F, V, attr_row};
use base64::{display::Base64Display, engine::general_purpose::STANDARD as B64};
use model::encoding::write_xml_escaped;
use std::io::{self, Write};

pub(super) use parse::decode_query_request;

pub(super) const INTERNAL_ERR: &str = "Internal SQS response has no AWS Query XML representation";
const SQS_XMLNS: &str = "http://queue.amazonaws.com/doc/2012-11-05/";

pub(super) fn open(out: &mut impl Write, name: &str) -> io::Result<()> {
    out.write_all(b"<")?;
    out.write_all(name.as_bytes())?;
    out.write_all(b">")
}

pub(super) fn close(out: &mut impl Write, name: &str) -> io::Result<()> {
    out.write_all(b"</")?;
    out.write_all(name.as_bytes())?;
    out.write_all(b">")
}

fn tag(out: &mut impl Write, name: &str, value: &str) -> io::Result<()> {
    open(out, name)?;
    write_xml_escaped(out, value)?;
    close(out, name)
}

pub(super) fn write_start(out: &mut impl Write, op: &str) -> io::Result<()> {
    out.write_all(b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><")?;
    out.write_all(op.as_bytes())?;
    write!(out, "Response xmlns=\"{SQS_XMLNS}\">")
}

pub(super) fn write_end(out: &mut impl Write, op: &str, req_id: &str) -> io::Result<()> {
    out.write_all(b"<ResponseMetadata>")?;
    tag(out, "RequestId", req_id)?;
    out.write_all(b"</ResponseMetadata></")?;
    out.write_all(op.as_bytes())?;
    out.write_all(b"Response>")
}

pub(super) fn write_obj(out: &mut impl Write, fields: &[F<'_>]) -> io::Result<()> {
    for &(_, xml, val) in fields {
        if xml.is_empty() || !val.present() {
            continue;
        }
        match val {
            V::S(s) | V::Os(Some(s)) => tag(out, xml, s)?,
            V::U(n) | V::Ou(Some(n)) => {
                open(out, xml)?;
                write!(out, "{n}")?;
                close(out, xml)?;
            }
            V::B(b) => {
                open(out, xml)?;
                out.write_all(if b { b"true" } else { b"false" })?;
                close(out, xml)?;
            }
            V::B64(Some(b)) => {
                open(out, xml)?;
                write!(out, "{}", Base64Display::new(b, &B64))?;
                close(out, xml)?;
            }
            V::Sl(items, _) => items.iter().try_for_each(|s| tag(out, xml, s))?,
            V::M(map, xk, _) => map.iter().try_for_each(|(k, v)| {
                open(out, xml)?;
                tag(out, xk, k)?;
                tag(out, "Value", v)?;
                close(out, xml)
            })?,
            V::A(attrs) => attrs.iter().try_for_each(|(k, v)| {
                out.write_all(b"<MessageAttribute>")?;
                tag(out, "Name", k)?;
                out.write_all(b"<Value>")?;
                write_obj(out, &attr_row(v))?;
                out.write_all(b"</Value></MessageAttribute>")
            })?,
            V::Os(None) | V::Ou(None) | V::B64(None) | V::Bl(_) => {}
        }
    }
    Ok(())
}
