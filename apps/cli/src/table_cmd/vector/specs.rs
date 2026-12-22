//! Index specification parsers for `gamja table vector create`.

use super::invalid;
use contracts::table::{
    DistanceMetric, KeyAttribute, MultiVectorIndexSpec, PayloadIndexSpec, QuantizationKind,
    SparseIndexSpec, SparseMetric, VectorIndexSpec, json_codec::parse_attr_type,
};
use model::{Error, Result};

fn split_spec<'a, const N: usize>(
    raw: &'a str,
    min_extra: usize,
    usage: &'static str,
) -> Result<(&'a str, &'a str, [Option<&'a str>; N])> {
    let mut parts = raw.split(':');
    let (Some(name), Some(attr)) = (parts.next(), parts.next()) else {
        return Err(invalid(usage));
    };
    let mut extra = [None; N];
    let mut n = 0;
    for part in parts {
        *extra.get_mut(n).ok_or_else(|| invalid(usage))? = Some(part);
        n += 1;
    }
    (n >= min_extra)
        .then_some((name, attr, extra))
        .ok_or_else(|| invalid(usage))
}

fn parse_u16(raw: &str, msg: &'static str) -> Result<u16> {
    raw.parse().map_err(|e| Error::invalid_input(msg, e))
}

fn req_u16(raw: Option<&str>, usage: &'static str, msg: &'static str) -> Result<u16> {
    parse_u16(raw.ok_or_else(|| invalid(usage))?, msg)
}

fn parse_opt_u16(raw: Option<&str>, msg: &'static str) -> Result<Option<u16>> {
    raw.map(|s| parse_u16(s, msg)).transpose()
}

pub(super) fn parse_key_attr(raw: &str) -> Result<KeyAttribute> {
    let (name, kind) = raw.split_once(':').unwrap_or((raw, "string"));
    let kind = parse_attr_type(kind)
        .map_err(|_| invalid("invalid key attribute type (expected string, number, or binary)"))?;
    Ok(KeyAttribute {
        name: name.trim().to_owned(),
        kind,
    })
}

pub(super) fn parse_dense_spec(raw: &str) -> Result<VectorIndexSpec> {
    let usage =
        "dense spec must be <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4][:nlist]>";
    let (name, attr, [dim, metric, quant, nlist]) = split_spec(raw, 1, usage)?;
    let dim = req_u16(dim, usage, "dense spec dimension must be u16")?;
    VectorIndexSpec::build(
        name,
        attr,
        dim,
        metric,
        quant,
        QuantizationKind::Int8Scalar,
        parse_opt_u16(nlist, "invalid nlist")?,
    )
}

pub(super) fn parse_sparse_spec(raw: &str) -> Result<SparseIndexSpec> {
    let usage = "sparse spec must be <name:attr[:bm25[:unicode|pretokenized][:k1_millis:b_millis]|:dot[:unicode|pretokenized]]>";
    let (name, attr, [metric, tok, k1, b]) = split_spec(raw, 0, usage)?;
    let metric = match (
        metric
            .map(SparseMetric::parse_tag)
            .transpose()
            .map_err(|_| invalid("invalid sparse metric (expected bm25 or dot)"))?,
        k1,
        b,
    ) {
        (Some(SparseMetric::DotProduct), None, None) => SparseMetric::DotProduct,
        (Some(SparseMetric::DotProduct), _, _) => {
            return Err(invalid(
                "sparse dot metric does not accept BM25 k1_millis/b_millis parameters",
            ));
        }
        (_, k1, b) => SparseMetric::bm25(
            parse_opt_u16(k1, "invalid k1_millis")?,
            parse_opt_u16(b, "invalid b_millis")?,
        ),
    };
    SparseIndexSpec::build(name, attr, metric, tok)
        .map_err(|_| invalid("invalid sparse tokenizer (expected unicode or pretokenized)"))
}

pub(super) fn parse_payload_spec(raw: &str) -> Result<PayloadIndexSpec> {
    let usage = "payload spec must be <name:attr:keyword|numeric|bool|tagset>";
    let (name, attr, [ft]) = split_spec(raw, 1, usage)?;
    PayloadIndexSpec::build(name, attr, ft.ok_or_else(|| invalid(usage))?).map_err(|_| {
        invalid("invalid payload field type (expected keyword, numeric, bool, or tagset)")
    })
}

pub(super) fn parse_multivec_spec(raw: &str) -> Result<MultiVectorIndexSpec> {
    let usage =
        "multivec spec must be <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4]>";
    let (name, attr, [dim, metric, comp]) = split_spec(raw, 1, usage)?;
    let dim = req_u16(dim, usage, "multivec dimensions must be u16")?;
    MultiVectorIndexSpec::build(
        name,
        attr,
        dim,
        metric,
        DistanceMetric::Dot,
        comp,
        QuantizationKind::RaBitQ4,
    )
}
