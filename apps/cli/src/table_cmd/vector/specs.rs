//! Index specification parsers for `gamja table vector create`.

use contracts::table::{
    DistanceMetric, KeyAttribute, MultiVectorIndexSpec, PayloadIndexSpec, QuantizationKind,
    SparseIndexSpec, SparseMetric, VectorIndexSpec, json_codec::parse_attr_type,
};
use model::{Error, Result};

fn split_parts<'a, const N: usize>(
    raw: &'a str,
    min: usize,
    usage: &'static str,
) -> Result<[Option<&'a str>; N]> {
    let mut out = [None; N];
    let mut count = 0;
    for part in raw.split(':') {
        if count == N {
            return Err(Error::InvalidArgument(usage.into()));
        }
        out[count] = Some(part);
        count += 1;
    }
    if count < min {
        return Err(Error::InvalidArgument(usage.into()));
    }
    Ok(out)
}

fn parse_u16(raw: &str, msg: &'static str) -> Result<u16> {
    raw.parse::<u16>().map_err(|e| Error::invalid_input(msg, e))
}

fn parse_opt_u16(raw: Option<&str>, msg: &'static str) -> Result<Option<u16>> {
    raw.map(|s| parse_u16(s, msg)).transpose()
}

pub(in crate::table_cmd) fn parse_key_attr(raw: &str) -> Result<KeyAttribute> {
    let (name, kind_raw) = raw.split_once(':').unwrap_or((raw, "string"));
    let kind = parse_attr_type(kind_raw).map_err(|_| {
        Error::InvalidArgument(
            "invalid key attribute type (expected string, number, or binary)".into(),
        )
    })?;
    Ok(KeyAttribute {
        name: name.trim().to_owned(),
        kind,
    })
}

pub(in crate::table_cmd) fn parse_dense_spec(raw: &str) -> Result<VectorIndexSpec> {
    const USAGE: &str =
        "dense spec must be <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4][:nlist]>";
    let [Some(name), Some(attr), Some(dim), metric, quant, nlist] = split_parts(raw, 3, USAGE)?
    else {
        return Err(Error::InvalidArgument(USAGE.into()));
    };
    let dimension = parse_u16(dim, "dense spec dimension must be u16")?;
    let nlist = parse_opt_u16(nlist, "invalid nlist")?;
    VectorIndexSpec::build(
        name,
        attr,
        dimension,
        metric,
        quant,
        QuantizationKind::Int8Scalar,
        nlist,
    )
}

pub(in crate::table_cmd) fn parse_sparse_spec(raw: &str) -> Result<SparseIndexSpec> {
    const USAGE: &str =
        "sparse spec must be <name:attr[:bm25|dot][:unicode|pretokenized][:k1_millis:b_millis]>";
    let [Some(name), Some(attr), metric, tok, k1, b] = split_parts(raw, 2, USAGE)? else {
        return Err(Error::InvalidArgument(USAGE.into()));
    };
    let metric = match metric
        .map(SparseMetric::parse_tag)
        .transpose()
        .map_err(|_| {
            Error::InvalidArgument("invalid sparse metric (expected bm25 or dot)".into())
        })? {
        Some(SparseMetric::DotProduct) => SparseMetric::DotProduct,
        _ => SparseMetric::bm25(
            parse_opt_u16(k1, "invalid k1_millis")?,
            parse_opt_u16(b, "invalid b_millis")?,
        ),
    };
    SparseIndexSpec::build(name, attr, metric, tok).map_err(|_| {
        Error::InvalidArgument("invalid sparse tokenizer (expected unicode or pretokenized)".into())
    })
}

pub(in crate::table_cmd) fn parse_payload_spec(raw: &str) -> Result<PayloadIndexSpec> {
    const USAGE: &str = "payload spec must be <name:attr:keyword|numeric|bool|tagset>";
    let [Some(name), Some(attr), Some(ft)] = split_parts(raw, 3, USAGE)? else {
        return Err(Error::InvalidArgument(USAGE.into()));
    };
    PayloadIndexSpec::build(name, attr, ft).map_err(|_| {
        Error::InvalidArgument(
            "invalid payload field type (expected keyword, numeric, bool, or tagset)".into(),
        )
    })
}

pub(in crate::table_cmd) fn parse_multivec_spec(raw: &str) -> Result<MultiVectorIndexSpec> {
    const USAGE: &str =
        "multivec spec must be <name:attr:dim[:cosine|dot|l2][:float32|float16|int8|rabitq4]>";
    let [Some(name), Some(attr), Some(dim), metric, comp] = split_parts(raw, 3, USAGE)? else {
        return Err(Error::InvalidArgument(USAGE.into()));
    };
    let dimensions = parse_u16(dim, "multivec dimensions must be u16")?;
    MultiVectorIndexSpec::build(
        name,
        attr,
        dimensions,
        metric,
        DistanceMetric::Dot,
        comp,
        QuantizationKind::RaBitQ4,
    )
}
