//! Typed command grammar for `gamja table vector {create,hybrid,multivec}`.

use super::{
    invalid,
    specs::{
        parse_dense_spec, parse_key_attr, parse_multivec_spec, parse_payload_spec,
        parse_sparse_spec,
    },
};
use crate::ArgCursor;
use contracts::{
    table::*,
    validation::{parse_f32_json_array, parse_f32_vec},
};
use model::{Error, Result};
use std::ffi::OsString;
use transport::CreateTableRequest;

const MISSING: &str = "missing flag argument value";

#[derive(Clone, Copy)]
pub(super) enum CmdKind {
    Search,
    Create,
    Hybrid,
    Multivec,
}

pub(super) enum VectorCmd {
    Create(CreateTableRequest, bool),
    Public(String, &'static str, serde_json::Value),
    Hybrid(HybridQueryReq),
    Multivec(MultiVectorQueryReq),
}

#[derive(Default)]
struct Parsed {
    addr: Option<String>,
    filter: Option<String>,
    namespace: Option<String>,
    pk: Option<KeyAttribute>,
    sk: Option<KeyAttribute>,
    partitions: Option<usize>,
    dense: Vec<VectorIndexSpec>,
    sparse: Vec<SparseIndexSpec>,
    payload: Vec<PayloadIndexSpec>,
    multivec: Vec<MultiVectorIndexSpec>,
    dry_run: bool,
    dense_index: Option<String>,
    dense_vector: Option<Vec<f32>>,
    sparse_index: Option<String>,
    sparse_vector: Option<Vec<(u32, f32)>>,
    text_query: Option<String>,
    fusion_is_rrf: Option<std::result::Result<bool, ()>>,
    rrf_k: Option<u32>,
    dense_weight: Option<f32>,
    sparse_weight: Option<f32>,
    nprobe: Option<usize>,
    ef_search: Option<usize>,
    index_name: Option<String>,
    query_vectors: Option<Vec<Vec<f32>>>,
    payload_filter: Option<PayloadPredicate>,
    top_k: Option<usize>,
    consistent_read: bool,
    no_item: bool,
    explain: bool,
}

pub(super) fn parse_vector_cmd(
    kind: CmdKind,
    table: &str,
    table_id: TableId,
    args: &[OsString],
) -> Result<VectorCmd> {
    use CmdKind::{Create as C, Hybrid as H, Multivec as M, Search as S};
    if matches!(kind, C) {
        TableName::validate_str(table)?;
    }
    let unknown = || {
        invalid(match kind {
            S => "unknown search flag (expected --addr, --index, --text or --vector)",
            C => "unknown vector create flag (see `gamja table vector --help`)",
            H => {
                "unknown hybrid query flag (expected --dense-index, --sparse-index, --text, --filter, --top-k, --explain)"
            }
            M => {
                "unknown multivec query flag (expected --index, --vectors, --filter, --top-k, --explain)"
            }
        })
    };
    let mut p = Parsed::default();
    let mut c = ArgCursor::new(args);
    while let Some(flag) = c.next_flag()? {
        match (kind, flag) {
            (C, "--namespace") => {
                let ns = c.next_string("--namespace requires a valid IAM namespace")?;
                contracts::authz::validate_namespace(&ns)?;
                p.namespace = Some(ns);
            }
            (C, "--pk") => {
                p.pk = Some(c.next_parsed(
                    "--pk requires <attr[:string|number|binary]>",
                    parse_key_attr,
                )?)
            }
            (C, "--sk") => {
                p.sk = Some(c.next_parsed(
                    "--sk requires <attr[:string|number|binary]>",
                    parse_key_attr,
                )?)
            }
            (C, "--partitions") => {
                p.partitions = Some(c.next_num("--partitions requires a positive integer")?)
            }
            (C, "--dense") => p.dense.push(c.next_parsed(
                "--dense requires <name:attr:dim[:metric][:quant][:nlist]>",
                parse_dense_spec,
            )?),
            (C, "--sparse") => p.sparse.push(c.next_parsed(
                "--sparse requires <name:attr[:bm25[:unicode|pretokenized][:k1_millis:b_millis]|:dot[:unicode|pretokenized]]>",
                parse_sparse_spec,
            )?),
            (C, "--payload") => p.payload.push(c.next_parsed(
                "--payload requires <name:attr:keyword|numeric|bool|tagset>",
                parse_payload_spec,
            )?),
            (C, "--multivec") => p.multivec.push(c.next_parsed(
                "--multivec requires <name:attr:dim[:metric][:comp]>",
                parse_multivec_spec,
            )?),
            (C, "--dry-run") => p.dry_run = true,
            (H, "--dense-index") => p.dense_index = Some(c.next_string(MISSING)?),
            (H, "--dense-vector") => p.dense_vector = Some(c.next_parsed(MISSING, parse_f32_vec)?),
            (H, "--sparse-index") => p.sparse_index = Some(c.next_string(MISSING)?),
            (H, "--sparse-vector") => {
                p.sparse_vector = Some(c.next_parsed(MISSING, parse_sparse_vec)?)
            }
            (S | M | H, "--addr") => p.addr = Some(c.next_string(MISSING)?),
            (S, "--vector") => p.dense_vector = Some(c.next_parsed(MISSING, parse_f32_vec)?),
            (S, "--filter") => p.filter = Some(c.next_string(MISSING)?),
            (S | M | H, "--text" | "--text-query") => p.text_query = Some(c.next_string(MISSING)?),
            (H, "--fusion") => {
                let raw = c.next_str(MISSING)?;
                p.fusion_is_rrf = Some(if raw.eq_ignore_ascii_case("rrf") {
                    Ok(true)
                } else if raw.eq_ignore_ascii_case("linear")
                    || raw.eq_ignore_ascii_case("weighted_linear")
                {
                    Ok(false)
                } else {
                    Err(())
                });
            }
            (H, "--rrf-k") => p.rrf_k = Some(c.next_num(MISSING)?),
            (H, "--dense-weight") => p.dense_weight = Some(c.next_num(MISSING)?),
            (H, "--sparse-weight") => p.sparse_weight = Some(c.next_num(MISSING)?),
            (H | S, "--nprobe") => p.nprobe = Some(c.next_num(MISSING)?),
            (H, "--ef-search") => p.ef_search = Some(c.next_num(MISSING)?),
            (M | S, "--index") => p.index_name = Some(c.next_string(MISSING)?),
            (M, "--vectors") => {
                p.query_vectors = Some(c.next_parsed(MISSING, parse_multivec_matrix)?)
            }
            (H | M, "--filter") => {
                p.payload_filter = Some(c.next_parsed(MISSING, parse_filter_json)?)
            }
            (H | M | S, "--top-k") => p.top_k = Some(c.next_num(MISSING)?),
            (H | M | S, "--consistent-read") => p.consistent_read = true,
            (H | M | S, "--no-item") => p.no_item = true,
            (H | M, "--explain") => p.explain = true,
            _ => return Err(unknown()),
        }
    }

    let (top_k, include_item) = (p.top_k.unwrap_or(10), !p.no_item);
    let via_edge = p.addr.is_some();
    let public = |op, mut body: serde_json::Value| {
        let addr = p
            .addr
            .or_else(|| std::env::var("GAMJA_ENDPOINT").ok())
            .ok_or_else(|| invalid("public vector search requires --addr <url>"))?;
        TableName::validate_str(table)?;
        let fields = body
            .as_object_mut()
            .ok_or_else(|| invalid("invalid search request"))?;
        fields.remove("table_id");
        fields.retain(|_, value| !value.is_null());
        body["TableName"] = table.into();
        Ok(VectorCmd::Public(addr, op, body))
    };
    if let Some(text) = &p.text_query {
        validate_query_text(text)?;
    }
    match kind {
        S => {
            let index = p
                .index_name
                .ok_or_else(|| invalid("search requires --index"))?;
            if p.dense_vector.is_some() == p.text_query.is_some() {
                return Err(invalid("search requires exactly one of --vector or --text"));
            }
            public(
                "QueryVectors",
                serde_json::json!({"IndexName":index,"TextQuery":p.text_query,"Vector":p.dense_vector,
                "TopK":top_k,"ConsistentRead":p.consistent_read,"IncludeItem":include_item,"Nprobe":p.nprobe,"FilterExpression":p.filter}),
            )
        }
        C => {
            let ns = p
                .namespace
                .ok_or_else(|| invalid("vector create requires --namespace <ns>"))?;
            // Id-less (#889): the controller's table catalog assigns the `TableId`.
            let req = CreateTableRequest {
                spec: TableSpec {
                    name: table.to_owned(),
                    ownership: TableOwnership::user(ns),
                    key_schema: KeySchema {
                        partition_key: p.pk.unwrap_or_else(|| KeyAttribute {
                            name: "pk".to_owned(),
                            kind: AttributeType::String,
                        }),
                        sort_key: p.sk,
                    },
                    lsis: Vec::new(),
                    gsis: Vec::new(),
                    vector_indexes: p.dense,
                    sparse_indexes: p.sparse,
                    payload_indexes: p.payload,
                    multi_vector_indexes: p.multivec,
                    ttl: None,
                    throughput: ProvisionedThroughput::default(),
                    created_at_ms: model::time::now_ms().max(1),
                    incarnation: 0,
                    stream_specification: None,
                },
                initial_partitions: p.partitions.unwrap_or(1),
            };
            req.validate()?;
            Ok(VectorCmd::Create(req, p.dry_run))
        }
        H => {
            let fusion = match (
                p.fusion_is_rrf.unwrap_or(Ok(true)),
                p.rrf_k,
                p.dense_weight,
                p.sparse_weight,
            ) {
                (Ok(true), k, None, None) => FusionStrategy::Rrf { k: k.unwrap_or(60) },
                (Ok(true), _, _, _) => {
                    return Err(invalid(
                        "--dense-weight and --sparse-weight apply only to --fusion linear",
                    ));
                }
                (Ok(false), None, dense_weight, sparse_weight) => FusionStrategy::WeightedLinear {
                    dense_weight: dense_weight.unwrap_or(0.7),
                    sparse_weight: sparse_weight.unwrap_or(0.3),
                },
                (Ok(false), Some(_), _, _) => {
                    return Err(invalid("--rrf-k applies only to --fusion rrf"));
                }
                (Err(()), _, _, _) => {
                    return Err(invalid(
                        "invalid --fusion strategy (expected rrf or linear)",
                    ));
                }
            };
            let req = HybridQueryReq {
                table_id,
                dense_index: p.dense_index,
                dense_vector: p.dense_vector,
                sparse_index: p.sparse_index,
                sparse_vector: p.sparse_vector,
                text_query: p.text_query,
                fusion,
                payload_filter: p.payload_filter,
                top_k,
                nprobe: p.nprobe,
                ef_search: p.ef_search,
                consistent_read: p.consistent_read,
                include_item,
                explain: p.explain,
            };
            if via_edge
                || (req.text_query.is_some()
                    && req.dense_index.is_some()
                    && req.dense_vector.is_none())
            {
                return public(
                    "HybridSearch",
                    serde_json::to_value(req).map_err(Error::backend)?,
                );
            }
            req.validate()?;
            Ok(VectorCmd::Hybrid(req))
        }
        M => {
            if via_edge || p.text_query.is_some() {
                if p.query_vectors.is_some() == p.text_query.is_some() {
                    return Err(invalid("choose --vectors or --text"));
                }
                let index = p
                    .index_name
                    .ok_or_else(|| invalid("multivec query requires --index"))?;
                return public(
                    "MultiVectorSearch",
                    serde_json::json!({"IndexName":index,"TextQuery":p.text_query,"QueryVectors":p.query_vectors,
                    "PayloadFilter":p.payload_filter,"TopK":top_k,"ConsistentRead":p.consistent_read,"IncludeItem":include_item,"Explain":p.explain}),
                );
            }
            let req = MultiVectorQueryReq {
                table_id,
                index_name: p
                    .index_name
                    .ok_or_else(|| invalid("multivec query requires --index <name>"))?,
                query_vectors: p
                    .query_vectors
                    .ok_or_else(|| invalid("multivec query requires --vectors <json|v1;v2>"))?,
                payload_filter: p.payload_filter,
                top_k,
                consistent_read: p.consistent_read,
                include_item,
                explain: p.explain,
            };
            req.validate()?;
            Ok(VectorCmd::Multivec(req))
        }
    }
}

fn parse_sparse_vec(raw: &str) -> Result<Vec<(u32, f32)>> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|e| Error::invalid_input("invalid JSON sparse vector", e));
    }
    trimmed
        .split(',')
        .map(|pair| {
            let (id, w) = pair
                .trim()
                .split_once(':')
                .ok_or_else(|| invalid("sparse vector pair must be id:weight"))?;
            Ok((
                id.trim()
                    .parse()
                    .map_err(|e| Error::invalid_input("invalid sparse term id", e))?,
                w.trim()
                    .parse()
                    .map_err(|e| Error::invalid_input("invalid sparse weight", e))?,
            ))
        })
        .collect()
}

fn parse_multivec_matrix(raw: &str) -> Result<Vec<Vec<f32>>> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let rows: Vec<Vec<serde_json::Value>> = serde_json::from_str(trimmed)
            .map_err(|e| Error::invalid_input("invalid JSON multi-vector matrix", e))?;
        return rows.iter().map(|r| parse_f32_json_array(r)).collect();
    }
    trimmed.split(';').map(parse_f32_vec).collect()
}

fn parse_filter_json(raw: &str) -> Result<PayloadPredicate> {
    let pred: PayloadPredicate = serde_json::from_str(raw)
        .map_err(|e| Error::invalid_input("invalid PayloadPredicate JSON", e))?;
    pred.validate()?;
    Ok(pred)
}
