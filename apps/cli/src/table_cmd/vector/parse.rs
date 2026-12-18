//! Argument parsers for `gamja table vector {create,hybrid,multivec}`.

use super::specs::{
    parse_dense_spec, parse_key_attr, parse_multivec_spec, parse_payload_spec, parse_sparse_spec,
};
use crate::ArgCursor;
use contracts::{
    table::{
        AttributeType, FusionStrategy, HybridQueryReq, KeyAttribute, KeySchema,
        MultiVectorQueryReq, PayloadPredicate, ProvisionedThroughput, TableId, TableName,
        TableSpec,
    },
    validation::{parse_f32_json_array, parse_f32_vec},
};
use model::{Error, Result};
use std::ffi::OsString;
use transport::CreateTableRequest;

pub(in crate::table_cmd) fn build_create_table_request(
    table: &str,
    args: &[OsString],
) -> Result<(CreateTableRequest, bool)> {
    TableName::validate_str(table)?;
    let mut namespace: Option<String> = None;
    let mut pk = KeyAttribute {
        name: "pk".to_owned(),
        kind: AttributeType::String,
    };
    let mut sk: Option<KeyAttribute> = None;
    let mut initial_partitions: usize = 1;
    let mut vector_indexes = Vec::new();
    let mut sparse_indexes = Vec::new();
    let mut payload_indexes = Vec::new();
    let mut multi_vector_indexes = Vec::new();
    let mut dry_run = false;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--namespace" => {
                let ns = cursor.next_string("--namespace requires a valid IAM namespace")?;
                contracts::authz::validate_namespace(&ns)?;
                namespace = Some(ns);
            }
            "--pk" => {
                pk = cursor.next_parsed(
                    "--pk requires <attr[:string|number|binary]>",
                    parse_key_attr,
                )?;
            }
            "--sk" => {
                sk = Some(cursor.next_parsed(
                    "--sk requires <attr[:string|number|binary]>",
                    parse_key_attr,
                )?);
            }
            "--partitions" => {
                initial_partitions = cursor.next_num("--partitions requires a positive integer")?;
            }
            "--dense" => vector_indexes.push(cursor.next_parsed(
                "--dense requires <name:attr:dim[:metric][:quant][:nlist]>",
                parse_dense_spec,
            )?),
            "--sparse" => sparse_indexes.push(cursor.next_parsed(
                "--sparse requires <name:attr[:metric][:tokenizer]>",
                parse_sparse_spec,
            )?),
            "--payload" => payload_indexes.push(cursor.next_parsed(
                "--payload requires <name:attr:keyword|numeric|bool|tagset>",
                parse_payload_spec,
            )?),
            "--multivec" => multi_vector_indexes.push(cursor.next_parsed(
                "--multivec requires <name:attr:dim[:metric][:comp]>",
                parse_multivec_spec,
            )?),
            "--dry-run" => dry_run = true,
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown vector create flag (see `gamja table vector --help`)".into(),
                ));
            }
        }
    }

    let namespace = namespace
        .ok_or_else(|| Error::InvalidArgument("vector create requires --namespace <ns>".into()))?;
    let now_ms = model::time::now_ms().max(1);
    // Id-less (#889): the controller's table catalog assigns the `TableId`.
    let spec = TableSpec {
        name: table.to_owned(),
        ownership: contracts::table::TableOwnership::user(namespace),
        key_schema: KeySchema {
            partition_key: pk,
            sort_key: sk,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes,
        sparse_indexes,
        payload_indexes,
        multi_vector_indexes,
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: now_ms,
        incarnation: 0,
        stream_specification: None,
    };
    let req = CreateTableRequest {
        spec,
        initial_partitions,
    };
    req.validate()?;
    Ok((req, dry_run))
}

pub(in crate::table_cmd) fn build_hybrid_query_req(
    table_id: TableId,
    args: &[OsString],
) -> Result<HybridQueryReq> {
    let mut dense_index: Option<String> = None;
    let mut dense_vector: Option<Vec<f32>> = None;
    let mut sparse_index: Option<String> = None;
    let mut sparse_vector: Option<Vec<(u32, f32)>> = None;
    let mut text_query: Option<String> = None;
    let mut fusion_kind = "rrf".to_owned();
    let mut rrf_k: u32 = 60;
    let mut dense_weight: f32 = 0.7;
    let mut sparse_weight: f32 = 0.3;
    let mut payload_filter: Option<PayloadPredicate> = None;
    let mut top_k: usize = 10;
    let mut nprobe: Option<usize> = None;
    let mut ef_search: Option<usize> = None;
    let mut consistent_read = false;
    let mut include_item = true;
    let mut explain = false;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--dense-index" => {
                dense_index = Some(cursor.next_string("missing flag argument value")?);
            }
            "--dense-vector" => {
                dense_vector =
                    Some(cursor.next_parsed("missing flag argument value", parse_f32_vec)?);
            }
            "--sparse-index" => {
                sparse_index = Some(cursor.next_string("missing flag argument value")?);
            }
            "--sparse-vector" => {
                sparse_vector =
                    Some(cursor.next_parsed("missing flag argument value", parse_sparse_vec)?);
            }
            "--text" | "--text-query" => {
                text_query = Some(cursor.next_string("missing flag argument value")?);
            }
            "--fusion" => {
                fusion_kind = cursor
                    .next_str("missing flag argument value")?
                    .to_ascii_lowercase();
            }
            "--rrf-k" => rrf_k = cursor.next_num("missing flag argument value")?,
            "--dense-weight" => dense_weight = cursor.next_num("missing flag argument value")?,
            "--sparse-weight" => sparse_weight = cursor.next_num("missing flag argument value")?,
            "--filter" => {
                payload_filter =
                    Some(cursor.next_parsed("missing flag argument value", parse_filter_json)?);
            }
            "--top-k" => top_k = cursor.next_num("missing flag argument value")?,
            "--nprobe" => nprobe = Some(cursor.next_num("missing flag argument value")?),
            "--ef-search" => ef_search = Some(cursor.next_num("missing flag argument value")?),
            "--consistent-read" => consistent_read = true,
            "--no-item" => include_item = false,
            "--explain" => explain = true,
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown hybrid query flag (expected --dense-index, --sparse-index, --text, --filter, --top-k, --explain)".into(),
                ));
            }
        }
    }

    let fusion = match fusion_kind.as_str() {
        "rrf" => FusionStrategy::Rrf { k: rrf_k },
        "linear" | "weighted_linear" => FusionStrategy::WeightedLinear {
            dense_weight,
            sparse_weight,
        },
        _ => {
            return Err(Error::InvalidArgument(
                "invalid --fusion strategy (expected rrf or linear)".into(),
            ));
        }
    };

    let req = HybridQueryReq {
        table_id,
        dense_index,
        dense_vector,
        sparse_index,
        sparse_vector,
        text_query,
        fusion,
        payload_filter,
        top_k,
        nprobe,
        ef_search,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()?;
    Ok(req)
}

pub(in crate::table_cmd) fn build_multivec_query_req(
    table_id: TableId,
    args: &[OsString],
) -> Result<MultiVectorQueryReq> {
    let mut index_name: Option<String> = None;
    let mut query_vectors: Option<Vec<Vec<f32>>> = None;
    let mut payload_filter: Option<PayloadPredicate> = None;
    let mut top_k: usize = 10;
    let mut consistent_read = false;
    let mut include_item = true;
    let mut explain = false;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        match flag {
            "--index" => index_name = Some(cursor.next_string("missing flag argument value")?),
            "--vectors" => {
                query_vectors =
                    Some(cursor.next_parsed("missing flag argument value", parse_multivec_matrix)?);
            }
            "--filter" => {
                payload_filter =
                    Some(cursor.next_parsed("missing flag argument value", parse_filter_json)?);
            }
            "--top-k" => top_k = cursor.next_num("missing flag argument value")?,
            "--consistent-read" => consistent_read = true,
            "--no-item" => include_item = false,
            "--explain" => explain = true,
            _ => {
                return Err(Error::InvalidArgument(
                    "unknown multivec query flag (expected --index, --vectors, --filter, --top-k, --explain)".into(),
                ));
            }
        }
    }

    let req = MultiVectorQueryReq {
        table_id,
        index_name: index_name.ok_or(Error::InvalidArgument(
            "multivec query requires --index <name>".into(),
        ))?,
        query_vectors: query_vectors.ok_or(Error::InvalidArgument(
            "multivec query requires --vectors <json|v1;v2>".into(),
        ))?,
        payload_filter,
        top_k,
        consistent_read,
        include_item,
        explain,
    };
    req.validate()?;
    Ok(req)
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
            let (id, w) = pair.trim().split_once(':').ok_or(Error::InvalidArgument(
                "sparse vector pair must be id:weight".into(),
            ))?;
            let tid = id
                .trim()
                .parse::<u32>()
                .map_err(|e| Error::invalid_input("invalid sparse term id", e))?;
            let weight = w
                .trim()
                .parse::<f32>()
                .map_err(|e| Error::invalid_input("invalid sparse weight", e))?;
            Ok((tid, weight))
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
