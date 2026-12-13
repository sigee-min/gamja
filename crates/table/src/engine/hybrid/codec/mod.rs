//! Binary codecs and schema/predicate adapters for sparse, payload, and multi-vector indexes.

mod multivec;
mod payload;
mod sparse;

pub use multivec::{
    FlatMultiVec, decode_mv_doc_tokens, encode_mv_doc_flat, encode_mv_doc_tokens, to_mv_compression,
};
pub use payload::{decode_payload_doc, encode_payload_doc, extract_payload_attrs};
pub(crate) use sparse::bucket_chunks;
pub use sparse::{
    ColdSparseManifest, SparseDocRecord, SparseIndexMeta, decode_sparse_bucket,
    encode_sparse_bucket,
};

use contracts::table::{
    PayloadFieldType, PayloadPredicate, PayloadValue, SparseMetric, TableSchema,
};
use model::{Error, Result};
use vector::Bm25Params;

/// Converts contracts `SparseMetric` into `vector::Bm25Params`.
pub fn to_bm25_params(metric: SparseMetric) -> Result<Bm25Params> {
    match metric {
        SparseMetric::Bm25 {
            k1_millis,
            b_millis,
        } => Bm25Params::from_millis(k1_millis, b_millis),
        SparseMetric::DotProduct => Ok(Bm25Params::default()),
    }
}

/// Validates a canonical `PayloadPredicate` against `schema.payload_indexes`.
pub fn validate_payload_predicate(pred: &PayloadPredicate, schema: &TableSchema) -> Result<()> {
    match pred {
        PayloadPredicate::Eq { attribute, value } => {
            let ftype = lookup_field_type(schema, attribute)?;
            validate_query_value(ftype, value)
        }
        PayloadPredicate::In { attribute, values } => {
            let ftype = lookup_field_type(schema, attribute)?;
            for v in values {
                validate_query_value(ftype, v)?;
            }
            Ok(())
        }
        PayloadPredicate::Range { attribute, .. }
        | PayloadPredicate::RangeBounds { attribute, .. } => require_type(
            schema,
            attribute,
            PayloadFieldType::Numeric,
            "Range predicate requires Numeric payload index",
        ),
        PayloadPredicate::BoolEq { attribute, .. } => require_type(
            schema,
            attribute,
            PayloadFieldType::Bool,
            "BoolEq predicate requires Bool payload index",
        ),
        PayloadPredicate::TagContainsAny { attribute, .. } => require_type(
            schema,
            attribute,
            PayloadFieldType::TagSet,
            "TagContainsAny predicate requires TagSet payload index",
        ),
        PayloadPredicate::TagContainsAll { attribute, .. } => require_type(
            schema,
            attribute,
            PayloadFieldType::TagSet,
            "TagContainsAll predicate requires TagSet payload index",
        ),
        PayloadPredicate::And(children) | PayloadPredicate::Or(children) => {
            for child in children {
                validate_payload_predicate(child, schema)?;
            }
            Ok(())
        }
    }
}

fn require_type(
    schema: &TableSchema,
    attr: &str,
    expected: PayloadFieldType,
    msg: &'static str,
) -> Result<()> {
    if lookup_field_type(schema, attr)? != expected {
        return Err(Error::InvalidArgument(msg.into()));
    }
    Ok(())
}

fn lookup_field_type(schema: &TableSchema, attribute: &str) -> Result<PayloadFieldType> {
    schema
        .payload_indexes
        .iter()
        .find(|p| p.attribute == attribute)
        .map(|p| p.field_type)
        .ok_or(Error::InvalidArgument(
            "payload filter references unindexed attribute".into(),
        ))
}

fn validate_query_value(ftype: PayloadFieldType, value: &PayloadValue) -> Result<()> {
    match (ftype, value) {
        (PayloadFieldType::Keyword | PayloadFieldType::TagSet, PayloadValue::Keyword(_))
        | (PayloadFieldType::Numeric, PayloadValue::Int(_))
        | (PayloadFieldType::Bool, PayloadValue::Bool(_)) => Ok(()),
        (PayloadFieldType::Numeric, PayloadValue::Float(f)) => {
            if !f.is_finite() {
                return Err(Error::InvalidArgument(
                    "payload float value must be finite".into(),
                ));
            }
            Ok(())
        }
        _ => Err(Error::InvalidArgument(
            "payload predicate value type does not match PayloadIndexSpec".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::slab::{Codec, ContentId, ExtentPtr, SlabId};
    use std::collections::BTreeMap;

    #[test]
    fn cold_sparse_manifest_binary_roundtrip_and_hardcut_rejections() -> Result<()> {
        let mut buckets = BTreeMap::new();
        buckets.insert(
            3,
            vec![ExtentPtr {
                content_id: ContentId::from_bytes(b"cold-sparse-sample"),
                slab_id: SlabId(4),
                byte_offset: 0,
                stored_len: 128,
                raw_len: 256,
                codec: Codec::Zstd,
                delta_base: None,
            }],
        );
        let manifest = ColdSparseManifest {
            manifest_epoch: 1,
            buckets,
        };
        model::binary::assert_sealed_codec_contract(
            &manifest,
            model::binary::Magic::TableColdSparse,
            ColdSparseManifest::encode,
            ColdSparseManifest::decode,
        );

        let legacy_json = serde_json::to_vec(&manifest).unwrap();
        assert!(matches!(
            ColdSparseManifest::decode(&legacy_json),
            Err(Error::Corruption(_))
        ));
        let legacy_v1 = model::binary::seal_blake3_frame(b"GJSCS1", &legacy_json);
        assert!(matches!(
            ColdSparseManifest::decode(&legacy_v1),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }
}
