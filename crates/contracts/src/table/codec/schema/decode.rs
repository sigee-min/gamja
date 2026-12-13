//! Binary wire decoders for `AttributeValue`, `Item`, `TableKey`, `TableSchema`, and `PartitionDirectorySnapshot`.

use super::super::Reader;
use crate::shared_ids::ReplicaGroupId;
use crate::table::{
    item::{
        AttributeValue, Item, KeyScalar, MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN,
        MAX_MULTI_VECTOR_DIM, MAX_MULTI_VECTOR_TOKENS, MAX_SPARSE_TERMS, TableKey,
        validate_item_with_limit, validate_multi_vector, validate_sparse_vector,
    },
    partition::{PartitionDirectorySnapshot, PartitionId, PartitionRange},
    schema::{
        AttributeType, DistanceMetric, GlobalSecondaryIndex, KeyAttribute, KeySchema,
        LocalSecondaryIndex, MAX_BOUNDARY_BYTES, MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE,
        MAX_MULTIVEC_IDX, MAX_PARTITIONS_PER_TABLE, MAX_PAYLOAD_IDX, MAX_PROJECTION_ATTRS,
        MAX_SPARSE_IDX, MAX_VECTOR_DIMENSION, MAX_VECTOR_IDX, MultiVectorIndexSpec,
        PayloadFieldType, PayloadIndexSpec, PlatformService, Projection, ProvisionedThroughput,
        QuantizationKind, SparseIndexSpec, SparseMetric, SparseTokenizerMode, StreamSpecification,
        StreamViewType, TableId, TableOwnership, TableSchema, TableSchemaUpdate, TableSpec,
        TtlSpec, VectorIndexSpec,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;

impl<'a> Reader<'a> {
    pub(crate) fn read_attr(&mut self, depth: usize) -> Result<AttributeValue> {
        if depth >= MAX_ATTRIBUTE_DEPTH {
            return Err(Error::corruption("attribute value depth exceeds 32"));
        }
        let max_bytes = self.max_item_bytes;
        match self.u8()? {
            0 => Ok(AttributeValue::S(self.str(max_bytes)?)),
            1 => Ok(AttributeValue::N(self.str(128)?)),
            2 => Ok(AttributeValue::B(self.bytes(max_bytes)?)),
            3 => Ok(AttributeValue::Bool(self.bool()?)),
            4 => Ok(AttributeValue::Null),
            5 => Ok(AttributeValue::L(
                self.vec(MAX_COLLECTION_LEN, |r| r.read_attr(depth + 1))?,
            )),
            6 => {
                let len = self.u32()? as usize;
                if len > MAX_COLLECTION_LEN || len > self.buf.len() {
                    return Err(Error::corruption("map count exceeds bound"));
                }
                let mut map = BTreeMap::new();
                for _ in 0..len {
                    let k = self.str(4096)?;
                    let v = self.read_attr(depth + 1)?;
                    if map.insert(k, v).is_some() {
                        return Err(Error::corruption("duplicate map key"));
                    }
                }
                Ok(AttributeValue::M(map))
            }
            7 => Ok(AttributeValue::Ss(
                self.vec(MAX_COLLECTION_LEN, |r| r.str(max_bytes))?,
            )),
            8 => Ok(AttributeValue::Ns(
                self.vec(MAX_COLLECTION_LEN, |r| r.str(128))?,
            )),
            9 => Ok(AttributeValue::Bs(
                self.vec(MAX_COLLECTION_LEN, |r| r.bytes(max_bytes))?,
            )),
            10 => Ok(AttributeValue::V(
                self.vec(MAX_VECTOR_DIMENSION as usize, Self::f32)?,
            )),
            11 => {
                let terms = self.vec(MAX_SPARSE_TERMS, |r| Ok((r.u32()?, r.f32()?)))?;
                validate_sparse_vector(&terms)?;
                Ok(AttributeValue::SparseVector(terms))
            }
            12 => {
                let tokens = self.vec(MAX_MULTI_VECTOR_TOKENS, |r| {
                    r.vec(MAX_MULTI_VECTOR_DIM, Self::f32)
                })?;
                validate_multi_vector(&tokens)?;
                Ok(AttributeValue::MultiVector(tokens))
            }
            _ => Err(Error::corruption("unknown attribute value tag")),
        }
    }

    pub(crate) fn read_item(&mut self) -> Result<Item> {
        let len = self.u32()? as usize;
        if len > MAX_COLLECTION_LEN || len > self.buf.len() {
            return Err(Error::corruption("item attribute count exceeds bound"));
        }
        let mut item = BTreeMap::new();
        for _ in 0..len {
            let k = self.str(4096)?;
            let v = self.read_attr(0)?;
            if item.insert(k, v).is_some() {
                return Err(Error::corruption("duplicate attribute in item"));
            }
        }
        validate_item_with_limit(&item, self.max_item_bytes)?;
        Ok(item)
    }

    pub(crate) fn read_scalar(&mut self) -> Result<KeyScalar> {
        let scalar = self.read_scalar_value(MAX_BOUNDARY_BYTES)?;
        scalar.validate()?;
        Ok(scalar)
    }

    fn read_scalar_value(&mut self, binary_limit: usize) -> Result<KeyScalar> {
        Ok(match self.u8()? {
            0 => KeyScalar::String(self.str(MAX_BOUNDARY_BYTES)?),
            1 => KeyScalar::Number(self.str(128)?),
            2 => KeyScalar::Binary(self.bytes(binary_limit)?),
            _ => return Err(Error::corruption("unknown key scalar tag")),
        })
    }

    pub(crate) fn read_query_cursor(&mut self) -> Result<TableKey> {
        let key = TableKey {
            pk: self.read_scalar()?,
            sk: self.opt(|r| r.read_scalar_value(crate::table::item::MAX_INDEX_POSITION_BYTES))?,
        };
        key.validate_query_cursor()?;
        Ok(key)
    }

    pub(crate) fn read_key(&mut self) -> Result<TableKey> {
        let pk = self.read_scalar()?;
        let sk = self.opt(Self::read_scalar)?;
        let key = TableKey { pk, sk };
        key.validate()?;
        Ok(key)
    }

    fn read_key_attr(&mut self) -> Result<KeyAttribute> {
        let name = self.str(255)?;
        let kind = match self.u8()? {
            0 => AttributeType::String,
            1 => AttributeType::Number,
            2 => AttributeType::Binary,
            _ => return Err(Error::corruption("unknown attribute type tag")),
        };
        Ok(KeyAttribute { name, kind })
    }

    pub(crate) fn read_key_schema(&mut self) -> Result<KeySchema> {
        Ok(KeySchema {
            partition_key: self.read_key_attr()?,
            sort_key: self.opt(Self::read_key_attr)?,
        })
    }

    fn read_projection(&mut self) -> Result<Projection> {
        match self.u8()? {
            0 => Ok(Projection::All),
            1 => Ok(Projection::KeysOnly),
            2 => Ok(Projection::Include(
                self.vec(MAX_PROJECTION_ATTRS, |r| r.str(255))?,
            )),
            _ => Err(Error::corruption("unknown projection tag")),
        }
    }

    fn read_distance_metric(&mut self) -> Result<DistanceMetric> {
        match self.u8()? {
            0 => Ok(DistanceMetric::Cosine),
            1 => Ok(DistanceMetric::Dot),
            2 => Ok(DistanceMetric::L2),
            _ => Err(Error::corruption("unknown distance metric tag")),
        }
    }

    fn read_quantization(&mut self) -> Result<QuantizationKind> {
        match self.u8()? {
            0 => Ok(QuantizationKind::Float32),
            1 => Ok(QuantizationKind::Float16),
            2 => Ok(QuantizationKind::Int8Scalar),
            3 => Ok(QuantizationKind::RaBitQ4),
            _ => Err(Error::corruption("unknown quantization tag")),
        }
    }

    pub(crate) fn read_lsis(&mut self) -> Result<Vec<LocalSecondaryIndex>> {
        self.vec(MAX_LSIS_PER_TABLE, |r| {
            Ok(LocalSecondaryIndex {
                name: r.str(255)?,
                sort_key: r.read_key_attr()?,
                projection: r.read_projection()?,
            })
        })
    }

    pub(crate) fn read_gsis(&mut self) -> Result<Vec<GlobalSecondaryIndex>> {
        self.vec(MAX_GSIS_PER_TABLE, |r| {
            Ok(GlobalSecondaryIndex {
                name: r.str(255)?,
                key_schema: r.read_key_schema()?,
                projection: r.read_projection()?,
            })
        })
    }

    pub(crate) fn read_opt_ttl(&mut self) -> Result<Option<TtlSpec>> {
        self.opt(|r| {
            Ok(TtlSpec {
                attr_name: r.str(255)?,
                enabled: r.bool()?,
            })
        })
    }

    /// Decodes a legacy v1 `TableSchema` payload (pre-`incarnation`, defaulting `incarnation` to `0`).
    pub(crate) fn read_schema_v1(&mut self) -> Result<TableSchema> {
        self.read_schema_versioned(false)
    }

    /// Decodes a version 2 `TableSchema` payload including the trailing `incarnation: u64`.
    pub(crate) fn read_schema_v2(&mut self) -> Result<TableSchema> {
        self.read_schema_versioned(true)
    }

    pub(crate) fn read_table_schema_update(&mut self) -> Result<TableSchemaUpdate> {
        match self.u8()? {
            0 => {
                let spec = self
                    .read_stream_specification()?
                    .ok_or_else(|| Error::corruption("missing stream specification"))?;
                spec.validate()?;
                Ok(TableSchemaUpdate::SetStreamSpecification(spec))
            }
            _ => Err(Error::corruption("unknown table schema update")),
        }
    }

    fn read_stream_specification(&mut self) -> Result<Option<StreamSpecification>> {
        self.opt(|r| {
            Ok(StreamSpecification {
                enabled: r.bool()?,
                view_type: r.opt(|r| match r.u8()? {
                    0 => Ok(StreamViewType::KeysOnly),
                    1 => Ok(StreamViewType::NewImage),
                    2 => Ok(StreamViewType::OldImage),
                    3 => Ok(StreamViewType::NewAndOldImages),
                    _ => Err(Error::corruption("unknown stream view type")),
                })?,
                label_ms: r.u64()?,
            })
        })
    }

    pub(crate) fn read_schema_v3(&mut self) -> Result<TableSchema> {
        let mut schema = self.read_schema_v2()?;
        schema.schema_version = self.u64()?;
        schema.stream_specification = self.read_stream_specification()?;
        Ok(schema)
    }

    fn read_schema_versioned(&mut self, with_incarnation: bool) -> Result<TableSchema> {
        let id = TableId(self.u64()?);
        Ok(self.read_spec_fields(with_incarnation)?.into_schema(id))
    }

    /// Decodes an id-less [`TableSpec`] (every schema field including `incarnation`, no id).
    pub(crate) fn read_table_spec(&mut self) -> Result<TableSpec> {
        self.read_spec_fields(true)
    }

    pub(crate) fn read_table_spec_v3(&mut self) -> Result<TableSpec> {
        let mut spec = self.read_table_spec()?;
        spec.stream_specification = self.read_stream_specification()?;
        Ok(spec)
    }

    fn read_spec_fields(&mut self, with_incarnation: bool) -> Result<TableSpec> {
        let name = self.str(255)?;
        let ownership = match self.u8()? {
            0 => TableOwnership::User,
            1 => TableOwnership::PlatformManaged {
                service: PlatformService::from_tag(self.u8()?)?,
            },
            _ => return Err(Error::corruption("unknown table ownership tag")),
        };
        Ok(TableSpec {
            name,
            ownership,
            key_schema: self.read_key_schema()?,
            lsis: self.read_lsis()?,
            gsis: self.read_gsis()?,
            vector_indexes: self.vec(MAX_VECTOR_IDX, |r| {
                let (name, vector_attr, dimension) = (r.str(255)?, r.str(255)?, r.u16()?);
                let metric = r.read_distance_metric()?;
                let quantization = r.read_quantization()?;
                Ok(VectorIndexSpec {
                    name,
                    vector_attr,
                    dimension,
                    metric,
                    quantization,
                    nlist: r.u16()?,
                })
            })?,
            sparse_indexes: self.vec(MAX_SPARSE_IDX, |r| {
                let (name, attribute) = (r.str(255)?, r.str(255)?);
                let metric = match r.u8()? {
                    0 => SparseMetric::Bm25 {
                        k1_millis: r.u16()?,
                        b_millis: r.u16()?,
                    },
                    1 => SparseMetric::DotProduct,
                    _ => return Err(Error::corruption("unknown sparse metric tag")),
                };
                let tokenizer = match r.u8()? {
                    0 => SparseTokenizerMode::UnicodeWordCjk2Gram,
                    1 => SparseTokenizerMode::PreTokenizedSparse,
                    _ => return Err(Error::corruption("unknown sparse tokenizer mode tag")),
                };
                Ok(SparseIndexSpec {
                    name,
                    attribute,
                    metric,
                    tokenizer,
                })
            })?,
            payload_indexes: self.vec(MAX_PAYLOAD_IDX, |r| {
                let (name, attribute) = (r.str(255)?, r.str(255)?);
                let field_type = match r.u8()? {
                    0 => PayloadFieldType::Keyword,
                    1 => PayloadFieldType::Numeric,
                    2 => PayloadFieldType::Bool,
                    3 => PayloadFieldType::TagSet,
                    _ => return Err(Error::corruption("unknown payload field type tag")),
                };
                Ok(PayloadIndexSpec {
                    name,
                    attribute,
                    field_type,
                })
            })?,
            multi_vector_indexes: self.vec(MAX_MULTIVEC_IDX, |r| {
                Ok(MultiVectorIndexSpec {
                    name: r.str(255)?,
                    attribute: r.str(255)?,
                    dimensions: r.u16()?,
                    metric: r.read_distance_metric()?,
                    compression: r.read_quantization()?,
                })
            })?,
            ttl: self.opt(|r| {
                Ok(TtlSpec {
                    attr_name: r.str(255)?,
                    enabled: r.bool()?,
                })
            })?,
            throughput: ProvisionedThroughput {
                read_capacity_units: self.u64()?,
                write_capacity_units: self.u64()?,
            },
            created_at_ms: self.u64()?,
            incarnation: if with_incarnation { self.u64()? } else { 0 },
            stream_specification: None,
        })
    }

    pub(crate) fn read_partition(&mut self) -> Result<PartitionRange> {
        Ok(PartitionRange {
            id: PartitionId(self.u64()?),
            table_id: TableId(self.u64()?),
            start_key: self.bytes(MAX_BOUNDARY_BYTES)?,
            end_key: self.opt(|r| r.bytes(MAX_BOUNDARY_BYTES))?,
            group_id: ReplicaGroupId(self.take()?),
            epoch: self.u64()?,
        })
    }

    pub(crate) fn read_directory(&mut self) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id: TableId(self.u64()?),
            epoch: self.u64()?,
            partitions: self.vec(MAX_PARTITIONS_PER_TABLE, Self::read_partition)?,
        })
    }
}
