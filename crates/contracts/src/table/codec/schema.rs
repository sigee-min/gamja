//! Bidirectional binary wire codecs for `AttributeValue`, `Item`, `TableKey`,
//! `TableSchema`, `TableSpec`, `PartitionDirectorySnapshot`, and `EnsurePlatformTables`.

use super::{
    Reader, Writer,
    batch::WireSink,
    frame::{WireCodec, wire_enum, wire_field, wire_struct, wire_tag_enum},
};
use crate::table::{
    item::{
        AttributeValue, Item, KeyScalar, MAX_ATTRIBUTE_DEPTH, MAX_COLLECTION_LEN,
        MAX_INDEX_POSITION_BYTES, MAX_MULTI_VECTOR_DIM, MAX_MULTI_VECTOR_TOKENS, MAX_SPARSE_TERMS,
        TableKey, validate_item_with_limit, validate_multi_vector, validate_sparse_vector,
    },
    partition::{PartitionDirectorySnapshot, PartitionRange},
    schema::{
        AttributeType, DistanceMetric, EnsurePlatformTableSpec, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, EnsuredPlatformTable, GlobalSecondaryIndex, KeyAttribute,
        KeySchema, LocalSecondaryIndex, MAX_BOUNDARY_BYTES, MAX_ENSURE_PLATFORM_TABLES,
        MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE, MAX_MULTIVEC_IDX, MAX_PARTITIONS_PER_TABLE,
        MAX_PAYLOAD_IDX, MAX_PROJECTION_ATTRS, MAX_SPARSE_IDX, MAX_VECTOR_DIMENSION,
        MAX_VECTOR_IDX, MultiVectorIndexSpec, PayloadFieldType, PayloadIndexSpec, PlatformService,
        Projection, ProvisionedThroughput, QuantizationKind, SparseIndexSpec, SparseMetric,
        SparseTokenizerMode, StreamSpecification, StreamViewType, TableId, TableOwnership,
        TableSchema, TableSchemaUpdate, TableSpec, TtlSpec, VectorIndexSpec,
    },
};
use model::{Error, Result};
use std::collections::BTreeMap;

impl<B: WireSink> Writer<'_, B> {
    pub(crate) fn write_map_entries(
        &mut self,
        map: &BTreeMap<String, AttributeValue>,
        depth: usize,
    ) -> Result<()> {
        self.u32(u32::try_from(map.len()).map_err(|_| Error::InvalidArgument("map len".into()))?);
        for (k, v) in map {
            self.str(k)?;
            self.write_attr(v, depth + 1)?;
        }
        Ok(())
    }

    pub(crate) fn write_attr(&mut self, val: &AttributeValue, depth: usize) -> Result<()> {
        if depth >= MAX_ATTRIBUTE_DEPTH {
            return Err(Error::InvalidArgument(
                "attribute nesting exceeds 32".into(),
            ));
        }
        match val {
            AttributeValue::S(s) => {
                self.u8(0);
                self.str(s)?;
            }
            AttributeValue::N(n) => {
                self.u8(1);
                self.str(n)?;
            }
            AttributeValue::B(b) => {
                self.u8(2);
                self.bytes(b)?;
            }
            AttributeValue::Bool(b) => {
                self.u8(3);
                self.bool(*b);
            }
            AttributeValue::Null => self.u8(4),
            AttributeValue::L(items) => {
                self.u8(5);
                self.vec(items, |w, e| w.write_attr(e, depth + 1))?;
            }
            AttributeValue::M(map) => {
                self.u8(6);
                self.write_map_entries(map, depth)?;
            }
            AttributeValue::Ss(set) => {
                self.u8(7);
                self.vec(set, |w, s| w.str(s))?;
            }
            AttributeValue::Ns(set) => {
                self.u8(8);
                self.vec(set, |w, s| w.str(s))?;
            }
            AttributeValue::Bs(set) => {
                self.u8(9);
                self.vec(set, |w, b| w.bytes(b))?;
            }
            AttributeValue::V(vec) => {
                self.u8(10);
                self.vec(vec, |w, &f| w.f32(f))?;
            }
            AttributeValue::SparseVector(terms) => {
                self.u8(11);
                self.vec(terms, |w, t| t.wire_encode(w))?;
            }
            AttributeValue::MultiVector(tokens) => {
                self.u8(12);
                self.vec(tokens, |w, tok| w.vec(tok, |w, &f| w.f32(f)))?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_item(&mut self, item: &Item) -> Result<()> {
        validate_item_with_limit(item, self.max_item_bytes)?;
        self.len_u32(item.len(), "table item attributes")?;
        for (k, v) in item {
            self.str(k)?;
            self.write_attr(v, 0)?;
        }
        Ok(())
    }
}

impl Reader<'_> {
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
                let terms = self.vec(MAX_SPARSE_TERMS, <(u32, f32)>::wire_decode)?;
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
            pk: KeyScalar::wire_decode(self)?,
            sk: self.opt(|r| r.read_scalar_value(MAX_INDEX_POSITION_BYTES))?,
        };
        key.validate_query_cursor()?;
        Ok(key)
    }
}

impl WireCodec for AttributeValue {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.write_attr(self, 0)
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        r.read_attr(0)
    }
}

impl WireCodec for KeyScalar {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        match self {
            Self::String(v) => {
                w.u8(0);
                w.str(v)
            }
            Self::Number(v) => {
                w.u8(1);
                w.str(v)
            }
            Self::Binary(v) => {
                w.u8(2);
                w.bytes(v)
            }
        }
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let scalar = r.read_scalar_value(MAX_BOUNDARY_BYTES)?;
        scalar.validate()?;
        Ok(scalar)
    }
}

wire_struct!(TableKey [decode_validate] { pk, sk });

wire_tag_enum!(AttributeType, "unknown attribute type tag" {
    0 => String, 1 => Number, 2 => Binary,
});
wire_tag_enum!(DistanceMetric, "unknown distance metric tag" {
    0 => Cosine, 1 => Dot, 2 => L2,
});
wire_tag_enum!(QuantizationKind, "unknown quantization tag" {
    0 => Float32, 1 => Float16, 2 => Int8Scalar, 3 => RaBitQ4,
});
wire_tag_enum!(SparseTokenizerMode, "unknown sparse tokenizer mode tag" {
    0 => UnicodeWordCjk2Gram, 1 => PreTokenizedSparse,
});
wire_tag_enum!(PayloadFieldType, "unknown payload field type tag" {
    0 => Keyword, 1 => Numeric, 2 => Bool, 3 => TagSet,
});
wire_tag_enum!(StreamViewType, "unknown stream view type" {
    0 => KeysOnly, 1 => NewImage, 2 => OldImage, 3 => NewAndOldImages,
});

impl WireCodec for PlatformService {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        w.u8(self.to_tag());
        Ok(())
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        Self::from_tag(r.u8()?)
    }
}

wire_enum!(Projection, "unknown projection tag" {
    0 => All,
    1 => KeysOnly,
    2 => Include(attrs: vec_str(MAX_PROJECTION_ATTRS, 255)),
});
impl WireCodec for TableOwnership {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        match self {
            Self::User { namespace } => {
                crate::authz::validate_namespace(namespace)?;
                w.u8(0);
                w.str(namespace)
            }
            Self::PlatformManaged { service } => {
                w.u8(1);
                service.wire_encode(w)
            }
        }
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        match r.u8()? {
            0 => {
                let namespace = r.str(63)?;
                crate::authz::validate_namespace(&namespace)?;
                Ok(Self::User { namespace })
            }
            1 => Ok(Self::PlatformManaged {
                service: PlatformService::wire_decode(r)?,
            }),
            _ => Err(Error::corruption("unknown table ownership tag")),
        }
    }
}
wire_enum!(SparseMetric, "unknown sparse metric tag" {
    0 => Bm25 { k1_millis, b_millis },
    1 => DotProduct,
});

wire_struct!(KeyAttribute {
    name: str(255),
    kind
});
wire_struct!(KeySchema {
    partition_key,
    sort_key
});
wire_struct!(LocalSecondaryIndex {
    name: str(255),
    sort_key,
    projection
});
wire_struct!(GlobalSecondaryIndex {
    name: str(255),
    key_schema,
    projection
});
wire_struct!(VectorIndexSpec {
    name: str(255),
    vector_attr: str(255),
    dimension,
    metric,
    quantization,
    nlist
});
wire_struct!(SparseIndexSpec {
    name: str(255),
    attribute: str(255),
    metric,
    tokenizer
});
wire_struct!(PayloadIndexSpec {
    name: str(255),
    attribute: str(255),
    field_type
});
wire_struct!(MultiVectorIndexSpec {
    name: str(255),
    attribute: str(255),
    dimensions,
    metric,
    compression
});
wire_struct!(TtlSpec {
    attr_name: str(255),
    enabled
});
wire_struct!(ProvisionedThroughput {
    read_capacity_units,
    write_capacity_units
});
wire_struct!(StreamSpecification {
    enabled,
    view_type,
    label_ms
});

/// Shared 13-field layout between [`TableSpec`] and [`TableSchema`] (`name..=incarnation`).
macro_rules! for_each_schema_body_field {
    ($cb:ident!($($ctx:tt)*)) => {
        $cb!($($ctx)*;
            name: str(255),
            ownership,
            key_schema,
            lsis: vec(MAX_LSIS_PER_TABLE),
            gsis: vec(MAX_GSIS_PER_TABLE),
            vector_indexes: vec(MAX_VECTOR_IDX),
            sparse_indexes: vec(MAX_SPARSE_IDX),
            payload_indexes: vec(MAX_PAYLOAD_IDX),
            multi_vector_indexes: vec(MAX_MULTIVEC_IDX),
            ttl,
            throughput,
            created_at_ms,
            incarnation,
        )
    };
}

macro_rules! encode_body_fields {
    ($w:ident, $s:ident; $( $field:ident $( : $kind:ident $( ( $($arg:expr),+ ) )? )? ),+ $(,)?) => {{
        $( wire_field!(@enc $w, &$s.$field; $( $kind $( ( $($arg),+ ) )? )?); )+
    }};
}

macro_rules! decode_spec_body {
    ($r:ident; $( $field:ident $( : $kind:ident $( ( $($arg:expr),+ ) )? )? ),+ $(,)?) => {
        TableSpec {
            $( $field: wire_field!(@dec $r; $( $kind $( ( $($arg),+ ) )? )?), )+
            stream_specification: None,
        }
    };
}

impl WireCodec for TableSpec {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        for_each_schema_body_field!(encode_body_fields!(w, self));
        self.stream_specification.wire_encode(w)
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut spec = for_each_schema_body_field!(decode_spec_body!(r));
        spec.stream_specification = Option::<StreamSpecification>::wire_decode(r)?;
        Ok(spec)
    }
}

impl WireCodec for TableSchema {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        self.id.wire_encode(w)?;
        for_each_schema_body_field!(encode_body_fields!(w, self));
        self.schema_version.wire_encode(w)?;
        self.stream_specification.wire_encode(w)
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        let id = TableId::wire_decode(r)?;
        let mut schema = for_each_schema_body_field!(decode_spec_body!(r)).into_schema(id);
        schema.schema_version = u64::wire_decode(r)?;
        schema.stream_specification = Option::<StreamSpecification>::wire_decode(r)?;
        Ok(schema)
    }
}

impl WireCodec for TableSchemaUpdate {
    fn wire_encode<B: WireSink>(&self, w: &mut Writer<'_, B>) -> Result<()> {
        match self {
            Self::SetStreamSpecification(spec) => {
                spec.validate()?;
                w.u8(0);
                w.opt(Some(spec), |w, s| s.wire_encode(w))
            }
        }
    }
    fn wire_decode(r: &mut Reader<'_>) -> Result<Self> {
        match r.u8()? {
            0 => {
                let spec = Option::<StreamSpecification>::wire_decode(r)?
                    .ok_or_else(|| Error::corruption("missing stream specification"))?;
                spec.validate()?;
                Ok(Self::SetStreamSpecification(spec))
            }
            _ => Err(Error::corruption("unknown table schema update")),
        }
    }
}

wire_struct!(PartitionRange {
    id,
    table_id,
    start_key: bytes(MAX_BOUNDARY_BYTES),
    end_key: opt_bytes(MAX_BOUNDARY_BYTES),
    group_id,
    epoch,
});
wire_struct!(PartitionDirectorySnapshot {
    table_id,
    epoch,
    partitions: vec(MAX_PARTITIONS_PER_TABLE),
});
wire_struct!(EnsurePlatformTableSpec {
    name: str(255),
    service,
    key_schema,
    lsis: vec(MAX_LSIS_PER_TABLE),
    gsis: vec(MAX_GSIS_PER_TABLE),
    ttl,
});
wire_struct!(EnsurePlatformTablesRequest [validate] {
    tables: vec(MAX_ENSURE_PLATFORM_TABLES),
});
wire_struct!(EnsuredPlatformTable {
    table_id,
    name: str(255),
    service,
    created
});
wire_struct!(EnsurePlatformTablesReply [validate] {
    tables: vec(MAX_ENSURE_PLATFORM_TABLES),
});
