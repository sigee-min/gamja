//! Domain schema, secondary/vector index definitions, and partition directory routing.

mod identifiers;
mod indexes;
mod keys;
mod platform;
mod stream;
mod table_def;
mod table_spec;

pub use super::partition::{PartitionDirectorySnapshot, PartitionId, PartitionRange};
pub use identifiers::{
    MAX_BOUNDARY_BYTES, MAX_GSIS_PER_TABLE, MAX_LSIS_PER_TABLE, MAX_MULTI_VECTOR_DIMENSION,
    MAX_MULTIVEC_IDX, MAX_PARTITIONS_PER_TABLE, MAX_PAYLOAD_IDX, MAX_PROJECTION_ATTRS,
    MAX_SCHEMA_ATTR_NAME_BYTES, MAX_SPARSE_IDX, MAX_TABLE_NAME_BYTES, MAX_VECTOR_DIMENSION,
    MAX_VECTOR_IDX, MAX_VECTOR_NLIST, MIN_TABLE_NAME_BYTES, TableId, TableName,
    validate_table_selector, validate_table_selector_str,
};
pub(crate) use identifiers::{validate_dynamo_identifier, validate_schema_attr_name};
pub use indexes::{
    DistanceMetric, EmbeddingBinding, EmbeddingSource, MultiVectorIndexSpec, PayloadFieldType,
    PayloadIndexSpec, QuantizationKind, SparseIndexSpec, SparseMetric, SparseTokenizerMode,
    VectorCompression, VectorIndexSpec,
};
pub use keys::{
    AttributeType, GlobalSecondaryIndex, KeyAttribute, KeySchema, LocalSecondaryIndex, Projection,
};
pub use platform::{
    EnsurePlatformTableSpec, EnsurePlatformTablesReply, EnsurePlatformTablesRequest,
    EnsuredPlatformTable, MAX_ENSURE_PLATFORM_TABLES, PLATFORM_TABLE_PREFIX, PlatformService,
    TableHistoryClass, TableOwnership, is_platform_table_name, platform_table_arn,
    require_branchable_table_target, validate_platform_table_name,
};
pub use stream::{
    MAX_STREAM_GENERATIONS, StreamGeneration, StreamSpecification, StreamViewType,
    TableSchemaUpdate, format_stream_label,
};
pub use table_def::{
    MAX_GENERATION_FINGERPRINT_BYTES, ProvisionedThroughput, TABLE_GENERATION_MAGIC,
    TableGeneration, TableSchema, TtlSpec, allocate_table_incarnation,
};
pub use table_spec::TableSpec;
