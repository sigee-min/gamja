//! Stack-facing camelCase table DTOs. These adapt the existing id-less table
//! contract without changing its persisted/RPC serde format. The contract is
//! still the sole authority for schema and index validation.

use super::resources::{DeletionPolicy, OnBranch, resource};
use contracts::table as contract;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

macro_rules! wire_enum {
    ($name:ident { $($(#[$attr:meta])* $variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub enum $name { $($(#[$attr])* $variant),+ }

        impl From<$name> for contract::$name {
            fn from(value: $name) -> Self {
                match value { $($name::$variant => Self::$variant),+ }
            }
        }
        impl From<contract::$name> for $name {
            fn from(value: contract::$name) -> Self {
                match value { $(contract::$name::$variant => Self::$variant),+ }
            }
        }
    };
}

// Every field converts through From, using the identical type for primitives.
macro_rules! wire_struct {
    ($name:ident { $($(#[$attr:meta])* $field:ident : $ty:ty),+ $(,)? }) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        pub struct $name { $($(#[$attr])* pub $field: $ty),+ }

        impl From<$name> for contract::$name {
            fn from(value: $name) -> Self {
                Self { $($field: value.$field.into()),+ }
            }
        }
        impl From<contract::$name> for $name {
            fn from(value: contract::$name) -> Self {
                Self { $($field: value.$field.into()),+ }
            }
        }
    };
}

wire_enum!(AttributeType {
    #[serde(rename = "S")]
    String,
    #[serde(rename = "N")]
    Number,
    #[serde(rename = "B")]
    Binary,
});

wire_enum!(DistanceMetric { L2, Cosine, Dot });
wire_enum!(QuantizationKind {
    Float32,
    Float16,
    Int8Scalar,
    RaBitQ4
});
wire_enum!(SparseTokenizerMode {
    UnicodeWordCjk2Gram,
    PreTokenizedSparse
});
wire_enum!(PayloadFieldType {
    Keyword,
    Numeric,
    Bool,
    TagSet
});
wire_enum!(PlatformService {
    Idp,
    Vault,
    Auth,
    S3,
    Nfs,
    Registry,
    Webdav,
    Rag,
    Shield,
    Autopilot,
    Sqs,
    Rdb,
    Csi,
    Console,
    Function,
    Kvstore,
    Table,
    Branch,
    Stack,
    System,
});

wire_struct!(KeyAttribute {
    name: String,
    #[serde(rename = "type")]
    kind: AttributeType,
});

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KeySchema {
    pub partition_key: KeyAttribute,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<KeyAttribute>,
}

impl From<KeySchema> for contract::KeySchema {
    fn from(value: KeySchema) -> Self {
        Self {
            partition_key: value.partition_key.into(),
            sort_key: value.sort_key.map(Into::into),
        }
    }
}

impl From<contract::KeySchema> for KeySchema {
    fn from(value: contract::KeySchema) -> Self {
        Self {
            partition_key: value.partition_key.into(),
            sort_key: value.sort_key.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Projection {
    All,
    KeysOnly,
    Include(Vec<String>),
}

impl From<Projection> for contract::Projection {
    fn from(value: Projection) -> Self {
        match value {
            Projection::All => Self::All,
            Projection::KeysOnly => Self::KeysOnly,
            Projection::Include(attrs) => Self::Include(attrs),
        }
    }
}

impl From<contract::Projection> for Projection {
    fn from(value: contract::Projection) -> Self {
        match value {
            contract::Projection::All => Self::All,
            contract::Projection::KeysOnly => Self::KeysOnly,
            contract::Projection::Include(attrs) => Self::Include(attrs),
        }
    }
}

wire_struct!(LocalSecondaryIndex {
    name: String,
    sort_key: KeyAttribute,
    projection: Projection
});
wire_struct!(GlobalSecondaryIndex {
    name: String,
    key_schema: KeySchema,
    projection: Projection
});
wire_struct!(VectorIndexSpec {
    name: String,
    vector_attr: String,
    dimension: u16,
    metric: DistanceMetric,
    quantization: QuantizationKind,
    nlist: u16,
});
wire_struct!(MultiVectorIndexSpec {
    name: String,
    attribute: String,
    dimensions: u16,
    metric: DistanceMetric,
    compression: QuantizationKind,
});
wire_struct!(PayloadIndexSpec {
    name: String,
    attribute: String,
    field_type: PayloadFieldType
});
wire_struct!(SparseIndexSpec {
    name: String,
    attribute: String,
    metric: SparseMetric,
    tokenizer: SparseTokenizerMode
});
wire_struct!(TtlSpec {
    attr_name: String,
    enabled: bool
});

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProvisionedThroughput {
    pub read_capacity_units: u64,
    pub write_capacity_units: u64,
}

impl From<ProvisionedThroughput> for contract::ProvisionedThroughput {
    fn from(value: ProvisionedThroughput) -> Self {
        Self {
            read_capacity_units: value.read_capacity_units,
            write_capacity_units: value.write_capacity_units,
        }
    }
}

impl From<contract::ProvisionedThroughput> for ProvisionedThroughput {
    fn from(value: contract::ProvisionedThroughput) -> Self {
        Self {
            read_capacity_units: value.read_capacity_units,
            write_capacity_units: value.write_capacity_units,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SparseMetric {
    Bm25 { k1_millis: u16, b_millis: u16 },
    DotProduct,
}

impl From<SparseMetric> for contract::SparseMetric {
    fn from(value: SparseMetric) -> Self {
        match value {
            SparseMetric::Bm25 {
                k1_millis,
                b_millis,
            } => Self::Bm25 {
                k1_millis,
                b_millis,
            },
            SparseMetric::DotProduct => Self::DotProduct,
        }
    }
}

impl From<contract::SparseMetric> for SparseMetric {
    fn from(value: contract::SparseMetric) -> Self {
        match value {
            contract::SparseMetric::Bm25 {
                k1_millis,
                b_millis,
            } => Self::Bm25 {
                k1_millis,
                b_millis,
            },
            contract::SparseMetric::DotProduct => Self::DotProduct,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum TableOwnership {
    #[default]
    User,
    PlatformManaged {
        service: PlatformService,
    },
}

impl From<TableOwnership> for contract::TableOwnership {
    fn from(value: TableOwnership) -> Self {
        match value {
            TableOwnership::User => Self::User,
            TableOwnership::PlatformManaged { service } => Self::PlatformManaged {
                service: service.into(),
            },
        }
    }
}

impl From<contract::TableOwnership> for TableOwnership {
    fn from(value: contract::TableOwnership) -> Self {
        match value {
            contract::TableOwnership::User => Self::User,
            contract::TableOwnership::PlatformManaged { service } => Self::PlatformManaged {
                service: service.into(),
            },
        }
    }
}

wire_enum!(StreamViewType {
    KeysOnly,
    NewImage,
    OldImage,
    NewAndOldImages
});

resource!(TableSpec, "DeletionPolicy::default", {
    #[serde(default)]
    pub ownership: TableOwnership,
    pub partition_key: KeyAttribute,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sort_key: Option<KeyAttribute>,
    #[serde(default)]
    pub gsis: Vec<GlobalSecondaryIndex>,
    #[serde(default)]
    pub lsis: Vec<LocalSecondaryIndex>,
    #[serde(default)]
    pub vector_indexes: Vec<VectorIndexSpec>,
    #[serde(default)]
    pub sparse_indexes: Vec<SparseIndexSpec>,
    #[serde(default)]
    pub payload_indexes: Vec<PayloadIndexSpec>,
    #[serde(default)]
    pub multi_vector_indexes: Vec<MultiVectorIndexSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<TtlSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamViewType>,
    #[serde(default)]
    pub throughput: ProvisionedThroughput,
    #[serde(default)]
    pub created_at_ms: u64,
    #[serde(default)]
    pub incarnation: u64,
});

/// Bind the map key when converting a stack table into the contract's named table.
pub struct NamedTableSpec(pub String, pub TableSpec);

impl From<NamedTableSpec> for contract::TableSpec {
    /// The logical map key supplies the effective name when no override exists.
    /// Stream activation happens separately after table creation.
    fn from(NamedTableSpec(logical, spec): NamedTableSpec) -> Self {
        Self {
            name: spec.name.unwrap_or(logical),
            ownership: spec.ownership.into(),
            key_schema: contract::KeySchema {
                partition_key: spec.partition_key.into(),
                sort_key: spec.sort_key.map(Into::into),
            },
            gsis: spec.gsis.into_iter().map(Into::into).collect(),
            lsis: spec.lsis.into_iter().map(Into::into).collect(),
            vector_indexes: spec.vector_indexes.into_iter().map(Into::into).collect(),
            sparse_indexes: spec.sparse_indexes.into_iter().map(Into::into).collect(),
            payload_indexes: spec.payload_indexes.into_iter().map(Into::into).collect(),
            multi_vector_indexes: spec
                .multi_vector_indexes
                .into_iter()
                .map(Into::into)
                .collect(),
            ttl: spec.ttl.map(Into::into),
            throughput: spec.throughput.into(),
            created_at_ms: spec.created_at_ms,
            incarnation: spec.incarnation,
            stream_specification: None,
        }
    }
}

impl From<contract::TableSpec> for TableSpec {
    fn from(spec: contract::TableSpec) -> Self {
        Self {
            name: Some(spec.name),
            deletion_policy: DeletionPolicy::Retain,
            adopt: false,
            on_branch: OnBranch::Deploy,
            ownership: spec.ownership.into(),
            partition_key: spec.key_schema.partition_key.into(),
            sort_key: spec.key_schema.sort_key.map(Into::into),
            gsis: spec.gsis.into_iter().map(Into::into).collect(),
            lsis: spec.lsis.into_iter().map(Into::into).collect(),
            vector_indexes: spec.vector_indexes.into_iter().map(Into::into).collect(),
            sparse_indexes: spec.sparse_indexes.into_iter().map(Into::into).collect(),
            payload_indexes: spec.payload_indexes.into_iter().map(Into::into).collect(),
            multi_vector_indexes: spec
                .multi_vector_indexes
                .into_iter()
                .map(Into::into)
                .collect(),
            ttl: spec.ttl.map(Into::into),
            // StackSpec carries only enabled intent. Disabled generations and absent
            // metadata both have no requested view.
            stream: spec
                .stream_specification
                .filter(|s| s.enabled)
                .and_then(|s| s.view_type)
                .map(Into::into),
            throughput: spec.throughput.into(),
            created_at_ms: spec.created_at_ms,
            incarnation: spec.incarnation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{PlatformService, contract};

    #[test]
    fn platform_service_round_trips_canonical_names() {
        for &service in contract::PlatformService::ALL {
            let wire = PlatformService::from(service);
            let name = serde_json::to_value(wire).unwrap();
            assert_eq!(name, service.as_str());
            let decoded = serde_json::from_value::<PlatformService>(name).unwrap();
            assert_eq!(contract::PlatformService::from(decoded), service);
        }
        for name in [r#""unknown""#, r#""autorag""#] {
            assert!(serde_json::from_str::<PlatformService>(name).is_err());
        }
    }
}
