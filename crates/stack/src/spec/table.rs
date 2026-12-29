//! Stack-facing camelCase table DTOs. These adapt the existing id-less table
//! contract without changing its persisted/RPC serde format. The contract is
//! still the sole authority for schema and index validation.

use super::resources::{DeletionPolicy, OnBranch, resource};
use contracts::table as contract;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

fn map_vec<A, B: From<A>>(items: Vec<A>) -> Vec<B> {
    items.into_iter().map(Into::into).collect()
}

macro_rules! wire_enum {
    (
        $(#[$meta:meta])*
        $name:ident {
            $($(#[$attr:meta])* $v:ident $(($tv:ident : $tty:ty))? $({ $($sfield:ident : $sty:ty),+ $(,)? })?),+ $(,)?
        }
    ) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        $(#[$meta])*
        pub enum $name {
            $($(#[$attr])* $v $(($tty))? $({ $($sfield: $sty),+ })?,)+
        }

        impl From<$name> for contract::$name {
            fn from(value: $name) -> Self {
                match value {
                    $($name::$v $(($tv))? $({ $($sfield),+ })? => Self::$v $(($tv))? $({ $($sfield),+ })?,)+
                }
            }
        }
        impl From<contract::$name> for $name {
            fn from(value: contract::$name) -> Self {
                match value {
                    $(contract::$name::$v $(($tv))? $({ $($sfield),+ })? => Self::$v $(($tv))? $({ $($sfield),+ })?,)+
                }
            }
        }
    };
}

// Every field converts through From, using the identical type for primitives.
macro_rules! wire_struct {
    (
        $(#[$meta:meta])*
        $name:ident {
            $($(#[$attr:meta])* $field:ident : $ty:ty),+
            $(; opt $($(#[$oattr:meta])* $ofield:ident : $oty:ty),+)?
            $(,)?
        }
        $(, $unbound:ident)?
    ) => {
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
        #[serde(rename_all = "camelCase", deny_unknown_fields)]
        $(#[$meta])*
        pub struct $name {
            $($(#[$attr])* pub $field: $ty,)+
            $($($(#[$oattr])* #[serde(skip_serializing_if = "Option::is_none")] pub $ofield: Option<$oty>,)+)?
        }

        impl From<$name> for contract::$name {
            fn from(value: $name) -> Self {
                Self {
                    $($field: value.$field.into(),)+
                    $($($ofield: value.$ofield.map(Into::into),)+)?
                    $($unbound: None,)?
                }
            }
        }
        impl From<contract::$name> for $name {
            fn from(value: contract::$name) -> Self {
                Self {
                    $($field: value.$field.into(),)+
                    $($($ofield: value.$ofield.map(Into::into),)+)?
                }
            }
        }
    };
}

wire_enum!(
    #[derive(Copy)]
    AttributeType {
        #[serde(rename = "S")]
        String,
        #[serde(rename = "N")]
        Number,
        #[serde(rename = "B")]
        Binary,
    }
);

wire_enum!(
    #[derive(Copy)]
    DistanceMetric { L2, Cosine, Dot }
);
wire_enum!(
    #[derive(Copy)]
    QuantizationKind {
        Float32,
        Float16,
        Int8Scalar,
        RaBitQ4
    }
);
wire_enum!(
    #[derive(Copy)]
    SparseTokenizerMode {
        UnicodeWordCjk2Gram,
        PreTokenizedSparse
    }
);
wire_enum!(
    #[derive(Copy)]
    PayloadFieldType {
        Keyword,
        Numeric,
        Bool,
        TagSet
    }
);
wire_enum!(
    #[derive(Copy)]
    PlatformService {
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
    }
);
wire_enum!(
    #[derive(Copy)]
    StreamViewType {
        KeysOnly,
        NewImage,
        OldImage,
        NewAndOldImages
    }
);

wire_struct!(KeyAttribute {
    name: String,
    #[serde(rename = "type")]
    kind: AttributeType,
});

wire_struct!(KeySchema {
    partition_key: KeyAttribute;
    opt sort_key: KeyAttribute
});

wire_enum!(Projection {
    All,
    KeysOnly,
    Include(attrs: Vec<String>),
});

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
wire_struct!(
    VectorIndexSpec {
        name: String,
        vector_attr: String,
        dimension: u16,
        metric: DistanceMetric,
        quantization: QuantizationKind,
        nlist: u16,
    },
    embedding
);
wire_struct!(
    MultiVectorIndexSpec {
        name: String,
        attribute: String,
        dimensions: u16,
        metric: DistanceMetric,
        compression: QuantizationKind,
    },
    embedding
);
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
wire_struct!(
    #[derive(Copy, Default)]
    ProvisionedThroughput {
        read_capacity_units: u64,
        write_capacity_units: u64,
    }
);

wire_enum!(
    #[serde(rename_all_fields = "camelCase")]
    SparseMetric {
        Bm25 { k1_millis: u16, b_millis: u16 },
        DotProduct,
    }
);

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

impl TableOwnership {
    /// Convert stack ownership into a contract [`contract::TableOwnership`] bound to an explicit
    /// `namespace` for user-owned tables.
    pub fn into_contract(self, namespace: impl Into<String>) -> contract::TableOwnership {
        match self {
            TableOwnership::User => contract::TableOwnership::user(namespace),
            TableOwnership::PlatformManaged { service } => {
                contract::TableOwnership::PlatformManaged {
                    service: service.into(),
                }
            }
        }
    }
}

impl From<contract::TableOwnership> for TableOwnership {
    fn from(value: contract::TableOwnership) -> Self {
        match value {
            contract::TableOwnership::User { .. } => Self::User,
            contract::TableOwnership::PlatformManaged { service } => Self::PlatformManaged {
                service: service.into(),
            },
        }
    }
}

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

impl NamedTableSpec {
    /// Convert a stack table blueprint into a contract [`TableSpec`] bound to an explicit
    /// deployment target `namespace`.
    /// The logical map key supplies the effective name when no override exists.
    /// Stream activation happens separately after table creation.
    pub fn into_contract_in_namespace(self, namespace: impl Into<String>) -> contract::TableSpec {
        let NamedTableSpec(logical, spec) = self;
        contract::TableSpec {
            name: spec.name.unwrap_or(logical),
            ownership: spec.ownership.into_contract(namespace),
            key_schema: contract::KeySchema {
                partition_key: spec.partition_key.into(),
                sort_key: spec.sort_key.map(Into::into),
            },
            gsis: map_vec(spec.gsis),
            lsis: map_vec(spec.lsis),
            vector_indexes: map_vec(spec.vector_indexes),
            sparse_indexes: map_vec(spec.sparse_indexes),
            payload_indexes: map_vec(spec.payload_indexes),
            multi_vector_indexes: map_vec(spec.multi_vector_indexes),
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
            gsis: map_vec(spec.gsis),
            lsis: map_vec(spec.lsis),
            vector_indexes: map_vec(spec.vector_indexes),
            sparse_indexes: map_vec(spec.sparse_indexes),
            payload_indexes: map_vec(spec.payload_indexes),
            multi_vector_indexes: map_vec(spec.multi_vector_indexes),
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
