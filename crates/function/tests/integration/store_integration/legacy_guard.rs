//! Regression tests proving `PlatformFunctionMetadataStore::new` fails closed
//! whenever legacy pre-#599 `_gamja.lambda.*` tables exist and succeeds on a clean store.

use std::sync::Arc;

use contracts::{
    table::{
        AttributeType, KeyAttribute, KeySchema, PartitionDirectoryPort, PartitionDirectorySnapshot,
        PartitionRange, PlatformTableClient, ProvisionedThroughput, TableId, TableName,
        TableOwnership, TableSchema,
    },
    test_support::MemTable,
};
use function::{FunctionError, store::PlatformFunctionMetadataStore};
use model::{Error, Result};

const LEGACY_LAMBDA_TABLES: &[&str] = &[
    "_gamja.lambda.functions",
    "_gamja.lambda.versions",
    "_gamja.lambda.aliases",
    "_gamja.lambda.event_invoke_configs",
];

enum LegacyInjection {
    Schema(Box<TableSchema>),
    Unauthorized,
}

struct LegacyInjectedDirectory {
    inner: Arc<MemTable>,
    legacy_name: String,
    mode: LegacyInjection,
}

impl PartitionDirectoryPort for LegacyInjectedDirectory {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.inner.get_table_schema(table_id)
    }

    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        if name.as_str() == self.legacy_name {
            return match &self.mode {
                LegacyInjection::Schema(schema) => Ok((**schema).clone()),
                LegacyInjection::Unauthorized => Err(Error::Unauthorized),
            };
        }
        self.inner.get_table_schema_by_name(name)
    }

    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        self.inner.get_directory(table_id)
    }

    fn route_key(&self, table_id: TableId, key: &[u8]) -> Result<PartitionRange> {
        self.inner.route_key(table_id, key)
    }
}

fn legacy_schema(id: u64, name: &str) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.to_owned(),
        ownership: TableOwnership::User,
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::String,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
    }
}

#[test]
fn clean_store_starts_and_provisions_function_tables() {
    let table = Arc::new(MemTable::new());
    let _store =
        PlatformFunctionMetadataStore::new(PlatformTableClient::from_unified(table.clone()))
            .expect("clean store must start normally");
    assert!(
        table
            .get_table_schema_by_name(&TableName::parse("_gamja.function.functions").unwrap())
            .is_ok()
    );
}

#[test]
fn startup_fails_closed_when_any_legacy_lambda_table_exists() {
    for (idx, table_name) in LEGACY_LAMBDA_TABLES.iter().enumerate() {
        for mode in [
            LegacyInjection::Schema(Box::new(legacy_schema(9000 + idx as u64, table_name))),
            LegacyInjection::Unauthorized,
        ] {
            let table = Arc::new(MemTable::new());
            let dir = Arc::new(LegacyInjectedDirectory {
                inner: table.clone(),
                legacy_name: (*table_name).to_owned(),
                mode,
            });
            let client = PlatformTableClient::new(table.clone(), table.clone()).with_directory(dir);

            let err = match PlatformFunctionMetadataStore::new(client) {
                Ok(_) => panic!("startup must fail closed when {table_name} exists"),
                Err(err) => err,
            };
            match err {
                FunctionError::Service(msg) => {
                    assert!(
                        msg.contains(table_name) && msg.contains("fresh install required"),
                        "unexpected error message for {table_name}: {msg}"
                    );
                }
                other => panic!("expected FunctionError::Service for {table_name}, got {other:?}"),
            }

            // Must fail before provisioning any `_gamja.function.*` tables.
            assert!(
                table
                    .get_table_schema_by_name(
                        &TableName::parse("_gamja.function.functions").unwrap()
                    )
                    .is_err(),
                "new function tables must not be provisioned when {table_name} exists"
            );
        }
    }
}
