//! Canonical schemas for platform-managed tables.

mod branch;
mod function;

pub use super::denial::ATTR_TTL as AUTH_DENIALS_TTL_ATTR;
use super::kv_retirement::{ATTR_PK, ATTR_SK, ATTR_TTL_SECS};
use super::schema::{
    AttributeType, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeyAttribute, KeySchema,
    LocalSecondaryIndex, PlatformService, Projection, TtlSpec,
};
pub use branch::{
    BRANCH_STACKS_BY_ACCOUNT_INDEX, BRANCH_STACKS_BY_STATE_INDEX, StackPlanPart,
    attrs as branch_stack_attrs, branch_stack_pk,
};
pub use function::{
    ESM_BY_POLL_STATE_INDEX, FUNCTION_ALIAS_BY_TARGET_INDEX, FUNCTION_ALIAS_TARGET_KEY_ATTR,
    FUNCTION_INVOCATIONS_TTL_ATTR, FUNCTION_ROW_PAYLOAD_ATTR, function_alias_target_key,
    function_alias_target_range,
};

type Key = (&'static str, AttributeType);
type Gsi = (&'static str, Key, Option<Key>);
type Lsi = (&'static str, Key);

const fn string(name: &'static str) -> Key {
    (name, AttributeType::String)
}

const fn number(name: &'static str) -> Key {
    (name, AttributeType::Number)
}

const fn binary(name: &'static str) -> Key {
    (name, AttributeType::Binary)
}

struct Table {
    pk: Key,
    sk: Option<Key>,
    gsis: &'static [Gsi],
    lsis: &'static [Lsi],
    ttl: Option<&'static str>,
}

const fn table(pk: Key, sk: Option<Key>) -> Table {
    Table {
        pk,
        sk,
        gsis: &[],
        lsis: &[],
        ttl: None,
    }
}

impl Table {
    const fn gsis(self, gsis: &'static [Gsi]) -> Self {
        Self { gsis, ..self }
    }

    const fn lsis(self, lsis: &'static [Lsi]) -> Self {
        Self { lsis, ..self }
    }

    const fn ttl(self, attr: &'static str) -> Self {
        Self {
            ttl: Some(attr),
            ..self
        }
    }

    fn materialize(&self, service: PlatformService, name: &str) -> EnsurePlatformTableSpec {
        fn attr((name, kind): Key) -> KeyAttribute {
            KeyAttribute {
                name: name.to_owned(),
                kind,
            }
        }
        fn keys(pk: Key, sk: Option<Key>) -> KeySchema {
            KeySchema {
                partition_key: attr(pk),
                sort_key: sk.map(attr),
            }
        }
        EnsurePlatformTableSpec {
            name: name.to_owned(),
            service,
            key_schema: keys(self.pk, self.sk),
            gsis: self
                .gsis
                .iter()
                .map(|&(name, pk, sk)| GlobalSecondaryIndex {
                    name: name.to_owned(),
                    key_schema: keys(pk, sk),
                    projection: Projection::All,
                })
                .collect(),
            lsis: self
                .lsis
                .iter()
                .map(|&(name, sk)| LocalSecondaryIndex {
                    name: name.to_owned(),
                    sort_key: attr(sk),
                    projection: Projection::All,
                })
                .collect(),
            ttl: self.ttl.map(|attr| TtlSpec {
                attr_name: attr.to_owned(),
                enabled: true,
            }),
        }
    }
}

const AUTH_INDEXES: &[Gsi] = &[
    ("by_epoch", string("epoch_bucket"), Some(number("epoch"))),
    ("by_key", string("key_bucket"), Some(string("full_key"))),
];

/// Denial ingestion may insert a request once. Every gateway shares this wire condition.
pub fn auth_denials_insert_condition() -> super::ConditionExpr {
    super::ConditionExpr {
        expression: format!("attribute_not_exists({})", super::denial::ATTR_REQUEST_ID),
        expr_attr_names: Default::default(),
        expr_attr_values: Default::default(),
    }
}

pub const TX_PENDING_INDEX: &str = "by_pending";
pub const TX_PENDING_ID: &str = "pending_id";
pub const SQS_QUEUE_ARN_INDEX: &str = "by_canonical_arn";
pub const SQS_DLQ_TARGET_INDEX: &str = "by_canonical_dlq_target";
pub const SQS_MOVE_HANDLE_INDEX: &str = "by_canonical_handle";

// Declaration order determines ALL and each opt-in bootstrap batch. The numeric
// tags are persisted independently (in particular, System predates Csi).
macro_rules! catalog {
    ($emit:ident) => {
        $emit! {
            Idp "idp" 0 [] {
                pub idp_directory_spec as IDP_DIRECTORY_TABLE: "directory" =>
                    table(string("pk"), Some(string("sk"))).gsis(&[
                        ("gsi_email", string("gsi_email_pk"), Some(string("sk"))),
                        ("gsi_client_id", string("gsi_client_id_pk"), Some(string("sk"))),
                        ("gsi_tenant_group", string("gsi_tenant_group_pk"), Some(string("sk"))),
                        ("gsi_kind", string("entity_kind"), Some(string("entity_sk"))),
                    ]).ttl("expires_at_sec");
                pub idp_oidc_spec as IDP_OIDC_TABLE: "oidc" =>
                    table(string("pk"), Some(string("sk")));
                pub idp_tokens_spec as IDP_TOKENS_TABLE: "tokens" =>
                    table(string("pk"), Some(string("sk"))).gsis(&[
                        ("gsi_family_id", string("gsi_family_id_pk"), Some(string("sk"))),
                    ]).ttl("expires_at_sec");
            }
            Vault "vault" 1 [] {
                pub vault_secrets_spec as VAULT_SECRETS_TABLE: "secrets" =>
                    table(string("pk"), Some(string("sk"))).gsis(&[
                        ("gsi_tenant_group", string("gsi_tenant_group_pk"), Some(string("gsi_tenant_group_sk"))),
                    ]).ttl("expires_at_sec");
                pub vault_kms_audit_spec as VAULT_KMS_AUDIT_TABLE: "kms_audit" =>
                    table(string("pk"), Some(string("sk")));
            }
            Auth "auth" 2 [] {
                pub auth_policies_spec: "policies" =>
                    table(string("pk"), Some(string("sk"))).gsis(AUTH_INDEXES);
                pub auth_resource_policies_spec: "resource_policies" =>
                    table(string("pk"), Some(string("sk"))).gsis(AUTH_INDEXES);
                pub auth_sessions_spec: "sessions" =>
                    table(string("pk"), Some(string("sk"))).gsis(AUTH_INDEXES).ttl("ttl_secs");
                pub auth_denials_spec as AUTH_DENIALS_TABLE: "denials" =>
                    table(string(super::denial::ATTR_ACCOUNT), Some(string(super::denial::ATTR_REQUEST_ID)))
                        .ttl(AUTH_DENIALS_TTL_ATTR);
            }
            S3 "s3" 3 [] {
                pub s3_buckets_spec: "buckets" =>
                    table(string("bucket"), Some(string("record_key")));
                pub s3_multipart_spec: "multipart" =>
                    table(string("pk"), Some(string("sk"))).ttl("ttl_secs");
                pub s3_uploads_spec: "uploads" =>
                    table(string("upload_id"), None).gsis(&[
                        ("by_dataset", string("dataset_key"), Some(string("object_sort"))),
                    ]).ttl("ttl_secs");
                pub s3_parts_spec: "parts" =>
                    table(string("upload_id"), Some(number("part_number"))).ttl("ttl_secs");
                pub s3_notifications_spec as S3_NOTIFICATIONS_TABLE: "notifications" =>
                    table(string("pk"), None);
            }
            Nfs "nfs" 4 [] {
                pub nfs_leases_spec: "leases" =>
                    table(string("partition_key"), Some(string("record_key"))).ttl("ttl_secs");
            }
            Registry "registry" 5 [] {
                pub registry_manifests_spec: "manifests" =>
                    table(string("repo"), Some(string("digest"))).gsis(&[
                        ("by_kind", string("kind"), Some(string("repo_digest"))),
                    ]);
                pub registry_tags_spec: "tags" =>
                    table(string("repo"), Some(string("tag"))).gsis(&[
                        ("by_digest", string("digest"), Some(string("repo_tag"))),
                    ]);
                pub registry_uploads_spec: "uploads" =>
                    table(string("record_kind"), Some(string("item_key"))).ttl("ttl_secs");
                pub registry_repos_spec: "repos" =>
                    table(string("catalog"), Some(string("repo")));
                pub registry_gc_spec: "gc" =>
                    table(string("gc_kind"), Some(string("task_key")));
            }
            Webdav "webdav" 6 [] {
                pub webdav_locks_spec: "locks" =>
                    table(string("scope_key"), Some(string("path_token"))).gsis(&[
                        ("by_token", string("token_id"), None),
                    ]).ttl("ttl_secs");
            }
            Autorag "autorag" 7 [] {
                pub autorag_policies_spec: "policies" =>
                    table(string("policy_id"), None);
                pub autorag_outbox_spec: "outbox" =>
                    table(string("policy_id"), Some(string("event_id")));
                pub autorag_dlq_spec: "dlq" =>
                    table(string("policy_id"), Some(string("entry_id")));
            }
            Shield "shield" 8 [] {
                pub shield_quarantine_spec: "quarantine" =>
                    table(string("scope"), Some(string("principal_id"))).ttl("ttl_secs");
                pub shield_events_spec: "events" =>
                    table(string("scope"), Some(string("event_key"))).ttl("ttl_secs");
            }
            Autopilot "autopilot" 9 [autopilot_platform_table_specs] {
                pub autopilot_leases_spec: "leases" =>
                    table(string("lease_key"), None);
                pub autopilot_state_spec: "state" =>
                    table(string("state_key"), None);
                pub autopilot_audit_spec: "audit" =>
                    table(string("stream_key"), Some(number("seq")));
            }
            Sqs "sqs" 10 [sqs_platform_table_specs] {
                pub sqs_queues_spec as SQS_QUEUES_TABLE: "queues" =>
                    table(string("namespace"), Some(string("queue_name"))).gsis(&[
                        (SQS_QUEUE_ARN_INDEX, string("queue_arn"), None),
                        (SQS_DLQ_TARGET_INDEX, string("dlq_target_arn"), Some(string("pk"))),
                    ]);
                pub sqs_move_tasks_spec as SQS_MOVE_TASKS_TABLE: "move_tasks" =>
                    table(string("source_arn"), Some(string("task_handle"))).gsis(&[
                        (SQS_MOVE_HANDLE_INDEX, string("task_handle"), None),
                    ]);
            }
            Rdb "rdb" 11 [rdb_platform_table_specs] {
                pub rdb_clusters_spec: "clusters" =>
                    table(string("cluster_id"), None);
                pub rdb_databases_spec: "databases" =>
                    table(string("cluster_id"), Some(string("db_name")));
                pub rdb_schemas_spec: "schemas" =>
                    table(string("db_id"), Some(string("schema_name")));
                pub rdb_tables_spec: "tables" =>
                    table(string("db_id"), Some(string("table_key")));
                pub rdb_indexes_spec: "indexes" =>
                    table(string("db_id"), Some(string("index_key")));
                pub rdb_roles_spec: "roles" =>
                    table(string("cluster_id"), Some(string("role_name")));
                pub rdb_snapshots_spec: "snapshots" =>
                    table(string("db_id"), Some(string("snapshot_id")));
            }
            Csi "csi" 13 [csi_platform_table_specs] {
                pub csi_volumes_spec: "volumes" =>
                    table(string("cluster_id"), Some(string("record_key")));
                pub csi_snapshots_spec: "snapshots" =>
                    table(string("cluster_id"), Some(string("snapshot_id")));
            }
            Console "console" 14 [] {
                pub console_owners_spec: "owners" =>
                    table(string("resource_kind"), Some(string("resource_id")));
            }
            Function "function" 15 [function_platform_table_specs] {
                pub function_functions_spec: "functions" =>
                    table(string("namespace"), Some(string("function_name")));
                pub function_versions_spec: "versions" =>
                    table(string("function_key"), Some(string("version")));
                pub function_aliases_spec as FUNCTION_ALIASES_TABLE: "aliases" =>
                    table(string("function_key"), Some(string("alias_name")))
                        .lsis(&[(FUNCTION_ALIAS_BY_TARGET_INDEX, string(FUNCTION_ALIAS_TARGET_KEY_ATTR))]);
                pub function_event_invoke_configs_spec: "event_invoke_configs" =>
                    table(string("function_key"), Some(string("qualifier")));
                pub function_event_source_mappings_spec: "event_source_mappings" =>
                    table(string("namespace"), Some(string("uuid"))).gsis(&[
                        (ESM_BY_POLL_STATE_INDEX, string("poll_state"), Some(string("uuid"))),
                    ]);
                pub function_event_source_mapping_claims_spec: "event_source_mapping_claims" =>
                    table(string("namespace"), Some(string("pair_key")));
                pub function_policies_spec: "policies" =>
                    table(string("function_key"), Some(string("qualifier")));
                pub function_invocations_spec as FUNCTION_INVOCATIONS_TABLE: "invocations" =>
                    table(string("pk"), Some(string("sk"))).ttl(FUNCTION_INVOCATIONS_TTL_ATTR);
                pub function_esm_checkpoints_spec: "esm_checkpoints" =>
                    table(string("esm_key"), Some(string("shard_id")));
            }
            Kvstore "kvstore" 16 [kvstore_platform_table_specs] {
                pub kvstore_data_spec as KVSTORE_DATA_TABLE: "data" =>
                    table(string(ATTR_PK), Some(string(ATTR_SK))).ttl(ATTR_TTL_SECS);
                pub kvstore_pubsub_spec as KVSTORE_PUBSUB_TABLE: "pubsub" =>
                    table(string("pk"), Some(string("sk"))).ttl("ttl_secs");
                pub kvstore_clusters_spec as KVSTORE_CLUSTERS_TABLE: "clusters" =>
                    table(string("pk"), Some(string("sk")));
            }
            Table "table" 17 [] {
                pub tx_decisions_spec as TX_DECISIONS_TABLE: "tx_decisions" =>
                    table(binary("bucket"), Some(binary("logical_id")))
                        .lsis(&[(TX_PENDING_INDEX, binary(TX_PENDING_ID))]);
            }
            Branch "branch" 18 [branch_platform_table_specs] {
                pub branch_stacks_spec as BRANCH_STACKS_TABLE: "stacks" =>
                    table(string(branch::attrs::PK), None).gsis(&[
                        (BRANCH_STACKS_BY_ACCOUNT_INDEX, string(branch::attrs::ACCOUNT),
                            Some(string(branch::attrs::STACK_NAME))),
                        (BRANCH_STACKS_BY_STATE_INDEX, string(branch::attrs::STATE),
                            Some(number(branch::attrs::UPDATED_AT_MS))),
                    ]);
                branch_restore_points_spec as BRANCH_RESTORE_POINTS_TABLE: "restore_points" =>
                    table(string(branch::attrs::PK), Some(string("name"))).ttl("expires_at");
            }
            Stack "stack" 19 [] {
                pub stack_registry_spec as STACK_REGISTRY_TABLE: "registry" =>
                    table(string("pk"), Some(string("sk")));
            }
            Rag "rag" 20 [] {
                pub rag_providers_spec: "providers" =>
                    table(string("pk"), Some(string("sk")));
            }
            System "system" 12 [] {}
        }
    };
}
pub(super) use catalog;

macro_rules! accessors {
    ($($service:ident $name:literal $tag:literal $batch:tt {
        $($vis:vis $get:ident $(as $constant:ident)? : $suffix:literal => $row:expr;)*
    })*) => {$(
        $(
            $(pub const $constant: &str = concat!("_gamja.", $name, ".", $suffix);)?
            $vis fn $get() -> EnsurePlatformTableSpec {
                const ROW: Table = $row;
                ROW.materialize(PlatformService::$service, concat!("_gamja.", $name, ".", $suffix))
            }
        )*
        accessors!(@batch $batch $($get)*);
    )*};
    (@batch [] $($get:ident)*) => {};
    (@batch [$batch:ident] $($get:ident)*) => {
        pub fn $batch() -> Vec<EnsurePlatformTableSpec> {
            vec![$($get()),*]
        }
    };
}

catalog!(accessors);

#[cfg(test)]
mod tests;
