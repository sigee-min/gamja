//! Versioned migration registry, sealed checkpoint codec, and row transforms for
//! persisted `PlatformManaged` table schema upgrades.

use crate::{
    engine::{WriteContext, write_tx},
    keys,
};
use contracts::table::{
    AttributeType, AttributeValue, EnsurePlatformTableSpec, Item, KeyScalar, KeySchema,
    PlatformService, ProvisionedThroughput, TableId, TableKey, TableOwnership, TableSchema,
    platform_specs::{
        FUNCTION_ALIAS_TARGET_KEY_ATTR, FUNCTION_ALIASES_TABLE, FUNCTION_ROW_PAYLOAD_ATTR,
        TX_DECISIONS_TABLE, function_alias_target_key_from_payload, tx_decisions_spec,
    },
};
use model::{
    Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, decode_sealed_frame,
        encode_sealed_frame,
    },
};

pub(super) const MIGRATION_STATE_VERSION: u16 = 1;
pub(super) const MIGRATION_META_SUFFIX: &[u8] = b"platform_migration";
pub(super) const MIGRATION_REL_SEQ_SUFFIX: &[u8] = b"platform_migration_seq";

pub(super) fn mig_release_token(
    table_id: TableId,
    kind: MigrationKind,
    seq: u64,
    extent_ordinal: Option<usize>,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja:table:mig_rel:v1:");
    hasher.update(&table_id.get().to_be_bytes());
    hasher.update(&[kind as u8]);
    hasher.update(&seq.to_be_bytes());
    if let Some(ordinal) = extent_ordinal {
        // New row-level intents reclaim each chunk under an independent token.
        hasher.update(&(ordinal as u64).to_be_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Optional fault-injection and page-sizing controls (active in `#[cfg(test)]` only).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MigrationControl {
    #[cfg(test)]
    pub(crate) stop_after_phase: Option<MigrationPhase>,
    #[cfg(test)]
    pub(crate) stop_before_drain: Option<MigrationPhase>,
    #[cfg(test)]
    pub(crate) stop_after_release_before_delete: bool,
    #[cfg(test)]
    pub(crate) page_row_limit: Option<usize>,
}

impl MigrationControl {
    #[inline]
    pub(super) fn should_stop_after(&self, phase: MigrationPhase) -> bool {
        #[cfg(test)]
        {
            self.stop_after_phase == Some(phase)
        }
        #[cfg(not(test))]
        {
            let _ = phase;
            false
        }
    }

    #[inline]
    pub(super) fn should_stop_before_drain(&self, phase: MigrationPhase) -> bool {
        #[cfg(test)]
        {
            self.stop_before_drain == Some(phase)
        }
        #[cfg(not(test))]
        {
            let _ = phase;
            false
        }
    }

    #[inline]
    pub(super) fn should_stop_after_release_before_delete(&self) -> bool {
        #[cfg(test)]
        {
            self.stop_after_release_before_delete
        }
        #[cfg(not(test))]
        {
            false
        }
    }

    #[inline]
    pub(super) fn apply_row_cap(&self, default_cap: usize) -> usize {
        #[cfg(test)]
        {
            self.page_row_limit
                .map_or(default_cap, |lim| default_cap.min(lim.max(1)))
        }
        #[cfg(not(test))]
        {
            default_cap
        }
    }
}

pub(super) struct MigrationRun {
    pub(super) source: std::sync::Arc<TableSchema>,
    pub(super) table_id: TableId,
    pub(super) kind: MigrationKind,
    pub(super) ctx: WriteContext,
    pub(super) meta_key: Vec<u8>,
    pub(super) rel_seq_key: Vec<u8>,
    pub(super) next_rel_seq: u64,
    pub(super) control: MigrationControl,
}

impl MigrationRun {
    /// Persist the row's existing slab-pointer encoding as one durable release
    /// intent, so deleting a multi-extent row never exceeds the KV op budget.
    pub(super) fn persist_slab_release(
        &mut self,
        wtx: &mut write_tx::TableWriteTx,
        raw: &[u8],
    ) -> Result<()> {
        if contracts::slab::acquisition::row::owned(raw) {
            // The row transition itself carries the guarded retirement.
            return Ok(());
        }
        let seq = self.next_rel_seq;
        self.next_rel_seq = self
            .next_rel_seq
            .checked_add(1)
            .ok_or_else(|| Error::Corruption("migration release sequence exhausted".into()))?;
        let rk = keys::mig_release_key(self.table_id, seq)?;
        wtx.put(&rk, raw)?;
        wtx.put(&self.rel_seq_key, &self.next_rel_seq.to_be_bytes())?;
        Ok(())
    }
}

/// Explicit registry of supported persisted platform-table schema migrations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum MigrationKind {
    /// `_gamja.sqs.queues`: PK `(pk)` -> `(namespace, queue_name)`.
    SqsQueuesV1ToV2 = 1,
    /// `_gamja.sqs.move_tasks`: PK `(source_arn, task_id)` -> `(source_arn, task_handle)`.
    SqsMoveTasksV1ToV2 = 2,
    /// `_gamja.function.aliases`: adds the `by_target` LSI and its `target_key` attribute.
    FunctionAliasesV1ToV2 = 3,
    /// SQS queue records and GSIs reindexed by canonical Gamja ARNs.
    SqsQueuesCanonicalArn = 4,
    /// SQS move-task partition keys and destination ARNs canonicalized.
    SqsMoveTasksCanonicalArn = 5,
    TxPendingIndex = 6,
}

impl MigrationKind {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::SqsQueuesV1ToV2),
            2 => Ok(Self::SqsMoveTasksV1ToV2),
            3 => Ok(Self::FunctionAliasesV1ToV2),
            4 => Ok(Self::SqsQueuesCanonicalArn),
            5 => Ok(Self::SqsMoveTasksCanonicalArn),
            6 => Ok(Self::TxPendingIndex),
            other => Err(Error::Corruption(
                format!("unknown platform migration kind {other}").into(),
            )),
        }
    }
}

/// Persisted phase of an in-flight platform-table schema migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum MigrationPhase {
    /// Source `/row/*` is untouched; transformed rows are being staged into `/mig/*`.
    Staging = 1,
    /// `/mig/*` is complete; legacy `/row/*`, `/gsi/*`, `/lsi/*`, `/ttl/*` are being deleted.
    Switching = 2,
    /// Legacy data is gone; `/mig/*` rows are written into `/row/*`, `/lsi/*`, `/gsi/*` before schema swap.
    Applying = 3,
    /// Target schema is live; `/mig/*` and `meta/platform_migration` are being deleted.
    Cleanup = 4,
}

impl MigrationPhase {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            1 => Ok(Self::Staging),
            2 => Ok(Self::Switching),
            3 => Ok(Self::Applying),
            4 => Ok(Self::Cleanup),
            other => Err(Error::Corruption(
                format!("unknown platform migration phase {other}").into(),
            )),
        }
    }
}

/// Persisted binary checkpoint stored at `\x82tbl/<id>/meta/platform_migration`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MigrationState {
    pub(crate) kind: MigrationKind,
    pub(crate) phase: MigrationPhase,
}

impl Encode for MigrationState {
    fn encode(&self, writer: &mut BinaryWriter) -> Result<()> {
        writer.write_u8(self.kind as u8);
        writer.write_u8(self.phase as u8);
        Ok(())
    }
}

impl Decode for MigrationState {
    fn decode(reader: &mut BinaryReader<'_>) -> Result<Self> {
        let kind = MigrationKind::from_u8(reader.read_u8()?)?;
        let phase = MigrationPhase::from_u8(reader.read_u8()?)?;
        Ok(Self { kind, phase })
    }
}

impl MigrationState {
    pub(crate) fn encode_bytes(self) -> Result<Vec<u8>> {
        encode_sealed_frame(
            Magic::TablePlatformMigration.as_bytes(),
            MIGRATION_STATE_VERSION,
            Endian::Big,
            2,
            &self,
        )
    }

    pub(crate) fn decode_bytes(bytes: &[u8]) -> Result<Self> {
        decode_sealed_frame(
            bytes,
            Magic::TablePlatformMigration.as_bytes(),
            MIGRATION_STATE_VERSION,
            Endian::Big,
            "platform migration state",
        )
    }
}

pub(super) fn is_plain_platform_schema(existing: &TableSchema, service: PlatformService) -> bool {
    existing.ownership == TableOwnership::PlatformManaged { service }
        && existing.lsis.is_empty()
        && existing.ttl.is_none()
        && existing.vector_indexes.is_empty()
        && existing.sparse_indexes.is_empty()
        && existing.payload_indexes.is_empty()
        && existing.multi_vector_indexes.is_empty()
        && existing.throughput == ProvisionedThroughput::default()
}

pub(super) fn key_schema_is(
    ks: &KeySchema,
    pk_name: &str,
    pk_kind: AttributeType,
    sk: Option<(&str, AttributeType)>,
) -> bool {
    ks.partition_key.name == pk_name
        && ks.partition_key.kind == pk_kind
        && match (&ks.sort_key, sk) {
            (None, None) => true,
            (Some(actual), Some((name, kind))) => actual.name == name && actual.kind == kind,
            _ => false,
        }
}

/// Detects whether `existing` is a known legacy schema that has an explicit migration to `spec`.
pub(super) fn detect_migration(
    existing: &TableSchema,
    spec: &EnsurePlatformTableSpec,
) -> Option<MigrationKind> {
    if existing.name != spec.name {
        return None;
    }
    if spec.name == TX_DECISIONS_TABLE
        && *spec == tx_decisions_spec()
        && existing.stream_specification.is_none()
    {
        let mut source = spec.clone();
        source.lsis.clear();
        return source
            .matches_existing(existing)
            .then_some(MigrationKind::TxPendingIndex);
    }
    if spec.service == PlatformService::Sqs {
        return super::sqs_arns::detect_sqs_migration(existing, spec);
    }
    if spec.service == PlatformService::Function
        && spec.name == FUNCTION_ALIASES_TABLE
        && is_plain_platform_schema(existing, PlatformService::Function)
        && existing.gsis.is_empty()
        && spec.gsis.is_empty()
        && spec.ttl.is_none()
        && existing.key_schema == spec.key_schema
        && key_schema_is(
            &existing.key_schema,
            "function_key",
            AttributeType::String,
            Some(("alias_name", AttributeType::String)),
        )
        && spec
            .lsis
            .iter()
            .any(|lsi| lsi.sort_key.name == FUNCTION_ALIAS_TARGET_KEY_ATTR)
    {
        return Some(MigrationKind::FunctionAliasesV1ToV2);
    }
    None
}

fn attr_string(item: &Item, name: &str) -> Option<String> {
    match item.get(name) {
        Some(AttributeValue::S(s)) => Some(s.clone()),
        _ => None,
    }
}

pub(super) fn transform_item(kind: MigrationKind, mut item: Item) -> Result<(TableKey, Item)> {
    match kind {
        MigrationKind::TxPendingIndex => {
            let (record, raw) =
                contracts::table::codec::DecisionEvidence::from_item(item)?.into_parts();
            let item = record.decision_item(raw);
            let key = TableKey::from_item(&item, &tx_decisions_spec().key_schema)?;
            Ok((key, item))
        }
        MigrationKind::SqsQueuesV1ToV2 | MigrationKind::SqsQueuesCanonicalArn => {
            let (namespace, queue_name) = match (
                attr_string(&item, "namespace").filter(|s| !s.is_empty()),
                attr_string(&item, "queue_name").filter(|s| !s.is_empty()),
            ) {
                (Some(ns), Some(qn)) => (ns, qn),
                _ => {
                    let pk = attr_string(&item, "pk").ok_or_else(|| {
                        Error::Corruption(
                            "legacy _gamja.sqs.queues row missing namespace/queue_name/pk".into(),
                        )
                    })?;
                    let (ns, qn) = pk.split_once('/').ok_or_else(|| {
                        Error::Corruption(
                            "legacy _gamja.sqs.queues pk missing namespace/queue_name separator"
                                .into(),
                        )
                    })?;
                    if ns.is_empty() || qn.is_empty() {
                        return Err(Error::Corruption(
                            "legacy _gamja.sqs.queues pk has empty namespace or queue_name".into(),
                        ));
                    }
                    let ns = ns.to_owned();
                    let qn = qn.to_owned();
                    item.insert("namespace".into(), AttributeValue::S(ns.clone()));
                    item.insert("queue_name".into(), AttributeValue::S(qn.clone()));
                    (ns, qn)
                }
            };
            if attr_string(&item, "pk").is_none() {
                item.insert(
                    "pk".into(),
                    AttributeValue::S(format!("{namespace}/{queue_name}")),
                );
            }
            if kind == MigrationKind::SqsQueuesCanonicalArn {
                super::sqs_arns::canonicalize_queue(&mut item)?;
            }
            let key = TableKey {
                pk: KeyScalar::String(namespace),
                sk: Some(KeyScalar::String(queue_name)),
            };
            Ok((key, item))
        }
        MigrationKind::SqsMoveTasksV1ToV2 | MigrationKind::SqsMoveTasksCanonicalArn => {
            let source_arn = attr_string(&item, "source_arn")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::Corruption("legacy _gamja.sqs.move_tasks row missing source_arn".into())
                })?;
            let task_handle = match attr_string(&item, "task_handle").filter(|s| !s.is_empty()) {
                Some(h) => h,
                None => {
                    let task_id = attr_string(&item, "task_id")
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            Error::Corruption(
                                "legacy _gamja.sqs.move_tasks row missing task_handle and task_id"
                                    .into(),
                            )
                        })?;
                    item.insert("task_handle".into(), AttributeValue::S(task_id.clone()));
                    task_id
                }
            };
            let source_arn = if kind == MigrationKind::SqsMoveTasksCanonicalArn {
                super::sqs_arns::canonicalize_move_task(&mut item, &source_arn)?
            } else {
                source_arn
            };
            let key = TableKey {
                pk: KeyScalar::String(source_arn),
                sk: Some(KeyScalar::String(task_handle)),
            };
            Ok((key, item))
        }
        MigrationKind::FunctionAliasesV1ToV2 => {
            let (Some(function_key), Some(alias_name)) = (
                attr_string(&item, "function_key").filter(|s| !s.is_empty()),
                attr_string(&item, "alias_name").filter(|s| !s.is_empty()),
            ) else {
                return Err(Error::Corruption(
                    "legacy _gamja.function.aliases row missing function_key/alias_name".into(),
                ));
            };
            let payload = attr_string(&item, FUNCTION_ROW_PAYLOAD_ATTR).ok_or_else(|| {
                Error::Corruption("legacy _gamja.function.aliases row missing payload".into())
            })?;
            let target_key = function_alias_target_key_from_payload(&payload, &alias_name)?;
            item.insert(
                FUNCTION_ALIAS_TARGET_KEY_ATTR.into(),
                AttributeValue::S(target_key),
            );
            let key = TableKey {
                pk: KeyScalar::String(function_key),
                sk: Some(KeyScalar::String(alias_name)),
            };
            Ok((key, item))
        }
    }
}
