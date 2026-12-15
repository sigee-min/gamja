//! Durable drop visibility and publication ordering across engines sharing a Store.
use super::*;
use crate::engine::split::gsi;
use contracts::table::TABLE_KEY_PREFIX;
use parking_lot::RwLock;
use volume::Snapshot;

pub(in crate::engine) fn dropping_key(id: TableId) -> Result<Vec<u8>> {
    keys::global_meta_key(&[b"dropping/".as_slice(), &id.get().to_be_bytes()].concat())
}

pub(in crate::engine) fn check_visible(snap: &Snapshot, id: TableId) -> Result<()> {
    check_drop(snap, id)?;
    crate::engine::platform_migration::check_migration(snap, id, false)
}

pub(in crate::engine) fn check_drop(snap: &Snapshot, id: TableId) -> Result<()> {
    publication::check_id(snap, id)?;
    let key = dropping_key(id)?;
    if snap.may_contain_key(&key) && snap.get_with(&key, |_| Ok(()))?.is_some() {
        return Err(Error::NotFound);
    }
    Ok(())
}

/// A drop may retire pins under its own reservation. Ordinary maintenance
/// must pass the normal visibility fence before touching the slab.
#[derive(Clone, Copy)]
pub(in crate::engine) enum Retirement<'a> {
    Maintenance(&'a WriteContext),
    Drop(&'a WriteContext, &'a DeleteTablePlan),
}

impl<'a> Retirement<'a> {
    pub(in crate::engine) fn context(self) -> &'a WriteContext {
        match self {
            Self::Maintenance(ctx) | Self::Drop(ctx, _) => ctx,
        }
    }

    pub(in crate::engine) fn verify(self, snap: &Snapshot) -> Result<()> {
        match self {
            Self::Maintenance(ctx) => check_drop(snap, ctx.table_id),
            Self::Drop(_, plan) => plan.verify_current(snap),
        }
    }
}

pub(in crate::engine) struct DeleteTablePlan {
    scope: DeleteScope,
    marker: Vec<u8>,
    incarnation: [u8; 8],
    pub(super) local_schema_key: Vec<u8>,
    global_id_key: Vec<u8>,
    global_name_key: Vec<u8>,
    global_generation_key: Vec<u8>,
}

impl DeleteTablePlan {
    pub(super) fn new(
        schema: &TableSchema,
        local_schema_key: Vec<u8>,
        scope: DeleteScope,
    ) -> Result<Self> {
        Ok(Self {
            scope,
            marker: dropping_key(schema.id)?,
            incarnation: schema.incarnation.to_be_bytes(),
            global_name_key: global_table_name_key(&schema.name)?,
            global_id_key: global_table_id_key(schema.id)?,
            global_generation_key: global_table_generation_key(schema.id)?,
            local_schema_key,
        })
    }

    pub(super) fn check_scope(&self, snap: &Snapshot, schema: &TableSchema) -> Result<()> {
        match &self.scope {
            DeleteScope::Publication(attempt) => attempt.verify(snap, schema)?,
            _ => publication::check_id(snap, schema.id)?,
        }
        if matches!(self.scope, DeleteScope::HiddenOnly)
            && snap.get(&self.global_name_key)?.as_deref()
                == Some(&schema.id.get().to_be_bytes()[..])
        {
            return Err(Error::Conflict(
                format!(
                    "cannot drop active generation table {} for '{}'",
                    schema.id.get(),
                    schema.name
                )
                .into(),
            ));
        }
        Ok(())
    }

    pub(super) fn stage_catalog_delete(
        &self,
        tx: &mut write_tx::TableWriteTx,
        table_id: TableId,
    ) -> Result<()> {
        // A damaged cursor must never hide an undeleted row or release intent.
        let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
        if snap.get(&self.marker)?.is_some() {
            let remaining = snap.scan_prefix(&keys::table_prefix(table_id)?, None, 2)?;
            if remaining.entries.len() != 1 || remaining.entries[0].0 != self.local_schema_key {
                return Err(Error::corruption("drop cursor skipped table keys"));
            }
            tx.delete(&self.marker)?;
        }
        if let DeleteScope::Publication(attempt) = &self.scope {
            let snap = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
            let schema = snap
                .get_with(&self.local_schema_key, decode_persisted_table_schema)?
                .ok_or(Error::NotFound)?;
            attempt.verify(snap, &schema)?;
            attempt.release(tx, &schema, contracts::table::decision::Outcome::Commit)?;
        }
        tx.delete(&self.local_schema_key)?;
        tx.delete(&self.global_id_key)?;
        if tx.get(&self.global_generation_key)?.is_some() {
            tx.delete(&self.global_generation_key)?;
        }
        if tx.get(&self.global_name_key)?.as_deref() == Some(&table_id.get().to_be_bytes()[..]) {
            tx.delete(&self.global_name_key)?;
        }
        Ok(())
    }

    pub(super) fn mark(&self, tx: &mut write_tx::TableWriteTx, cursor: &[u8]) -> Result<()> {
        tx.put(
            &self.marker,
            &[self.incarnation.as_slice(), cursor].concat(),
        )
    }

    fn verify_current(&self, snap: &Snapshot) -> Result<()> {
        let current = snap
            .get_with(&self.local_schema_key, decode_persisted_table_schema)?
            .ok_or(Error::NotFound)?;
        if current.incarnation.to_be_bytes() != self.incarnation {
            return Err(Error::Conflict("table replaced before drop".into()));
        }
        self.check_scope(snap, &current)
    }

    pub(super) fn resume(&self, snap: &Snapshot, prefix: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(raw) = snap.get(&self.marker)? else {
            self.verify_current(snap)?;
            return Ok(None);
        };
        let cursor = raw
            .strip_prefix(self.incarnation.as_slice())
            .ok_or_else(|| Error::corruption("drop incarnation mismatch"))?;
        if !cursor.is_empty() && !cursor.starts_with(prefix) {
            return Err(Error::corruption("drop cursor outside table"));
        }
        Ok(Some(cursor.to_vec()))
    }
}

// Independent TableEngine handles can share one primary Store but have distinct
// combiners. Take this barrier last, only through publication. Ordinary commits
// run concurrently. Writer fencing across primary changes belongs to the port.
static PUBLICATION: [RwLock<()>; 256] = [const { RwLock::new(()) }; 256];

fn parse_checkpoint(saved: &[u8]) -> Result<(&[u8; 8], &[u8; 32], &[u8])> {
    let (count, rest) = saved
        .split_first_chunk::<8>()
        .ok_or_else(|| Error::corruption("short drop cursor"))?;
    let (digest, key) = rest
        .split_first_chunk::<32>()
        .ok_or_else(|| Error::corruption("short drop digest"))?;
    Ok((count, digest, key))
}

impl TableEngine {
    pub(super) fn replay_drop(
        &self,
        ctx: &WriteContext,
        prefix: &[u8],
        progress: &[u8],
        releases: &[u8],
    ) -> Result<()> {
        // A progress record disarms *all* staged intents until the source delete.
        let snap = self.store.snapshot()?;
        if let Some(saved) = snap.get(progress)? {
            let (count, digest, key) = parse_checkpoint(&saved)?;
            let raw = snap
                .get(key)?
                .ok_or_else(|| Error::corruption("missing drop source"))?;
            if !key.starts_with(prefix) || drop_digest(count, key, &raw).as_bytes() != digest {
                return Err(Error::corruption("drop source changed"));
            }
            drop(snap);
            self.drop_manifest(
                ctx,
                key,
                &raw,
                progress,
                releases,
                u64::from_be_bytes(*count),
            )?;
        } else {
            drop(snap);
        }
        self.drain_drop_releases(ctx, releases)
    }

    pub(in crate::engine) fn publication_barrier(&self) -> &'static RwLock<()> {
        &PUBLICATION[usize::from(self.store.id()[0])]
    }

    pub(in crate::engine) fn validate_and_release_snapshot(
        &self,
        ctx: &WriteContext,
        tx: &mut write_tx::TableWriteTx,
    ) -> Result<Snapshot> {
        let before = tx.snapshot_ref().ok_or(TableConflict::SnapshotReleased)?;
        if ctx.kind == WriteOpKind::DeleteTable {
            let now = self.store.snapshot()?;
            crate::engine::platform_migration::check_migration(&now, ctx.table_id, true)?;
            gsi::check_write(&now, ctx.table_id)?;
            let marker = dropping_key(ctx.table_id)?;
            unchanged(before, &now, &marker)?;
            unchanged(before, &now, &publication::id_key(ctx.table_id)?)?;
            let key = keys::meta_key(ctx.table_id, b"schema")?;
            unchanged(before, &now, &key)?;
            let finalizing = tx.staged_table_ops().any(|(k, put)| !put && k == key);
            let unfenced = before.get(&marker)?.is_none();
            if !unfenced {
                // Compare both halves of the manifest transition. A peer can
                // finish the entire manifest between snapshots, returning the
                // checkpoint to absent while leaving the fence unchanged.
                let progress = keys::meta_key(ctx.table_id, b"drop_progress")?;
                unchanged(before, &now, &progress)?;
                for (source, put) in tx.staged_table_ops() {
                    if !put && ColdManifestKind::from_key(source).is_some() {
                        unchanged(before, &now, source)?;
                    }
                    if put && source == progress {
                        let saved = tx
                            .get(&progress)?
                            .ok_or_else(|| Error::corruption("missing staged checkpoint"))?;
                        let (_, _, key) = parse_checkpoint(&saved)?;
                        unchanged(before, &now, key)?;
                    }
                }
            }
            if finalizing && unfenced {
                // A different handle could have inserted a row or spilled an
                // inline value since planning. Compare the entire bounded page
                // under the exclusive publication barrier before deleting it.
                let prefix = keys::table_prefix(ctx.table_id)?;
                let limit = tx.staged_len().min(volume::tree::MAX_SCAN);
                let current = now.scan_prefix(&prefix, None, limit)?;
                if current.next_cursor.is_some()
                    || current.entries != before.scan_prefix(&prefix, None, limit)?.entries
                {
                    return Err(Error::Conflict("table changed during inline drop".into()));
                }
            }
            if finalizing || unfenced {
                let schema = before
                    .get_with(&key, decode_persisted_table_schema)?
                    .ok_or(Error::NotFound)?;
                unchanged(before, &now, &global_table_name_key(&schema.name)?)?;
            }
            tx.drop_snapshot();
            return Ok(now);
        }
        let settling = publication::validate_catalog_write(self, ctx, tx, before)?;
        // Overlay commits can change schemas without advancing the tree generation.
        // Keep only fixed-size fingerprints so publication needs one read permit
        // even when every other permit is occupied by concurrent callers.
        let capture = |id| -> Result<_> {
            let key = keys::meta_key(id, b"schema")?;
            let digest = before.get_with(&key, |raw| Ok(blake3::hash(raw)))?;
            // The final digest comparison fences both decisions. Without an
            // exact schema match, retain both lifecycle checks.
            let schema = self.schema_catalog.verified_schema(id, digest);
            let check_migration = schema.as_ref().is_none_or(|s| s.is_platform_managed());
            let split = if schema.as_ref().is_none_or(|s| s.has_async_gsi()) {
                let state = keys::meta_key(id, gsi::STATE)?;
                let generation = before.get(&state)?;
                Some((state, generation))
            } else {
                None
            };
            Ok((id, key, digest, check_migration, split))
        };
        let primary = (ctx.table_id.get() != 0)
            .then(|| capture(ctx.table_id))
            .transpose()?;
        // A peer engine can retire or replace the operation after admission.
        // Compare its exact fence under the publication barrier, including
        // when the split is also creating or revising the schema.
        let fence = if matches!(
            ctx.kind,
            WriteOpKind::SplitImport
                | WriteOpKind::SplitSeal
                | WriteOpKind::CreateTable
                | WriteOpKind::UpdateTableSchema
        ) {
            let key = keys::meta_key(ctx.table_id, b"split_state")?;
            let digest = before.get_with(&key, |raw| Ok(blake3::hash(raw)))?;
            Some((key, digest))
        } else {
            None
        };
        let mut secondary = Vec::new();
        // Include secondary tables in multi-table batches, skipping global metadata.
        let mut last = ctx.table_id;
        for (key, _) in tx.staged_table_ops() {
            if let Some((bytes, _)) = key[TABLE_KEY_PREFIX.len()..].split_first_chunk::<8>() {
                let id = TableId(u64::from_be_bytes(*bytes));
                if id.get() != 0 && id != last && id != ctx.table_id {
                    secondary.push(capture(id)?);
                    last = id;
                }
            }
        }
        let migration = tx.migration.take();
        tx.drop_snapshot();
        let now = self.store.snapshot()?;
        if let Some((key, expected)) = fence
            && now.get_with(&key, |raw| Ok(blake3::hash(raw)))? != expected
        {
            return Err(Error::Conflict(
                "split ownership changed before commit".into(),
            ));
        }
        for (id, key, expected, check_migration, split) in primary.into_iter().chain(secondary) {
            if let Some((state, generation)) = split {
                if now.get(&state)?.as_deref() != generation.as_deref() {
                    return Err(Error::conflict("GSI generation changed before commit"));
                }
                if ctx.kind == WriteOpKind::SplitSeal
                    && tx.staged_table_ops().any(|(key, _)| key == state)
                {
                    Self::ensure_settled_prefix(&now, &keys::row_prefix(id)?)?;
                }
                if ctx.kind != WriteOpKind::SplitSeal && generation.is_some() {
                    gsi::check_write(&now, id)?;
                }
            }
            if let Some(permit) = &migration {
                check_drop(&now, id)?;
                permit.validate(self, &now, id)?;
            } else {
                if !settling || id != ctx.table_id {
                    check_drop(&now, id)?;
                }
                if check_migration {
                    crate::engine::platform_migration::check_migration(&now, id, true)?;
                }
            }
            if now.get_with(&key, |raw| Ok(blake3::hash(raw)))? != expected {
                return Err(Error::Conflict(
                    "table lifecycle changed before commit".into(),
                ));
            }
        }
        Ok(now)
    }
}

pub(super) fn unchanged(before: &Snapshot, now: &Snapshot, key: &[u8]) -> Result<()> {
    let same = before.get_with(key, |old| {
        Ok(now.get_with(key, |new| Ok(old == new))? == Some(true))
    })?;
    if match same {
        Some(equal) => equal,
        None => now.get_with(key, |_| Ok(()))?.is_none(),
    } {
        return Ok(());
    }
    Err(Error::Conflict(
        "table lifecycle changed before commit".into(),
    ))
}
