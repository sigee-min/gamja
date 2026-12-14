//! RDB owns SQL metadata and row durability. BranchStore and this adapter share
//! the same catalog, pin cache, overlay locks and reference codec.
use super::*;
use crate::{
    RdbEngine,
    catalog::{
        DatabaseMeta,
        codec::{CatalogRecord, decode_catalog_record, encode_catalog_record},
    },
    storage::commit_rdb_kv_ops_durable,
};
use branch::{
    codec::{decode_ref, encode_branch_ref},
    view,
};
use contracts::{branch::*, rdb::RdbSessionContext};

pub struct RdbBranchAdapter<'a> {
    stack: Option<&'a str>,
    pub(super) engine: &'a RdbEngine,
    pub(super) session: &'a RdbSessionContext,
}

pub(super) fn db_name(id: &BranchId) -> &str {
    id.as_str().strip_prefix("rdb/").unwrap_or(id.as_str())
}

fn clone_intent(id: &BranchId) -> Vec<u8> {
    [b"\x83rdb_sys/clone/".as_slice(), id.as_bytes()].concat()
}

fn resolve(snap: &Snapshot, point: AsOfPoint) -> Result<u64> {
    let latest = read_persisted_commit_seq_snap(snap)?;
    let generation = match point {
        AsOfPoint::Latest => return Ok(latest),
        AsOfPoint::TimestampMs(ms) => timestamp_sequence(snap, ms)?,
        AsOfPoint::Generation(seq) => seq,
    };
    if generation > latest
        || (generation < latest
            && min_active_pin_generation(snap)?.is_none_or(|min| generation < min))
    {
        return Err(Error::NotFound);
    }
    Ok(generation)
}

impl<'a> RdbBranchAdapter<'a> {
    pub fn new(engine: &'a RdbEngine, session: &'a RdbSessionContext) -> Self {
        Self {
            engine,
            session,
            stack: None,
        }
    }

    /// Bind SQL clone reservation and cleanup to the saga incarnation.
    pub fn for_stack(mut self, stack: &'a str) -> Self {
        self.stack = Some(stack);
        self
    }

    /// The agent uses the SQL owner's routing and sequence domain, never a volume generation.
    pub fn stack_identity(&self, name: &str) -> Result<(u32, [u8; 16])> {
        let db = self.database(name)?;
        if db.parent_db_id.is_some() || db.branch_id.is_some() {
            return Err(Error::conflict("stack requires a root database"));
        }
        let store = self
            .engine
            .store_for_database(db.db_id)
            .map_err(Error::backend)?;
        Ok((db.db_id, store.id()))
    }

    pub fn stack_sequence(&self, name: &str, expected_store: [u8; 16]) -> Result<u64> {
        let db = self.database(name)?;
        let store = self
            .engine
            .store_for_database(db.db_id)
            .map_err(Error::backend)?;
        if store.id() != expected_store || db.parent_db_id.is_some() || db.branch_id.is_some() {
            return Err(Error::conflict("SQL stack placement changed"));
        }
        read_persisted_commit_seq_snap(&store.snapshot()?)
    }

    pub(super) fn database(&self, name: &str) -> Result<DatabaseMeta> {
        self.engine
            .catalog
            .require_database(&self.session.cluster, name)
            .map_err(Error::backend)
    }

    pub(crate) fn pending_clone(&self, id: &BranchId) -> Result<bool> {
        let (store, meta) = self.locate(id)?;
        Ok(meta.status == BranchStatus::Deleted
            && store
                .snapshot()?
                .get_with(&clone_intent(id), decode_catalog_record)?
                .is_some())
    }

    fn locate(&self, id: &BranchId) -> Result<(Arc<Store>, BranchRef)> {
        for store in self.engine.store_router.all_stores() {
            let snap = store.snapshot()?;
            if let Some(meta) = snap.get_with(&bkeys::branch_meta_key(id), decode_ref)? {
                return Ok((store, meta));
            }
        }
        Err(Error::NotFound)
    }

    pub(super) fn commit(&self, store: &Store, ops: &[KvOp<'_>]) -> Result<()> {
        let port = self.engine.store_router.durability_for_store(store)?;
        commit_rdb_kv_ops_durable(store, port.as_ref(), 0, ops)
    }

    // Persist a hidden catalog reservation, generation pin and SQL clone intent
    // in one batch. Retry uses the original OID and cut even after a restart.
    fn reserve(
        &self,
        req: &CreateBranchReq,
        src: &DatabaseMeta,
        store: &Store,
        intent: &[u8],
    ) -> Result<(BranchRef, DatabaseMeta)> {
        let id = &req.branch_id;
        let cluster = &self.session.cluster;
        let oid = self
            .engine
            .catalog
            .alloc_oid(cluster)
            .map_err(Error::backend)?;
        let lock = store_commit_lock(store);
        let _writer = lock.lock();
        let _catalog = bkeys::lock_catalog();
        let _overlay = bkeys::lock_overlay(id);
        let snap = store.snapshot()?;
        let key = bkeys::branch_meta_key(id);
        if let Some(meta) = snap.get_with(&key, decode_ref)? {
            if let Some(stack) = self.stack {
                bkeys::verify_member(&snap, stack, &meta)?;
            }
            if meta.scope == req.scope
                && meta.owner == req.owner
                && meta.parent_branch == req.parent_branch
                && meta.status == BranchStatus::Deleted
                && let Some(CatalogRecord::Database(db)) =
                    snap.get_with(intent, decode_catalog_record)?
                && db.cluster_id == *cluster
                && db.parent_db_id == Some(src.parent_db_id.unwrap_or(src.db_id))
            {
                return Ok((meta, db));
            }
            return Err(Error::conflict("branch id is reserved"));
        }
        let point = req.as_of.unwrap_or_default();
        let (base, cutoff) =
            if let Some(parent) = req.parent_branch.as_ref().filter(|p| !p.is_main()) {
                let parent_meta = view::get_branch_from_snapshot(&snap, parent)?;
                if !point.is_latest() || parent_meta.status != BranchStatus::Active {
                    return Err(Error::conflict("invalid parent cut"));
                }
                (
                    parent_meta.base_generation,
                    read_branch_state_snap(&snap, parent)?.last_overlay_gen,
                )
            } else {
                (resolve(&snap, point)?, 0)
            };
        let now = now_ms();
        let meta = BranchRef {
            branch_id: id.clone(),
            parent_branch: req.parent_branch.clone(),
            scope: req.scope.clone(),
            base_generation: base,
            base_timestamp_ms: match point {
                AsOfPoint::TimestampMs(t) => t,
                _ => now,
            },
            created_at_ms: now,
            overlay_key_count: 0,
            status: BranchStatus::Deleted,
            owner: req.owner.clone(),
        };
        let db = DatabaseMeta {
            db_id: oid,
            cluster_id: cluster.clone(),
            name: db_name(id).into(),
            owner: self.session.user.clone(),
            parent_db_id: Some(src.parent_db_id.unwrap_or(src.db_id)),
            branch_id: Some(id.to_string()),
            base_snapshot_seq: base,
            extensions: src.extensions.clone(),
            created_at_ms: now,
        };
        let record = encode_catalog_record(&CatalogRecord::Database(db.clone()))?;
        let encoded = encode_branch_ref(&meta, self.branch_frame_format()?)?;
        let state = State {
            base_main_write_gen: base,
            base_target_overlay_gen: cutoff,
            last_overlay_gen: 0,
        }
        .encode();
        let pin = bkeys::branch_pin_key(base, id);
        let sk = bkeys::branch_state_key(id);
        let mut ops = vec![
            KvOp::Put(&key, &encoded),
            KvOp::Put(&sk, &state),
            KvOp::Put(&pin, &state),
            KvOp::Put(intent, &record),
        ];
        let member_key = bkeys::member_key(&meta);
        let identity;
        if let Some(stack) = self.stack {
            identity = bkeys::member_identity(stack, &meta, &[])?;
            ops.push(KvOp::Put(&member_key, &identity));
        }
        let edge = view::child_edge(&meta);
        if let Some(edge) = &edge {
            ops.push(KvOp::Put(edge, &[]));
        }
        if view::initialize_child_index(&snap)? {
            ops.push(KvOp::Put(view::CHILD_READY, &[]));
        }
        let stamp = timestamp_key(now, base);
        let bytes = base.to_be_bytes();
        if point.is_latest() && src.branch_id.is_none() {
            ops.push(KvOp::Put(&stamp, &bytes));
        }
        if branch::should_stamp_ready_marker(&snap)? {
            ops.push(KvOp::Put(
                bkeys::HIST_GEN_MARKER,
                &bkeys::HIST_GEN_MARKER_VALUE,
            ));
        }
        let cache = pin_cache_for_store(store.id());
        cache.note_pin_created();
        if let Err(err) = self.commit(store, &ops) {
            cache.note_pin_deleted();
            return Err(err);
        }
        Ok((meta, db))
    }
}

impl BranchPort for RdbBranchAdapter<'_> {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        if self.stack.is_none() {
            bkeys::require_unmanaged(&req.branch_id)?;
        }
        if self.session.read_only {
            return Err(Error::Unauthorized);
        }
        let BranchScope::Database(name) = &req.scope else {
            return Err(Error::InvalidArgument("expected database scope".into()));
        };
        let _schema = self.engine.schema_guard.lock();
        let cluster = &self.session.cluster;
        let cat = &self.engine.catalog;
        cat.ensure_bootstrap(cluster).map_err(Error::backend)?;
        let src = self.database(name)?;
        let id = &req.branch_id;
        if src.branch_id.as_deref()
            != req
                .parent_branch
                .as_ref()
                .filter(|p| !p.is_main())
                .map(BranchId::as_str)
        {
            return Err(Error::conflict("source database does not match parent"));
        }
        let store = self
            .engine
            .pin_store_for_database(src.parent_db_id.unwrap_or(src.db_id))
            .map_err(Error::backend)?;
        let intent = clone_intent(id);
        let existing = cat
            .get_database(cluster, db_name(id))
            .map_err(Error::backend)?;
        if existing
            .as_ref()
            .is_some_and(|db| db.branch_id.as_deref() != Some(id.as_str()))
        {
            return Err(Error::conflict("database exists"));
        }
        for other in self.engine.store_router.all_stores() {
            if other.id() != store.id()
                && other
                    .snapshot()?
                    .get_with(&bkeys::branch_meta_key(id), decode_ref)?
                    .is_some()
            {
                return Err(Error::conflict("branch exists on another shard"));
            }
        }
        let (mut meta, db) = self.reserve(req, &src, &store, &intent)?;
        if let Some(prior) = existing {
            if prior != db {
                return Err(Error::conflict("database changed during clone"));
            }
        } else {
            cat.clone_database_metadata(cluster, &src, &db)
                .map_err(Error::backend)?;
            if !cat.put_database_if_absent(&db).map_err(Error::backend)? {
                return Err(Error::conflict("database created concurrently"));
            }
        }
        meta.status = BranchStatus::Active;
        let encoded = encode_branch_ref(&meta, self.branch_frame_format()?)?;
        let lock = store_commit_lock(&store);
        let _writer = lock.lock();
        let _catalog = bkeys::lock_catalog();
        let _overlay = bkeys::lock_overlay(id);
        self.commit(
            &store,
            &[
                KvOp::Put(&bkeys::branch_meta_key(id), &encoded),
                KvOp::Delete(&intent),
            ],
        )?;
        Ok(meta)
    }

    fn get_branch(&self, id: &BranchId) -> Result<BranchRef> {
        let (store, meta) = self.locate(id)?;
        if let Some(stack) = self.stack {
            bkeys::verify_member(&store.snapshot()?, stack, &meta)?;
        }
        if meta.status == BranchStatus::Deleted {
            return Err(Error::NotFound);
        }
        Ok(meta)
    }

    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>> {
        let mut out = Vec::new();
        for store in self.engine.store_router.all_stores() {
            out.extend(view::list_branches_from_snapshot(
                &store.snapshot()?,
                scope,
            )?);
        }
        out.sort_by(|a, b| a.branch_id.cmp(&b.branch_id));
        Ok(out)
    }

    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()> {
        req.validate()?;
        if self.stack.is_none() {
            bkeys::require_unmanaged(&req.branch_id)?;
        }
        if self.session.read_only {
            return Err(Error::Unauthorized);
        }
        let _schema = self.engine.schema_guard.lock();
        let id = &req.branch_id;
        let (store, mut meta) = self.locate(id)?;
        if let Some(stack) = self.stack {
            bkeys::verify_member(&store.snapshot()?, stack, &meta)?;
        }
        if matches!(meta.scope, BranchScope::Namespace(_)) {
            self.upgrade_template(&store, id.as_str())?;
            meta = view::get_branch_from_snapshot(&store.snapshot()?, id)?;
        }
        let BranchScope::Database(name) = &meta.scope else {
            return Err(Error::InvalidArgument("expected database scope".into()));
        };
        let src = self.database(name)?;
        let root = src.parent_db_id.unwrap_or(src.db_id);
        if self
            .engine
            .pin_store_for_database(root)
            .map_err(Error::backend)?
            .id()
            != store.id()
        {
            return Err(Error::conflict("wrong database shard"));
        }
        let cluster = &self.session.cluster;
        let db = self
            .engine
            .catalog
            .get_database(cluster, db_name(id))
            .map_err(Error::backend)?;
        if db.as_ref().is_some_and(|db| {
            db.branch_id.as_deref() != Some(id.as_str()) || db.parent_db_id != Some(root)
        }) {
            return Err(Error::conflict("database identity changed"));
        }
        let key = bkeys::branch_meta_key(id);
        let lock = store_commit_lock(&store);
        let writer = lock.lock();
        let pin = bkeys::branch_pin_key(meta.base_generation, id);
        let floor;
        {
            let _catalog = bkeys::lock_catalog();
            let _overlay = bkeys::lock_overlay(id);
            let snap = store.snapshot()?;
            if view::has_live_child(&snap, id)? {
                return Err(Error::conflict("branch has children"));
            }
            let intent = clone_intent(id);
            if snap.get_with(&intent, decode_catalog_record)?.is_some() {
                return Err(Error::conflict("branch creation is pending"));
            }
            preflight::overlay(&snap, &bkeys::branch_overlay_prefix(id), false)?;
            preflight::overlay(&snap, &bkeys::branch_ohist_branch_prefix(id), true)?;
            floor = preflight::after_unpin(&snap, &pin)?;
            meta.status = BranchStatus::Deleted;
            self.commit(
                &store,
                &[KvOp::Put(
                    &key,
                    &encode_branch_ref(&meta, self.branch_frame_format()?)?,
                )],
            )?;
        }
        let cleanup = db
            .as_ref()
            .map(|db| {
                self.engine
                    .reclaim_database_storage(&writer, db)
                    .map(|indexes| (db, indexes))
            })
            .transpose()
            .map_err(Error::backend)?;
        let port = self.engine.store_router.durability_for_store(&store)?;
        let slab = self.engine.slab.as_ref();
        delete_overlay_prefix_with_toast(
            port.as_ref(),
            &store,
            &bkeys::branch_overlay_prefix(id),
            false,
            slab,
        )?;
        delete_overlay_prefix_with_toast(
            port.as_ref(),
            &store,
            &bkeys::branch_ohist_branch_prefix(id),
            true,
            slab,
        )?;
        self.commit(
            &store,
            &[
                KvOp::Delete(&pin),
                KvOp::Delete(&bkeys::branch_state_key(id)),
            ],
        )?;
        pin_cache_for_store(store.id()).note_pin_deleted();
        prune_unpinned_rdb_history_durable(&writer, &store, slab, port.as_ref(), floor)?;
        drop(writer);
        if let Some((db, indexes)) = cleanup {
            self.engine
                .delete_database_catalog(cluster, db, &indexes)
                .map_err(Error::backend)?;
        }
        let _writer = lock.lock();
        let _catalog = bkeys::lock_catalog();
        let _overlay = bkeys::lock_overlay(id);
        let edge = view::child_edge(&meta);
        let member_key = bkeys::member_key(&meta);
        let mut ops = vec![KvOp::Delete(&key), KvOp::Delete(&member_key)];
        if let Some(edge) = &edge {
            ops.push(KvOp::Delete(edge));
        }
        self.commit(&store, &ops)
    }

    fn diff_branches(&self, req: &DiffBranchReq) -> Result<DiffPage> {
        self.diff(req)
    }
    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        self.merge_pass(req, MergePass::Apply, || Ok(()))
    }
    fn resolve_as_of(&self, point: AsOfPoint) -> Result<u64> {
        let db = self.database(&self.session.database)?;
        let store = self
            .engine
            .store_for_database(db.parent_db_id.unwrap_or(db.db_id))
            .map_err(Error::backend)?;
        resolve(&store.snapshot()?, point)
    }
    fn adopt_legacy_owner(&self, id: &BranchId, owner: &BranchOwner) -> Result<()> {
        let (store, _) = self.locate(id)?;
        let lock = store_commit_lock(&store);
        let _writer = lock.lock();
        let _catalog = bkeys::lock_catalog();
        let _overlay = bkeys::lock_overlay(id);
        let mut meta = view::get_branch_from_snapshot(&store.snapshot()?, id)?;
        if !matches!(meta.scope, BranchScope::Database(_)) || meta.status != BranchStatus::Active {
            return Err(Error::NotFound);
        }
        if let Some(prior) = &meta.owner {
            return if prior == owner {
                Ok(())
            } else {
                Err(Error::conflict("owner mismatch"))
            };
        }
        meta.owner = Some(owner.clone());
        self.commit(
            &store,
            &[KvOp::Put(
                &bkeys::branch_meta_key(id),
                &encode_branch_ref(&meta, self.branch_frame_format()?)?,
            )],
        )
    }
    fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        Ok(self.engine.branch_frame_format.current())
    }
}
