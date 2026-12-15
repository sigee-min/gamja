//! RDB owns SQL metadata and row durability. BranchStore and this adapter share
//! the same catalog, pin cache, overlay locks and reference codec.
use super::*;
use crate::{
    RdbEngine,
    catalog::{
        DatabaseMeta,
        codec::{CatalogRecord, decode_catalog_record, encode_catalog_record},
    },
};
use branch::{
    codec::{decode_ref, encode_branch_ref},
    view,
};
use contracts::{
    branch::*,
    rdb::RdbSessionContext,
    storage::{KvBatchOp, KvCommitStatus, encode_tkv1_ops},
    table::decision::{BranchPhase, BranchReservation},
};
use volume::{DEFAULT_KV_COMMIT_TIMEOUT, KvGuard};

pub struct RdbBranchAdapter<'a> {
    stack: Option<&'a str>,
    pub(super) engine: &'a RdbEngine,
    pub(super) session: &'a RdbSessionContext,
}

pub(super) fn db_name(id: &BranchId) -> &str {
    id.as_str().strip_prefix("rdb/").unwrap_or(id.as_str())
}

const CLONES: &[u8] = b"\x83rdb_sys/clone/";

fn clone_intent(id: &BranchId) -> Vec<u8> {
    [CLONES, id.as_bytes()].concat()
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
    // A crash can leave a durable template reservation before the child
    // database row exists. The catalog scan alone cannot exclude that child.
    pub(crate) fn check_no_pending_children(snap: &Snapshot, root: &DatabaseMeta) -> Result<()> {
        let mut cursor = None;
        loop {
            let page = snap.scan_prefix(CLONES, cursor.as_deref(), DELETE_BATCH_LIMIT)?;
            for (_, raw) in &page.entries {
                let CatalogRecord::Database(child) = decode_catalog_record(raw)? else {
                    return Err(Error::corruption("invalid SQL clone reservation"));
                };
                if child.parent_db_id == Some(root.db_id) {
                    return Err(Error::conflict("database has a pending clone"));
                }
            }
            let Some((last, _)) = page.entries.last() else {
                return Ok(());
            };
            cursor = Some(last.clone());
        }
    }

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
        Self::inspect_local(self.engine.store_router.as_ref(), None, id)?.ok_or(Error::NotFound)
    }

    /// The frame and clone intent are one physical slot. Check both in the
    /// durable batch, including when replaying a clone after a restart.
    pub(super) fn commit(
        &self,
        store: &Store,
        id: &BranchId,
        frame: Option<&[u8]>,
        intent: Option<&[u8]>,
        hold: Option<&BranchReservation>,
        ops: &[KvOp<'_>],
    ) -> Result<()> {
        let port = self.engine.store_router.durability_for_store(store)?;
        port.before_write(0)?;
        let key = bkeys::branch_meta_key(id);
        let pending = clone_intent(id);
        let stamp_key = BranchReservation::stamp_key(id);
        let previous = store
            .snapshot()?
            .get_with(&stamp_key, BranchReservation::decode)?;
        if frame.is_none()
            || (previous.is_none() && hold.is_some_and(|h| h.phase == BranchPhase::Creating))
        {
            self.engine.branch_frame_format.check_admission(hold)?;
            BranchReservation::check_install(id, previous.as_ref(), hold)?;
        } else if hold.is_some_and(|h| h.phase == BranchPhase::Deleting) {
            BranchReservation::check_release(
                id,
                previous.as_ref(),
                hold,
                previous
                    .as_ref()
                    .is_some_and(|s| s.phase == BranchPhase::Deleting),
            )?;
        } else if previous.as_ref() != hold
            && !(hold.is_none()
                && previous
                    .as_ref()
                    .is_some_and(|s| s.phase == BranchPhase::Deleting))
        {
            return Err(Error::conflict("SQL branch incarnation changed"));
        }
        let prior = previous
            .as_ref()
            .map(BranchReservation::encode)
            .transpose()?;
        let next = hold
            .filter(|h| Some(*h) != previous.as_ref())
            .map(BranchReservation::encode)
            .transpose()?;
        let mut writes = ops.to_vec();
        if let Some(bytes) = &next {
            writes.push(KvOp::Put(&stamp_key, bytes));
        }
        let ops = writes.as_slice();
        let guards = [
            prior.as_deref().map_or(KvGuard::Absent(&stamp_key), |v| {
                KvGuard::Equal(&stamp_key, v)
            }),
            frame.map_or(KvGuard::Absent(&key), |v| KvGuard::Equal(&key, v)),
            intent.map_or(KvGuard::Absent(&pending), |v| KvGuard::Equal(&pending, v)),
        ];
        let mut batch = Vec::with_capacity(guards.len() + ops.len());
        batch.extend(guards.iter().map(|g| match *g {
            KvGuard::Absent(k) => KvBatchOp::AssertAbsent(k),
            KvGuard::Equal(k, v) => KvBatchOp::AssertEq(k, v),
        }));
        batch.extend(ops.iter().map(|op| match *op {
            KvOp::Put(k, v) => KvBatchOp::Put(k, v),
            KvOp::Delete(k) => KvBatchOp::Delete(k),
        }));
        let applied = match port.commit_conditional_kv_ops(0, &encode_tkv1_ops(batch, 256)?)? {
            KvCommitStatus::Committed => true,
            KvCommitStatus::ConditionFailed => false,
            KvCommitStatus::Unbridged => {
                store.commit_kv_ops_checked(&guards, ops, DEFAULT_KV_COMMIT_TIMEOUT)?
            }
        };
        if !applied {
            return Err(Error::conflict("SQL branch frame or clone intent changed"));
        }
        port.after_commit(0, store.generation()?)
    }

    /// Under the shared catalog lock, reject collisions even with hidden
    /// clones and deleting frames. This local check cannot prove fleet absence.
    pub fn check_local_creation(
        router: &dyn crate::RdbStoreRouter,
        target: &Store,
        id: &BranchId,
    ) -> Result<()> {
        if Self::inspect_local(router, Some(target), id)?.is_some() {
            return Err(Error::conflict("branch slot occupied"));
        }
        Ok(())
    }

    /// Drain writes admitted before activation before certifying absence.
    /// The mount walk is entirely local and the lock never spans an RPC.
    pub fn inspect_quiescent(
        router: &dyn crate::RdbStoreRouter,
        id: &BranchId,
    ) -> Result<Option<(Arc<Store>, BranchRef)>> {
        let _catalog = bkeys::lock_catalog();
        Self::inspect_local(router, None, id)
    }

    pub fn inspect_local(
        router: &dyn crate::RdbStoreRouter,
        target: Option<&Store>,
        id: &BranchId,
    ) -> Result<Option<(Arc<Store>, BranchRef)>> {
        let stores = router.branch_stores()?;
        let mut found_target = false;
        let mut found = None;
        let key = bkeys::branch_meta_key(id);
        let intent = clone_intent(id);
        for store in &stores {
            if store.is_fenced() || store.is_draining() {
                return Err(Error::conflict("incomplete branch inventory"));
            }
            let here = target.is_some_and(|t| std::ptr::eq(t, store.as_ref()));
            if here && found_target || !here && target.is_some_and(|t| t.id() == store.id()) {
                return Err(Error::conflict("ambiguous branch target"));
            }
            found_target |= here;
            let snap = store.snapshot()?;
            let pending = snap.get(&intent)?.is_some();
            let Some(meta) = snap.get_with(&key, decode_ref)? else {
                if pending {
                    return Err(Error::conflict("clone intent without a branch frame"));
                }
                continue;
            };
            if meta.branch_id != *id || (pending && meta.status != BranchStatus::Deleted) {
                return Err(Error::corruption("invalid branch slot"));
            }
            if found.is_some() || (target.is_some() && !here) {
                return Err(Error::conflict("branch reserved on another store"));
            }
            found = Some((store.clone(), meta));
        }
        let current = router.branch_stores()?;
        if stores.is_empty()
            || (target.is_some() && !found_target)
            || stores.len() != current.len()
            || !stores.iter().zip(current).all(|(a, b)| Arc::ptr_eq(a, &b))
        {
            return Err(Error::conflict("branch store placement changed"));
        }
        Ok(found)
    }

    pub(crate) fn delete_selected(
        &self,
        req: &DeleteBranchReq,
        selected: Option<&DatabaseMeta>,
    ) -> Result<()> {
        req.validate()?;
        if self.stack.is_none() {
            bkeys::require_unmanaged(&req.branch_id)?;
        }
        if self.session.read_only {
            return Err(Error::Unauthorized);
        }
        let id = &req.branch_id;
        let mut _schema = self.engine.schema_guard.lock();
        let (store, mut meta) = self.locate(id)?;
        if let Some(stack) = self.stack {
            bkeys::verify_member(&store.snapshot()?, stack, &meta)?;
        }
        if matches!(meta.scope, BranchScope::Namespace(_)) {
            drop(_schema);
            self.upgrade_template(&store, id.as_str())?;
            _schema = self.engine.schema_guard.lock();
            let (current, upgraded) = self.locate(id)?;
            meta.scope = upgraded.scope.clone();
            if !Arc::ptr_eq(&current, &store) || upgraded != meta {
                return Err(Error::conflict("SQL lineage changed before delete"));
            }
            if let Some(stack) = self.stack {
                bkeys::verify_member(&store.snapshot()?, stack, &meta)?;
            }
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
        if selected.is_some() && db.as_ref() != selected {
            return Err(Error::conflict("database replaced before drop"));
        }
        if db.as_ref().is_some_and(|db| {
            db.branch_id.as_deref() != Some(id.as_str()) || db.parent_db_id != Some(root)
        }) {
            return Err(Error::conflict("database identity changed"));
        }
        let snapshot = store.snapshot()?;
        if snapshot.get(&clone_intent(id))?.is_some() || view::has_live_child(&snapshot, id)? {
            return Err(Error::conflict(
                "SQL branch has pending creation or children",
            ));
        }
        let stamp =
            snapshot.get_with(&BranchReservation::stamp_key(id), BranchReservation::decode)?;
        drop(snapshot);
        let authority = self.engine.branch_writer.as_deref();
        drop(_schema);
        let hold = match stamp.as_ref() {
            Some(row) if row.phase == BranchPhase::Creating && row.branch == id.as_str() => Some(
                authority
                    .ok_or(Error::FeatureNotActive)?
                    .reserve_release(row, store.id())?,
            ),
            Some(row)
                if row.phase == BranchPhase::Deleting && meta.status == BranchStatus::Deleted =>
            {
                let port = authority.ok_or(Error::FeatureNotActive)?;
                if port
                    .branch_decision(contracts::table::decision::BranchDecision::Read(
                        row.branch.clone(),
                    ))?
                    .as_ref()
                    != Some(row)
                {
                    return Err(Error::conflict("SQL release lost authority"));
                }
                Some(row.clone())
            }
            _ => None,
        };
        let schema = self.engine.schema_guard.lock();
        let (current, observed) = self.locate(id)?;
        if !Arc::ptr_eq(&current, &store)
            || observed != meta
            || self.database(name)? != src
            || self
                .engine
                .catalog
                .get_database(cluster, db_name(id))
                .map_err(Error::backend)?
                != db
        {
            return Err(Error::conflict("SQL branch changed during release"));
        }
        let key = bkeys::branch_meta_key(id);
        let lock = store_commit_lock(&store);
        let writer = lock.lock();
        let pin = bkeys::branch_pin_key(meta.base_generation, id);
        let floor;
        let tombstone;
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
            let prior = snap.get(&key)?.ok_or(Error::NotFound)?;
            if decode_ref(prior.as_slice())? != meta {
                return Err(Error::conflict("SQL branch changed before deletion"));
            }
            meta.status = BranchStatus::Deleted;
            tombstone = encode_branch_ref(
                &meta,
                self.engine
                    .branch_frame_format
                    .write_format(meta.owner.as_ref())?,
            )?;
            self.commit(
                &store,
                id,
                Some(prior.as_slice()),
                None,
                hold.as_ref(),
                &[KvOp::Put(&key, &tombstone)],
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
            id,
            Some(&tombstone),
            None,
            hold.as_ref(),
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
        self.commit(&store, id, Some(&tombstone), None, hold.as_ref(), &ops)?;
        drop((_overlay, _catalog, _writer, schema));
        if let Some((row, port)) = hold.as_ref().zip(authority) {
            row.successor(BranchPhase::Vacant)?
                .publish(port, Some(row))?;
        }
        Ok(())
    }

    // Persist a hidden catalog reservation, generation pin and SQL clone intent
    // in one batch. Retry uses the original OID and cut even after a restart.
    fn reserve(
        &self,
        req: &CreateBranchReq,
        src: &DatabaseMeta,
        store: &Store,
        intent: &[u8],
        hold: Option<&BranchReservation>,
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
        Self::inspect_local(self.engine.store_router.as_ref(), Some(store), id)?;
        let snap = store.snapshot()?;
        let key = bkeys::branch_meta_key(id);
        if let Some(meta) = snap.get_with(&key, decode_ref)? {
            if snap
                .get_with(&BranchReservation::stamp_key(id), BranchReservation::decode)?
                .as_ref()
                != hold
            {
                return Err(Error::conflict(
                    "pending clone belongs to another incarnation",
                ));
            }
            if let Some(stack) = self.stack {
                bkeys::verify_member(&snap, stack, &meta)?;
            }
            if meta.branch_id == *id
                && meta.scope == req.scope
                && meta.owner == req.owner
                && meta.parent_branch == req.parent_branch
                && meta.status == BranchStatus::Deleted
                && let Some(CatalogRecord::Database(db)) =
                    snap.get_with(intent, decode_catalog_record)?
                && db.cluster_id == *cluster
                && db.branch_id.as_deref() == Some(id.as_str())
                && db.name == db_name(id)
                && db.base_snapshot_seq == meta.base_generation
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
        let encoded = encode_branch_ref(
            &meta,
            self.engine
                .branch_frame_format
                .write_format(meta.owner.as_ref())?,
        )?;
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
        if let Err(err) = self.commit(store, id, None, None, hold, &ops) {
            cache.note_pin_deleted();
            return Err(err);
        }
        Ok((meta, db))
    }
}

impl BranchPort for RdbBranchAdapter<'_> {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        self.engine
            .branch_frame_format
            .write_format(req.owner.as_ref())?;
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
        let root = src.parent_db_id.unwrap_or(src.db_id);
        let target = self
            .engine
            .store_for_database(root)
            .map_err(Error::backend)?;
        let writer = self.engine.branch_writer.as_deref();
        drop(_schema);
        let hold = if let Some(port) = writer {
            let mut lineage = encode_catalog_record(&CatalogRecord::Database(src.clone()))?;
            if let Some(stack) = self.stack {
                lineage.extend_from_slice(stack.as_bytes());
            }
            port.reserve_install(req, target.id(), &lineage)?
        } else {
            None
        };
        let schema = self.engine.schema_guard.lock();
        if self.database(name)? != src {
            return Err(Error::conflict("SQL source changed"));
        }
        let store = self
            .engine
            .pin_store_for_database(root)
            .map_err(Error::backend)?;
        if !Arc::ptr_eq(&store, &target) {
            return Err(Error::conflict("SQL placement changed"));
        }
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
        let (mut meta, db) = self.reserve(req, &src, &store, &intent, hold.as_ref())?;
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
        let key = bkeys::branch_meta_key(id);
        let snap = store.snapshot()?;
        let frame = snap.get(&key)?.ok_or(Error::NotFound)?;
        let pending = snap.get(&intent)?.ok_or(Error::NotFound)?;
        if decode_ref(frame.as_slice())? != meta
            || !matches!(decode_catalog_record(pending.as_slice())?, CatalogRecord::Database(saved) if saved == db)
        {
            return Err(Error::conflict("SQL clone reservation changed"));
        }
        drop(snap);
        meta.status = BranchStatus::Active;
        let encoded = encode_branch_ref(
            &meta,
            self.engine
                .branch_frame_format
                .write_format(meta.owner.as_ref())?,
        )?;
        {
            let lock = store_commit_lock(&store);
            let _writer = lock.lock();
            let _catalog = bkeys::lock_catalog();
            let _overlay = bkeys::lock_overlay(id);
            self.commit(
                &store,
                id,
                Some(frame.as_slice()),
                Some(pending.as_slice()),
                hold.as_ref(),
                &[KvOp::Put(&key, &encoded), KvOp::Delete(&intent)],
            )?;
        }
        drop(schema);
        if let Some((hold, port)) = hold.as_ref().zip(writer) {
            hold.successor(BranchPhase::Live)?
                .publish(port, Some(hold))?;
        }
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
        self.delete_selected(req, None)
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
    fn branch_frame_format(&self) -> Result<BranchFrameFormat> {
        Ok(self.engine.branch_frame_format.current())
    }
}
