//! RDB owns SQL metadata and row durability. BranchStore and this adapter share
//! the same catalog, pin cache, overlay locks and reference codec.
mod creation;
mod deletion;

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
    table::decision::{BranchDecision, BranchPhase, BranchReservation},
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

pub(super) fn require_db_scope(scope: &BranchScope) -> Result<&str> {
    match scope {
        BranchScope::Database(name) => Ok(name),
        _ => Err(Error::InvalidArgument("expected database scope".into())),
    }
}

fn root_id(db: &DatabaseMeta) -> u32 {
    db.parent_db_id.unwrap_or(db.db_id)
}

const CLONES: &[u8] = b"\x83rdb_sys/clone/";

fn clone_intent(id: &BranchId) -> Vec<u8> {
    [CLONES, id.as_bytes()].concat()
}

fn read_stamp(snap: &Snapshot, id: &BranchId) -> Result<Option<BranchReservation>> {
    snap.get_with(&BranchReservation::stamp_key(id), BranchReservation::decode)
}

fn branch_pin_key(base: u64, id: &BranchId) -> Vec<u8> {
    pins::key(base, HistoryPinScope::Global, HistoryPinKind::Branch, id)
}

fn with_branch_locks<T>(store: &Store, id: &BranchId, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let lock = store_commit_lock(store);
    let _writer = lock.lock();
    let _catalog = bkeys::lock_catalog();
    let _overlay = bkeys::lock_overlay(id);
    f()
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
        ops::visit_raw_prefix(snap, CLONES, DELETE_BATCH_LIMIT, |_, raw| {
            let CatalogRecord::Database(child) = decode_catalog_record(raw)? else {
                return Err(Error::corruption("invalid SQL clone reservation"));
            };
            if child.parent_db_id == Some(root.db_id) {
                return Err(Error::conflict("database has a pending clone"));
            }
            Ok(())
        })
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

    pub(super) fn store_for_root(&self, root_db_id: u32, pin: bool) -> Result<Arc<Store>> {
        if pin {
            self.engine.pin_store_for_database(root_db_id)
        } else {
            self.engine.store_for_database(root_db_id)
        }
        .map_err(Error::backend)
    }

    fn root_database_store(
        &self,
        name: &str,
        err: &'static str,
    ) -> Result<(DatabaseMeta, Arc<Store>)> {
        let db = self.database(name)?;
        if db.parent_db_id.is_some() || db.branch_id.is_some() {
            return Err(Error::conflict(err));
        }
        let store = self.store_for_root(db.db_id, false)?;
        Ok((db, store))
    }

    /// The agent uses the SQL owner's routing and sequence domain, never a volume generation.
    pub fn stack_identity(&self, name: &str) -> Result<(u32, [u8; 16])> {
        let (db, store) = self.root_database_store(name, "stack requires a root database")?;
        Ok((db.db_id, store.id()))
    }

    pub fn stack_sequence(&self, name: &str, expected_store: [u8; 16]) -> Result<u64> {
        let (_, store) = self.root_database_store(name, "SQL stack placement changed")?;
        if store.id() != expected_store {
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

    fn get_database(&self, name: &str) -> Result<Option<DatabaseMeta>> {
        self.engine
            .catalog
            .get_database(&self.session.cluster, name)
            .map_err(Error::backend)
    }

    fn check_writable_branch(&self, id: &BranchId) -> Result<()> {
        if self.stack.is_none() {
            bkeys::require_unmanaged(id)?;
        }
        if self.session.read_only {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }

    fn verify_member(&self, snap: &Snapshot, meta: &BranchRef) -> Result<()> {
        self.stack
            .map_or(Ok(()), |s| bkeys::verify_member(snap, s, meta))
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

    fn locate_verified(&self, id: &BranchId) -> Result<(Arc<Store>, BranchRef)> {
        let (store, meta) = self.locate(id)?;
        self.verify_member(&store.snapshot()?, &meta)?;
        Ok((store, meta))
    }

    fn publish_phase(&self, hold: Option<&BranchReservation>, phase: BranchPhase) -> Result<()> {
        if let Some((row, port)) = hold.zip(self.engine.branch_writer.as_deref()) {
            row.successor(phase)?.publish(port, Some(row))?;
        }
        Ok(())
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
        let previous = read_stamp(&store.snapshot()?, id)?;
        let deleting = previous
            .as_ref()
            .is_some_and(|s| s.phase == BranchPhase::Deleting);
        let creating = previous.is_none() && hold.is_some_and(|h| h.phase == BranchPhase::Creating);
        if frame.is_none() || creating {
            if self.engine.branch_writer.is_some() && hold.is_none() {
                return Err(Error::conflict("branch reservation required"));
            }
            BranchReservation::check_install(id, previous.as_ref(), hold)?;
        } else if hold.is_some_and(|h| h.phase == BranchPhase::Deleting) {
            BranchReservation::check_release(id, previous.as_ref(), hold, deleting)?;
        } else if previous.as_ref() != hold && !(hold.is_none() && deleting) {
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
        fn kv_guard<'a>(key: &'a [u8], value: Option<&'a [u8]>) -> KvGuard<'a> {
            value.map_or(KvGuard::Absent(key), |v| KvGuard::Equal(key, v))
        }
        let guards = [
            kv_guard(&stamp_key, prior.as_deref()),
            kv_guard(&key, frame),
            kv_guard(&pending, intent),
        ];
        let mut batch = Vec::with_capacity(guards.len() + ops.len());
        batch.extend(guards.iter().map(|g| match *g {
            KvGuard::Absent(k) => KvBatchOp::AssertAbsent(k),
            KvGuard::Equal(k, v) => KvBatchOp::AssertEq(k, v),
        }));
        toast::push_kv_ops(&mut batch, ops);
        let applied = match port.commit_conditional_kv_ops(
            0,
            &encode_tkv1_ops(batch, 256)?,
            &mut contracts::slab::CommitGuards::new(),
        )? {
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

    /// Serialize the inventory check with local catalog mutations.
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

    pub(crate) fn validate_database_branch(&self, db: &DatabaseMeta) -> Result<()> {
        if let Some(id) = db.branch_id.as_deref() {
            let store = self.store_for_root(root_id(db), false)?;
            let id = BranchId::parse(id)?;
            let meta = view::get_branch_from_snapshot(&store.snapshot()?, &id)?;
            if meta.branch_id != id
                || db_name(&id) != db.name
                || !matches!(meta.scope, BranchScope::Database(_))
            {
                return Err(Error::conflict("invalid SQL TEMPLATE branch reference"));
            }
        }
        Ok(())
    }
}

impl BranchPort for RdbBranchAdapter<'_> {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        self.create(req)
    }

    fn get_branch(&self, id: &BranchId) -> Result<BranchRef> {
        let (_, meta) = self.locate_verified(id)?;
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
        self.diff_page(req, None)
    }
    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport> {
        self.merge_pass(req, MergePass::Apply, || Ok(()))
    }
    fn resolve_as_of(&self, point: AsOfPoint) -> Result<u64> {
        let db = self.database(&self.session.database)?;
        let store = self.store_for_root(root_id(&db), false)?;
        resolve(&store.snapshot()?, point)
    }
}
