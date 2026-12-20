//! Branch release fencing, overlay/history cleanup, and final deletion.
use super::*;

impl RdbBranchAdapter<'_> {
    pub(crate) fn delete_selected(
        &self,
        req: &DeleteBranchReq,
        selected: Option<&DatabaseMeta>,
    ) -> Result<()> {
        req.validate()?;
        self.check_writable_branch(&req.branch_id)?;
        let id = &req.branch_id;
        let _schema = self.engine.schema_guard.lock();
        let (store, mut meta) = self.locate_verified(id)?;
        let name = require_db_scope(&meta.scope)?;
        let src = self.database(name)?;
        let root = root_id(&src);
        if self.store_for_root(root, true)?.id() != store.id() {
            return Err(Error::conflict("wrong database shard"));
        }
        let db = self.get_database(db_name(id))?;
        if selected.is_some() && db.as_ref() != selected {
            return Err(Error::conflict("database replaced before drop"));
        }
        if db.as_ref().is_some_and(|db| {
            db.branch_id.as_deref() != Some(id.as_str()) || db.parent_db_id != Some(root)
        }) {
            return Err(Error::conflict("database identity changed"));
        }
        let intent = clone_intent(id);
        let snapshot = store.snapshot()?;
        if snapshot.get(&intent)?.is_some() || view::has_live_child(&snapshot, id)? {
            return Err(Error::conflict(
                "SQL branch has pending creation or children",
            ));
        }
        let stamp = read_stamp(&snapshot, id)?;
        drop(snapshot);
        let authority = self.engine.branch_writer.as_deref();
        drop(_schema);
        let hold = match stamp.as_ref() {
            Some(row) if row.phase == BranchPhase::Creating && row.branch == id.as_str() => {
                let port = authority.ok_or(Error::FeatureNotActive)?;
                Some(port.reserve_release(row, store.id())?)
            }
            Some(row)
                if row.phase == BranchPhase::Deleting && meta.status == BranchStatus::Deleted =>
            {
                let port = authority.ok_or(Error::FeatureNotActive)?;
                let decision = BranchDecision::Read(row.branch.clone());
                if port.branch_decision(decision)?.as_ref() != Some(row) {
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
            || self.get_database(db_name(id))? != db
        {
            return Err(Error::conflict("SQL branch changed during release"));
        }
        let key = bkeys::branch_meta_key(id);
        let lock = store_commit_lock(&store);
        let writer = lock.lock();
        let pin = branch_pin_key(meta.base_generation, id);
        let prefixes;
        let floor;
        let tombstone;
        {
            let _catalog = bkeys::lock_catalog();
            let _overlay = bkeys::lock_overlay(id);
            let snap = store.snapshot()?;
            if view::has_live_child(&snap, id)? {
                return Err(Error::conflict("branch has children"));
            }
            if snap.get_with(&intent, decode_catalog_record)?.is_some() {
                return Err(Error::conflict("branch creation is pending"));
            }
            prefixes = [
                (bkeys::branch_overlay_prefix(id), false),
                (bkeys::branch_ohist_branch_prefix(id), true),
            ];
            for (prefix, is_ohist) in &prefixes {
                preflight::overlay(&snap, prefix, *is_ohist)?;
            }
            floor = preflight::after_unpin(&snap, &pin)?;
            let prior = snap.get(&key)?.ok_or(Error::NotFound)?;
            if decode_ref(prior.as_slice())? != meta {
                return Err(Error::conflict("SQL branch changed before deletion"));
            }
            meta.status = BranchStatus::Deleted;
            tombstone = encode_branch_ref(&meta)?;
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
        for (prefix, is_ohist) in &prefixes {
            delete_overlay_prefix_with_toast(port.as_ref(), &store, prefix, *is_ohist, slab)?;
        }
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
                .delete_database_catalog(&self.session.cluster, db, &indexes)
                .map_err(Error::backend)?;
        }
        with_branch_locks(&store, id, || {
            let edge = view::child_edge(&meta);
            let member_key = bkeys::member_key(&meta);
            let mut ops = vec![KvOp::Delete(&key), KvOp::Delete(&member_key)];
            if let Some(edge) = &edge {
                ops.push(KvOp::Delete(edge));
            }
            self.commit(&store, id, Some(&tombstone), None, hold.as_ref(), &ops)
        })?;
        drop(schema);
        self.publish_phase(hold.as_ref(), BranchPhase::Vacant)
    }
}
