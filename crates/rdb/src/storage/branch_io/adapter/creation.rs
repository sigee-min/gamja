//! Branch reservation, catalog clone publication, and activation.
use super::*;

impl RdbBranchAdapter<'_> {
    pub(super) fn create(&self, req: &CreateBranchReq) -> Result<BranchRef> {
        req.validate()?;
        self.check_writable_branch(&req.branch_id)?;
        let name = require_db_scope(&req.scope)?;
        let _schema = self.engine.schema_guard.lock();
        let cluster = &self.session.cluster;
        let cat = &self.engine.catalog;
        cat.ensure_bootstrap(cluster).map_err(Error::backend)?;
        let src = self.database(name)?;
        let id = &req.branch_id;
        let parent = req.parent_branch.as_ref().filter(|p| !p.is_main());
        if src.branch_id.as_deref() != parent.map(BranchId::as_str) {
            return Err(Error::conflict("source database does not match parent"));
        }
        let root = root_id(&src);
        let target = self.store_for_root(root, false)?;
        drop(_schema);
        let hold = if let Some(port) = self.engine.branch_writer.as_deref() {
            let mut lineage = encode_catalog_record(&CatalogRecord::Database(src.clone()))?;
            if let Some(stack) = self.stack {
                lineage.extend_from_slice(stack.as_bytes());
            }
            Some(port.reserve_install(req, target.id(), &lineage)?)
        } else {
            None
        };
        let schema = self.engine.schema_guard.lock();
        if self.database(name)? != src {
            return Err(Error::conflict("SQL source changed"));
        }
        let store = self.store_for_root(root, true)?;
        if !Arc::ptr_eq(&store, &target) {
            return Err(Error::conflict("SQL placement changed"));
        }
        let key = bkeys::branch_meta_key(id);
        let intent = clone_intent(id);
        let existing = self.get_database(db_name(id))?;
        if existing
            .as_ref()
            .is_some_and(|db| db.branch_id.as_deref() != Some(id.as_str()))
        {
            return Err(Error::conflict("database exists"));
        }
        // Persist a hidden catalog reservation, generation pin and SQL clone intent
        // in one batch. Retry uses the original OID and cut even after a restart.
        let oid = cat.alloc_oid(cluster).map_err(Error::backend)?;
        let (mut meta, db) = with_branch_locks(&store, id, || {
            Self::inspect_local(self.engine.store_router.as_ref(), Some(&store), id)?;
            let snap = store.snapshot()?;
            if let Some(meta) = snap.get_with(&key, decode_ref)? {
                if read_stamp(&snap, id)?.as_ref() != hold.as_ref() {
                    return Err(Error::conflict(
                        "pending clone belongs to another incarnation",
                    ));
                }
                self.verify_member(&snap, &meta)?;
                if meta.branch_id == *id
                    && meta.scope == req.scope
                    && meta.owner == req.owner
                    && meta.parent_branch == req.parent_branch
                    && meta.status == BranchStatus::Deleted
                    && let Some(CatalogRecord::Database(db)) =
                        snap.get_with(&intent, decode_catalog_record)?
                    && db.cluster_id == *cluster
                    && db.branch_id.as_deref() == Some(id.as_str())
                    && db.name == db_name(id)
                    && db.base_snapshot_seq == meta.base_generation
                    && db.parent_db_id == Some(root)
                {
                    return Ok((meta, db));
                }
                return Err(Error::conflict("branch id is reserved"));
            }
            let point = req.as_of.unwrap_or_default();
            let (base, cutoff) = if let Some(parent) = parent {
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
                parent_db_id: Some(root),
                branch_id: Some(id.to_string()),
                base_snapshot_seq: base,
                extensions: src.extensions.clone(),
                created_at_ms: now,
            };
            let record = encode_catalog_record(&CatalogRecord::Database(db.clone()))?;
            let encoded = encode_branch_ref(&meta)?;
            let state = State {
                base_main_write_gen: base,
                base_target_overlay_gen: cutoff,
                last_overlay_gen: 0,
            }
            .encode();
            let pin = branch_pin_key(base, id);
            let sk = bkeys::branch_state_key(id);
            let mut ops = vec![
                KvOp::Put(&key, &encoded),
                KvOp::Put(&sk, &state),
                KvOp::Put(&pin, &[]),
                KvOp::Put(&intent, &record),
            ];
            let member_key = bkeys::member_key(&meta);
            let identity;
            if let Some(stack) = self.stack {
                identity = bkeys::member_identity(stack, &meta, &pins::encode_scopes(true, &[]))?;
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
            if let Err(err) = self.commit(&store, id, None, None, hold.as_ref(), &ops) {
                cache.note_pin_deleted();
                return Err(err);
            }
            Ok((meta, db))
        })?;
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
        let encoded = encode_branch_ref(&meta)?;
        with_branch_locks(&store, id, || {
            self.commit(
                &store,
                id,
                Some(frame.as_slice()),
                Some(pending.as_slice()),
                hold.as_ref(),
                &[KvOp::Put(&key, &encoded), KvOp::Delete(&intent)],
            )
        })?;
        drop(schema);
        self.publish_phase(hold.as_ref(), BranchPhase::Live)?;
        Ok(meta)
    }
}
