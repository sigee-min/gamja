//! Convert pre-Database SQL TEMPLATE references on first writable access.
//! Engine open must remain lazy until the controller assigns catalog table IDs.
use super::{RdbBranchAdapter, State, bkeys, store_commit_lock};
use branch::{codec::encode_branch_rewrite, view::get_branch_from_snapshot};
use contracts::branch::{BranchId, BranchScope, BranchStatus};
use contracts::table::decision::BranchPhase;
use model::{Error, Result};
use volume::{KvOp, Store};

impl RdbBranchAdapter<'_> {
    pub(crate) fn upgrade_database(&self, db: &crate::catalog::DatabaseMeta) -> Result<()> {
        if let Some(id) = db.branch_id.as_deref() {
            let store = self
                .engine
                .store_for_database(db.parent_db_id.unwrap_or(db.db_id))
                .map_err(Error::backend)?;
            self.upgrade_template(&store, id)?;
        }
        Ok(())
    }

    pub(super) fn upgrade_template(&self, store: &Store, name: &str) -> Result<()> {
        let id = BranchId::parse(name)?;
        let prior = get_branch_from_snapshot(&store.snapshot()?, &id)?;
        let BranchScope::Namespace(destination) = &prior.scope else {
            return Ok(());
        };
        let _schema = self.engine.schema_guard.lock();
        let child = self.database(destination)?;
        let mismatch = || Error::conflict("unverified SQL TEMPLATE lineage");
        let root = child.parent_db_id.ok_or_else(mismatch)?;
        if name != format!("rdb/{destination}")
            || prior.branch_id != id
            || prior.status != BranchStatus::Active
            || child.name != *destination
            || child.cluster_id != self.session.cluster
            || child.branch_id.as_deref() != Some(name)
            || child.base_snapshot_seq != prior.base_generation
            || self
                .engine
                .pin_store_for_database(root)
                .map_err(Error::backend)?
                .id()
                != store.id()
        {
            return Err(mismatch());
        }
        let databases = self
            .engine
            .catalog
            .list_databases(&child.cluster_id)
            .map_err(Error::backend)?;
        if !databases.iter().any(|db| {
            db.db_id == root
                && db.cluster_id == child.cluster_id
                && db.branch_id.is_none()
                && db.parent_db_id.is_none()
        }) {
            return Err(mismatch());
        }
        let mut sources = databases.iter().filter(|db| {
            db.cluster_id == child.cluster_id
                && db.db_id != child.db_id
                && match &prior.parent_branch {
                    Some(parent) => {
                        db.branch_id.as_deref() == Some(parent.as_str())
                            && db.parent_db_id == Some(root)
                    }
                    None => db.db_id == root && db.branch_id.is_none() && db.parent_db_id.is_none(),
                }
        });
        let source = sources.next().ok_or_else(mismatch)?;
        if sources.next().is_some() {
            return Err(mismatch());
        }
        // The child and source come from the checked catalog. No session
        // identity becomes a branch owner. Release schema before the RPC.
        let authority = self.engine.branch_writer.as_deref();
        drop(_schema);
        let hold = if let Some(port) = authority {
            use crate::catalog::codec::{CatalogRecord, encode_catalog_record};
            let mut lineage = encode_catalog_record(&CatalogRecord::Database(child.clone()))?;
            lineage.extend(encode_catalog_record(&CatalogRecord::Database(
                source.clone(),
            ))?);
            port.reserve_existing(&prior, store.id(), &lineage)?
        } else {
            None
        };
        let schema = self.engine.schema_guard.lock();
        if self.database(destination)? != child
            || &self.database(&source.name)? != source
            || self
                .engine
                .pin_store_for_database(root)
                .map_err(Error::backend)?
                .id()
                != store.id()
        {
            return Err(mismatch());
        }
        let lock = store_commit_lock(store);
        let _writer = lock.lock();
        let _catalog = bkeys::lock_catalog();
        let _overlay = bkeys::lock_overlay(&id);
        let snap = store.snapshot()?;
        let key = bkeys::branch_meta_key(&id);
        let frame = snap.get(&key)?.ok_or(Error::NotFound)?;
        let (mut meta, format) = branch::codec::decode_ref_with_format(frame.as_slice())?;
        if meta.scope == BranchScope::Database(source.name.clone()) {
            return Ok(());
        }
        if meta != prior
            || snap
                .get_with(
                    &bkeys::branch_pin_key(meta.base_generation, &id),
                    State::decode,
                )?
                .is_none()
            || snap
                .get_with(&bkeys::branch_state_key(&id), State::decode)?
                .is_none()
        {
            return Err(mismatch());
        }
        self.engine
            .branch_frame_format
            .check_admission(hold.as_ref())?;
        meta.scope = BranchScope::Database(source.name.clone());
        let encoded = encode_branch_rewrite(
            &meta,
            format,
            self.engine
                .branch_frame_format
                .write_format(meta.owner.as_ref())?,
        )?;
        self.commit(
            store,
            &id,
            Some(frame.as_slice()),
            None,
            hold.as_ref(),
            &[KvOp::Put(&key, &encoded)],
        )?;
        drop((_overlay, _catalog, _writer, schema));
        if let Some((install, port)) = hold.as_ref().zip(authority) {
            install
                .successor(BranchPhase::Live)?
                .publish(port, Some(install))?;
        }
        Ok(())
    }
}
