use super::{
    DatabaseMeta, DmlTableCtx, PendingInboundFkChecks, RdbEngine, RdbError, RdbResult, RdbValue,
    TableMeta, constraints, table_row_key,
};

pub(crate) enum MergeRow<'a> {
    ReleaseTransfers(&'a crate::storage::branch_io::DeltaCut),
    Delete,
    Claim(&'a [RdbValue]),
}

impl RdbEngine {
    /// Apply a typed, already materialized row through ordinary SQL DML.
    pub(crate) fn stage_merge_row(
        &self,
        session: &contracts::rdb::RdbSessionContext,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        pk: &[RdbValue],
        row: MergeRow<'_>,
        pending_fks: &mut PendingInboundFkChecks,
    ) -> RdbResult<()> {
        let tx_id = session
            .tx_id
            .ok_or_else(|| RdbError::internal("missing merge transaction"))?;
        let statement = self.statement_session(session, true, true)?;
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;
        let inbound_fks = if matches!(row, MergeRow::Claim(_)) {
            Vec::new()
        } else {
            constraints::resolve_inbound_fks(&self.catalog, db.db_id, tbl, &indexes)?
        };
        let types = tbl
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect::<Vec<_>>();
        let missing_values = self.missing_defaults(tbl);
        let ctx = DmlTableCtx {
            tx_id,
            db,
            root_db_id: db.db_id,
            tbl,
            col_types: &types,
            missing_values: &missing_values,
            indexes: &indexes,
            inbound_fks: &inbound_fks,
        };
        let pk = crate::storage::keys::encode_order_key(pk);
        let key = table_row_key(db.db_id, tbl.table_oid, &pk);
        if let MergeRow::Claim(values) = row {
            self.validate_row_constraints(&statement, &ctx, values, &[])?;
            if self.compute_pk_bytes(&ctx, values)? != pk {
                return Err(RdbError::internal("merge primary key mismatch"));
            }
            self.find_conflict_row(&ctx, &key, values, None)?;
            self.stage_insert(&ctx, &key, &pk, values)?;
        } else if let Some(raw) = self.read_kv_in_tx(Some(tx_id), db, db.db_id, &key, None)? {
            let old = crate::storage::tuple::decode_tuple(
                &raw,
                &types,
                &missing_values,
                self.slab.as_ref(),
            )?;
            if let MergeRow::ReleaseTransfers(cut) = row {
                // Leave unrelated rows fully visible until their ordinary page.
                let mut transfer = false;
                for (index, _) in
                    constraints::collect_unique_btree_keys(&ctx, &old, &Default::default())?
                {
                    if cut
                        .transferred(&index, &pk)
                        .map_err(RdbError::from_model_error)?
                    {
                        transfer = true;
                        break;
                    }
                }
                if !transfer {
                    return Ok(());
                }
            }
            self.delete_row_in_tx(&ctx, &key, &pk, &raw, &old, pending_fks)?;
        }
        Ok(())
    }

    pub(crate) fn validate_merge_inbound_fks(
        &self,
        session: &contracts::rdb::RdbSessionContext,
        db: &DatabaseMeta,
        pending_fks: &PendingInboundFkChecks,
    ) -> RdbResult<()> {
        let tx_id = session
            .tx_id
            .ok_or_else(|| RdbError::internal("missing merge transaction"))?;
        let statement = self.statement_session(session, true, true)?;
        self.validate_pending_inbound_fks(&statement, db, db.db_id, tx_id, pending_fks)
    }
}
