use super::{
    DatabaseMeta, DmlTableCtx, RdbEngine, RdbError, RdbResult, RdbValue, ReplaceRowInput,
    TableMeta, table_row_key,
};

impl RdbEngine {
    /// Apply a typed, already materialized row through ordinary SQL DML.
    pub(crate) fn stage_merge_row(
        &self,
        session: &contracts::rdb::RdbSessionContext,
        db: &DatabaseMeta,
        tbl: &TableMeta,
        pk: &[RdbValue],
        row: Option<&[RdbValue]>,
    ) -> RdbResult<()> {
        let tx_id = session
            .tx_id
            .ok_or_else(|| RdbError::internal("missing merge transaction"))?;
        let statement = self.statement_session(session, true, true)?;
        let indexes = self
            .catalog
            .list_indexes_for_table(db.db_id, tbl.table_oid)?;
        let types = tbl
            .columns
            .iter()
            .map(|c| c.col_type.clone())
            .collect::<Vec<_>>();
        let ctx = DmlTableCtx {
            tx_id,
            db,
            root_db_id: db.db_id,
            tbl,
            col_types: &types,
            indexes: &indexes,
        };
        let pk = crate::storage::keys::encode_order_key(pk);
        let key = table_row_key(db.db_id, tbl.table_oid, &pk);
        if let Some(values) = row {
            self.validate_row_constraints(&statement, &ctx, values, &[])?;
            if self.compute_pk_bytes(&ctx, values)? != pk {
                return Err(RdbError::internal("merge primary key mismatch"));
            }
        }
        if let Some(raw) = self.read_kv_in_tx(Some(tx_id), db, db.db_id, &key, None)? {
            let old = crate::storage::tuple::decode_tuple(&raw, &types, self.slab.as_ref())?;
            if let Some(values) = row {
                self.replace_row_in_tx(
                    &ctx,
                    ReplaceRowInput {
                        old_row_key: &key,
                        old_pk: &pk,
                        old_bytes: &raw,
                        old_vals: &old,
                        new_vals: values,
                    },
                )?;
            } else {
                self.delete_row_in_tx(&ctx, &key, &pk, &raw, &old)?;
            }
        } else if let Some(values) = row {
            if self.find_conflict_row(&ctx, &key, values)?.is_some() {
                return Err(RdbError::unique_violation("merge unique key collision"));
            }
            self.stage_insert(&ctx, &key, &pk, values)?;
        }
        Ok(())
    }
}
