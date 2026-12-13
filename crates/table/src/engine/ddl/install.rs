//! Stage catalog changes in the caller's transaction. The caller owns the initial split fence.
use super::*;
use write_tx::TableWriteTx;

impl TableEngine {
    pub(in crate::engine) fn stage_create(
        &self,
        tx: &mut TableWriteTx,
        schema: &TableSchema,
        generation: Option<&TableGeneration>,
        bind_name: bool,
        clock: &dyn Fn() -> u64,
    ) -> Result<()> {
        let encoded = encode_table_schema(schema)?;
        let global_id_key = global_table_id_key(schema.id)?;
        let global_name_key = global_table_name_key(&schema.name)?;
        let global_gen_key = global_table_generation_key(schema.id)?;
        let local_schema_key = keys::meta_key(schema.id, b"schema")?;
        let counters_key = keys::meta_key(schema.id, b"counters")?;
        let id_bytes = schema.id.get().to_be_bytes();
        let counters_bytes = TableCounters::default().encode();
        let watermark_key = table_id_watermark_key()?;

        if tx.get(&global_id_key)?.is_some() || (bind_name && tx.get(&global_name_key)?.is_some()) {
            return Err(TableConflict::TableAlreadyExists.into());
        }
        tx.put(&global_id_key, &encoded)?;
        if bind_name {
            tx.put(&global_name_key, &id_bytes)?;
        }
        if let Some(meta) = generation {
            let mut meta = meta.clone();
            if bind_name {
                meta.activated_at_ms = Some(clock());
            }
            tx.put(&global_gen_key, &meta.encode()?)?;
        }
        tx.put(&local_schema_key, &encoded)?;
        tx.put(&counters_key, &counters_bytes)?;
        if schema.stream_enabled() {
            stream_gen::record_stream_transition_tx(
                tx,
                schema.id,
                None,
                schema.stream_specification.as_ref(),
                clock(),
            )?;
        }
        // #889: the id watermark advances in the same commit that installs the table, so
        // the embedded `TableIdCatalog` never mints this id again, even after a drop.
        let watermark = match tx.get(&watermark_key)? {
            Some(raw) => decode_table_id_watermark(&raw)?,
            None => 0,
        };
        let advanced = TableIdCatalog::advance_watermark(watermark, schema.id);
        tx.put(&watermark_key, &advanced.to_be_bytes())?;
        Ok(())
    }

    pub(in crate::engine) fn initialize_created_indexes(&self, schema: &TableSchema) {
        for vidx in &schema.vector_indexes {
            let vidx_id = keys::deterministic_index_id(&vidx.name);
            self.spfresh_gen_state(schema.id, vidx_id).bump();
            self.vec_delta_tracker(schema.id, vidx_id).reset_unknown();
        }
    }

    pub(in crate::engine) fn stage_revision(
        &self,
        tx: &mut TableWriteTx,
        current: &TableSchema,
        next: &TableSchema,
        transition_ms: u64,
    ) -> Result<()> {
        let table_id = next.id;
        let encoded = encode_table_schema(next)?;
        let global_key = global_table_id_key(table_id)?;
        let local_key = keys::meta_key(table_id, b"schema")?;
        tx.put(&global_key, &encoded)?;
        tx.put(&local_key, &encoded)?;
        if current.stream_specification != next.stream_specification {
            stream_gen::record_stream_transition_tx(
                tx,
                table_id,
                current.stream_specification.as_ref(),
                next.stream_specification.as_ref(),
                transition_ms,
            )?;
        }
        Ok(())
    }
}
