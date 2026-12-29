//! Atomic schedule checkpoint and pending dispatch persistence.

use super::{EsmRow, PlatformFunctionMetadataStore, holds_lease};
use crate::{
    FunctionResult,
    esm::{EventSource, EventSourceMappingRecord, schedule::PendingScheduleDispatch},
};

impl PlatformFunctionMetadataStore {
    async fn with_leased_schedule<T: Default + Send + 'static>(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        now_ms: u64,
        apply: impl FnOnce(&Self, EsmRow) -> FunctionResult<T> + Send + 'static,
    ) -> FunctionResult<T> {
        let (namespace, uuid, owner) = (
            mapping.namespace.clone(),
            mapping.uuid.clone(),
            owner.to_owned(),
        );
        self.blocking(move |store| match store.read_esm_row(&namespace, &uuid)? {
            Some(row) if holds_lease(&row, &owner, now_ms) => apply(&store, row),
            _ => Ok(T::default()),
        })
        .await
    }

    pub async fn claim_schedule_slot(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        pending: &PendingScheduleDispatch,
    ) -> FunctionResult<bool> {
        let EventSource::Schedule(expected) = &mapping.source else {
            return Ok(false);
        };
        let revision = mapping.revision_id.clone();
        let checkpoint = expected.last_fired_ms;
        let pending = pending.clone();
        self.with_leased_schedule(
            mapping,
            owner,
            pending.claimed_at_ms,
            move |store, mut old| {
                if old.row.record.revision_id != revision || old.pending_schedule.is_some() {
                    return Ok(false);
                }
                let EventSource::Schedule(current) = &mut old.row.record.source else {
                    return Ok(false);
                };
                if current.last_fired_ms != checkpoint
                    || pending.slot_ms <= checkpoint
                    || pending.slot_ms > pending.claimed_at_ms
                {
                    return Ok(false);
                }
                current.last_fired_ms = pending.slot_ms;
                old.pending_schedule = Some(pending);
                // One conditional PutItem commits both the checkpoint and dispatch.
                store.put_esm_row(&old)
            },
        )
        .await
    }

    pub(crate) async fn pending_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        now_ms: u64,
    ) -> FunctionResult<Option<PendingScheduleDispatch>> {
        self.with_leased_schedule(mapping, owner, now_ms, |_, row| Ok(row.pending_schedule))
            .await
    }

    pub(crate) async fn complete_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        slot_ms: u64,
    ) -> FunctionResult<bool> {
        self.mutate_esm_row(&mapping.namespace, &mapping.uuid, move |row| {
            if row.pending_schedule.as_ref()?.slot_ms != slot_ms {
                return None;
            }
            row.pending_schedule = None;
            Some(true)
        })
        .await
    }
}
