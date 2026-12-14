//! Atomic schedule checkpoint and pending dispatch persistence.

use super::PlatformFunctionMetadataStore;
use crate::{
    FunctionResult,
    esm::{
        EventSource, EventSourceMappingRecord,
        schedule::{PendingScheduleDispatch, ScheduleSlotStore},
    },
};
use async_trait::async_trait;

#[async_trait]
impl ScheduleSlotStore for PlatformFunctionMetadataStore {
    async fn claim_schedule_slot(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        pending: &PendingScheduleDispatch,
    ) -> FunctionResult<bool> {
        let EventSource::Schedule(expected) = &mapping.source else {
            return Ok(false);
        };
        let (namespace, uuid, revision, owner, checkpoint, pending) = (
            mapping.namespace.clone(),
            mapping.uuid.clone(),
            mapping.revision_id.clone(),
            owner.to_owned(),
            expected.last_fired_ms,
            pending.clone(),
        );
        self.blocking(move |store| {
            let Some(mut old) = store.read_esm_row(&namespace, &uuid)? else {
                return Ok(false);
            };
            if !super::holds_lease(&old, &owner, pending.claimed_at_ms)
                || old.row.record.revision_id != revision
                || old.pending_schedule.is_some()
            {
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
        })
        .await
    }

    async fn pending_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        owner: &str,
        now_ms: u64,
    ) -> FunctionResult<Option<PendingScheduleDispatch>> {
        let (namespace, uuid, owner) = (
            mapping.namespace.clone(),
            mapping.uuid.clone(),
            owner.to_owned(),
        );
        self.blocking(move |store| {
            let Some(row) = store.read_esm_row(&namespace, &uuid)? else {
                return Ok(None);
            };
            Ok(if super::holds_lease(&row, &owner, now_ms) {
                row.pending_schedule
            } else {
                None
            })
        })
        .await
    }

    async fn complete_schedule_dispatch(
        &self,
        mapping: &EventSourceMappingRecord,
        slot_ms: u64,
    ) -> FunctionResult<bool> {
        let (namespace, uuid) = (mapping.namespace.clone(), mapping.uuid.clone());
        self.blocking(move |store| {
            store.retry(|| {
                let Some(mut row) = store.read_esm_row(&namespace, &uuid)? else {
                    return Ok(Some(false));
                };
                if row.pending_schedule.as_ref().map(|pending| pending.slot_ms) != Some(slot_ms) {
                    return Ok(Some(false));
                }
                row.pending_schedule = None;
                Ok(store.put_esm_row(&row)?.then_some(true))
            })
        })
        .await
    }
}
