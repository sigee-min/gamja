use super::{
    Arc, AuthorityTerm, ConsensusEngine, ControllerCommand, ControllerStore, HookDlqEntry,
    OutboxEventRecord, ProposeError,
};
use crate::store::{HookTarget, PinnedEvent};
use hooks::{HookError, engine::DeliveryProgress};

type Propose = dyn Fn(ControllerCommand) -> Result<(), ProposeError> + Send + Sync;

#[derive(Clone)]
pub(super) struct OutboxProgress {
    pub(super) store: Arc<ControllerStore>,
    pub(super) seq: u64,
    pub(super) source: String,
    pub(super) active: Arc<dyn Fn() -> bool + Send + Sync>,
    pub(super) propose: Arc<Propose>,
}

impl OutboxProgress {
    pub(super) fn new(
        consensus: &Arc<ConsensusEngine>,
        authority: AuthorityTerm,
        record: &OutboxEventRecord,
    ) -> Self {
        let guard = consensus.clone();
        let consensus = consensus.clone();
        Self {
            active: Arc::new(move || guard.require_leader_term(authority).is_ok()),
            store: consensus.store().clone(),
            seq: record.seq,
            source: record.event.source.clone(),
            propose: Arc::new(move |cmd| {
                consensus.require_leader_term(authority)?;
                consensus.propose(cmd)?.into_result()?;
                Ok(())
            }),
        }
    }

    pub(super) async fn admit(&self, record: &OutboxEventRecord) -> model::Result<()> {
        if record.seq != self.seq || record.event.source != self.source {
            return Err(model::Error::Conflict(
                "hook progress identity changed".into(),
            ));
        }
        let first = self.seq;
        if !self.store.hook_record_pinned(first) {
            let propose = self.propose.clone();
            tokio::task::spawn_blocking(move || propose(ControllerCommand::PinHookBatch { first }))
                .await
                .map_err(|_| {
                    model::Error::OutcomeUnknown("hook batch admission interrupted".into())
                })??;
        }
        self.store.verify_hook_pin(record)
    }

    fn target(&self, id: &str, incarnation: u64) -> HookTarget {
        HookTarget {
            seq: self.seq,
            source: self.source.clone(),
            hook_id: id.into(),
            incarnation,
        }
    }
}

impl DeliveryProgress for OutboxProgress {
    fn check_active(&self) -> hooks::error::Result<()> {
        if !(self.active)() {
            return Err(HookError::Internal(
                "outbox dispatch lost leadership".into(),
            ));
        }
        Ok(())
    }

    fn sequence(&self) -> Option<u64> {
        Some(self.seq)
    }

    fn completed(&self, id: &str, incarnation: u64) -> bool {
        self.store
            .hook_target_complete(&self.target(id, incarnation))
    }

    async fn commit(
        &self,
        id: &str,
        incarnation: u64,
        entry: &mut Option<HookDlqEntry>,
    ) -> hooks::error::Result<bool> {
        let target = Box::new(self.target(id, incarnation));
        let propose = self.propose.clone();
        self.check_active()?;
        let entry = if let Some(entry) = entry.take() {
            let pin =
                PinnedEvent::of(&entry.event).map_err(|e| HookError::Internal(e.to_string()))?;
            Some(entry.map_event(|_| pin))
        } else {
            None
        };
        let result = tokio::task::spawn_blocking(move || {
            propose(ControllerCommand::CompleteHookTarget {
                target,
                entry: entry.map(Box::new),
            })
        })
        .await;
        // The leader may have committed and lost the response. The marker
        // survives DLQ replay/removal, and the cursor subsumes older markers.
        if self.completed(id, incarnation) {
            return Ok(true);
        }
        Err(HookError::Internal(format!(
            "unconfirmed outbox target {id} at {}: {result:?}",
            self.seq
        )))
    }
}
