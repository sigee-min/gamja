use super::{
    Arc, AuthorityTerm, ConsensusEngine, ControllerCommand, ControllerStore, HookDlqEntry,
    OutboxEventRecord, ProposeError,
};
use crate::store::HookTarget;
use hooks::{HookError, engine::DeliveryProgress};

type Propose = dyn Fn(ControllerCommand) -> Result<(), ProposeError> + Send + Sync;

#[derive(Clone)]
pub(super) struct OutboxProgress {
    pub(super) store: Arc<ControllerStore>,
    pub(super) seq: u64,
    pub(super) source: String,
    pub(super) propose: Arc<Propose>,
}

impl OutboxProgress {
    pub(super) fn new(
        consensus: &Arc<ConsensusEngine>,
        authority: AuthorityTerm,
        record: &OutboxEventRecord,
    ) -> Self {
        let consensus = consensus.clone();
        Self {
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

    pub(super) async fn admit(&self) -> model::Result<()> {
        let first = self.seq;
        if !self.store.hook_record_pinned(first) {
            let propose = self.propose.clone();
            tokio::task::spawn_blocking(move || propose(ControllerCommand::PinHookBatch { first }))
                .await
                .map_err(|_| {
                    model::Error::OutcomeUnknown("hook batch admission interrupted".into())
                })??;
        }
        Ok(())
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
        let entry = entry.take();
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
