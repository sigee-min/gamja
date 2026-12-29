use super::{ControllerCommand, ControllerStore, TypedKvCodec};
use contracts::events::{CloudEvent, HookUpsertRequest, OutboxEventRecord};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRegistration {
    /// Creation revision, preserved across edits.
    pub incarnation: u64,
    #[serde(flatten)]
    pub hook: HookUpsertRequest,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct HookTarget {
    pub seq: u64,
    pub source: String,
    pub hook_id: String,
    pub incarnation: u64,
}

/// Only this digest travels with a failure. Apply resolves the event from
/// the same immutable sequence that was admitted before delivery.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedEvent([u8; 32]);

impl PinnedEvent {
    pub fn of(event: &CloudEvent) -> model::Result<Self> {
        let bytes = TypedKvCodec::<CloudEvent>::new("invalid hook event").encode(event)?;
        Ok(Self(model::ChunkId::from_bytes(&bytes).0))
    }
}

impl HookTarget {
    pub(super) fn key(&self) -> Vec<u8> {
        // Outbox sequences are globally unique. Keep the sequence first for
        // range deletion, and length-prefix the variable-width source.
        [
            self.seq.to_be_bytes().as_slice(),
            &self.incarnation.to_be_bytes(),
            &(self.source.len() as u64).to_be_bytes(),
            self.source.as_bytes(),
            self.hook_id.as_bytes(),
        ]
        .concat()
    }
}

impl ControllerStore {
    /// Both the revision and all registrations come from one published snapshot.
    pub(crate) fn hook_registrations(&self) -> (u64, Vec<Arc<HookRegistration>>) {
        let snap = self.snapshot.load();
        (
            snap.topology.meta.domain_revisions.hooks,
            snap.ops.hooks.values().cloned().collect(),
        )
    }

    pub(crate) fn verify_hook_pin(&self, record: &OutboxEventRecord) -> model::Result<()> {
        let snap = self.snapshot.load();
        if !snap
            .ops
            .hook_batch
            .get(&record.seq)
            .is_some_and(|pin| pin.event == record.event)
        {
            return Err(model::Error::Conflict(
                "hook dispatch does not match pinned event".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn hook_record_pinned(&self, seq: u64) -> bool {
        self.snapshot.load().ops.hook_batch.get(&seq).is_some()
    }

    pub(crate) fn hook_dispatch_batch(
        &self,
        cursor: u64,
        limit: usize,
    ) -> model::Result<Vec<Arc<contracts::events::OutboxEventRecord>>> {
        let snap = self.snapshot.load();
        if snap.ops.hook_batch.is_empty() {
            return self.list_outbox_events(cursor, limit);
        }
        Ok(snap.ops.hook_batch.values().take(limit).cloned().collect())
    }

    pub(crate) fn hook_target_complete(&self, target: &HookTarget) -> bool {
        let snap = self.snapshot.load();
        target.seq <= snap.topology.meta.outbox_dispatch_cursor
            || snap.ops.hook_outcomes.get(target).is_some()
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct LoggedCommand<C> {
    // Only the leader can authorize a development URL at staging. Historical
    // entries without an explicit exception retain the strict policy.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub loopback_admitted: bool,
    #[serde(flatten)]
    pub command: C,
}

impl<C> LoggedCommand<C> {
    pub const CODEC: TypedKvCodec<Self> = TypedKvCodec::new("corrupt logged controller command");
}

impl ControllerCommand {
    pub(super) fn logged(&self, allow_loopback: bool) -> LoggedCommand<&Self> {
        LoggedCommand {
            command: self,
            loopback_admitted: allow_loopback
                && self.has_hook(&|hook| {
                    contracts::events::validate_hook_url(&hook.url).is_err()
                        && contracts::events::validate_hook_url_with_loopback(&hook.url, true)
                            .is_ok()
                }),
        }
    }

    fn has_hook(&self, matches: &impl Fn(&HookUpsertRequest) -> bool) -> bool {
        match self {
            Self::UpsertHook { hook, .. } => matches(hook),
            Self::Batch { commands } => commands.iter().any(|command| command.has_hook(matches)),
            Self::Deduplicated(d) => d.command.has_hook(matches),
            _ => false,
        }
    }
}
