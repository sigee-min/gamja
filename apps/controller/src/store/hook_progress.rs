use super::{ControllerCommand, ControllerStore, TypedKvCodec};
use contracts::events::HookUpsertRequest;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRegistration {
    // The identity is (hook id, creation revision). Existing rows predate
    // tracking and belong to generation zero of their own id.
    #[serde(default)]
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
    pub fn hook_registrations(&self) -> (u64, Vec<Arc<HookRegistration>>) {
        let snap = self.snapshot.load();
        (
            snap.topology.meta.domain_revisions.hooks,
            snap.ops.hooks.values().cloned().collect(),
        )
    }

    pub fn hook_record_pinned(&self, seq: u64) -> bool {
        self.snapshot.load().ops.hook_batch.get(&seq).is_some()
    }

    pub fn hook_dispatch_batch(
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

    pub fn hook_target_complete(&self, target: &HookTarget) -> bool {
        let snap = self.snapshot.load();
        target.seq <= snap.topology.meta.outbox_dispatch_cursor
            || snap.ops.hook_outcomes.get(target).is_some()
    }
}

// The version travels with the command, never with local startup state. Thus
// replaying a pre-upgrade log produces the same (id, 0) as loading its rows.
// Keep this storage metadata out of client command digests.
#[derive(Serialize, Deserialize)]
pub(super) struct LoggedCommand<C> {
    #[serde(default, skip_serializing_if = "is_unversioned")]
    pub hook_identity_version: u8,
    #[serde(flatten)]
    pub command: C,
}

fn is_unversioned(v: &u8) -> bool {
    *v == 0
}

impl<C> LoggedCommand<C> {
    pub const CODEC: TypedKvCodec<Self> = TypedKvCodec::new("corrupt logged controller command");
}

impl ControllerCommand {
    pub(super) fn logged(&self) -> LoggedCommand<&Self> {
        LoggedCommand {
            command: self,
            hook_identity_version: u8::from(self.registers_hooks()),
        }
    }

    fn registers_hooks(&self) -> bool {
        match self {
            Self::UpsertHook { .. } => true,
            Self::Batch { commands } => commands.iter().any(Self::registers_hooks),
            Self::Deduplicated(d) => d.command.registers_hooks(),
            _ => false,
        }
    }
}
