//! The controller outbox is consumed in order, one record at a time. Keep
//! the last outcome until its cursor is durable. A reservation survives even
//! when the process dies before the first backend call.
use super::{AutopilotEngine, AutopilotError};
use crate::{ActionTier, PlatformTableAutopilotStore, Tier1Action, persistence::CommitFence};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effect {
    pub id: String,
    pub intent_digest: String,
    pub action: Tier1Action,
    pub rollback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    InFlight(Vec<Effect>),
    Completed,
    Skipped(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub stream: String,
    pub seq: u64,
    pub outcome: Outcome,
}

pub(crate) struct Dispatch {
    pub store: Arc<PlatformTableAutopilotStore>,
    pub fence: CommitFence,
    pub event: Event,
    pub blocked: bool,
}

impl Dispatch {
    pub fn reserve(&mut self, action: &Tier1Action, rollback: bool) -> Result<(), String> {
        if self.blocked {
            return Err("outcome_unknown".into());
        }
        self.blocked = true;
        let Outcome::InFlight(effects) = &mut self.event.outcome else {
            return Err("invalid effect state".into());
        };
        let id = format!("{}/{}/{}", self.event.stream, self.event.seq, effects.len());
        let bytes = serde_json::to_vec(&(&id, action, rollback)).map_err(|e| e.to_string())?;
        effects.push(Effect {
            id,
            intent_digest: blake3::hash(&bytes).to_hex().to_string(),
            action: action.clone(),
            rollback,
        });
        self.fence.revision = self.store.reserve_effect(&self.fence, &self.event)?;
        self.blocked = false;
        Ok(())
    }
}

impl AutopilotEngine {
    pub fn outbox_event(&self) -> Option<&Event> {
        self.outbox.as_ref()
    }

    pub fn outbox_replay(&self, previous: u64, seq: u64) -> Result<bool, AutopilotError> {
        self.require_leader()?;
        let Some(event) = &self.outbox else {
            return Ok(false);
        };
        if let Outcome::InFlight(effects) = &event.outcome {
            return Err(AutopilotError::Unavailable(format!(
                "outcome_unknown: authoritative receipts required for {:?}",
                effects.iter().map(|e| &e.id).collect::<Vec<_>>()
            )));
        }
        if event.seq > previous && event.seq != seq {
            return Err(AutopilotError::Unavailable(
                "unacknowledged outbox outcome".into(),
            ));
        }
        Ok(event.seq >= seq)
    }

    pub fn skip_outbox(
        &mut self,
        previous: u64,
        seq: u64,
        reason: &str,
    ) -> Result<(), AutopilotError> {
        if self.outbox_replay(previous, seq)? {
            return Ok(());
        }
        self.begin_mutation()?;
        self.audit.append(
            super::now_ms(),
            "autopilot:subscriber",
            ActionTier::Tier0ReadOnly,
            format!("controller/{seq}"),
            reason,
        );
        self.outbox = Some(Event {
            stream: "controller".into(),
            seq,
            outcome: Outcome::Skipped(reason.to_owned()),
        });
        self.persist_engine_state()
    }
}
