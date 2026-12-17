//! One real blocking operation at a time, with a bounded process-local result history.
use crate::model::{Job, MAX_JOB_DETAIL_BYTES};
use contracts::agent::CapacityAnalysisDto;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Analyze,
    Grow {
        device: u32,
        capacity: Option<u64>,
    },
    Join {
        candidate: usize,
        capacity: Option<u64>,
    },
    Drain,
    Handoff,
    Restart,
    Replace {
        device: u32,
        candidate: usize,
        capacity: Option<u64>,
    },
    Remove {
        device: u32,
    },
}
impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Analyze => "analyze",
            Self::Grow { .. } => "grow",
            Self::Join { .. } => "join",
            Self::Drain => "drain",
            Self::Handoff => "handoff",
            Self::Restart => "restart",
            Self::Replace { .. } => "replace",
            Self::Remove { .. } => "remove",
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub confirmation: String,
    pub command: Command,
}
#[derive(Default)]
pub struct Outcome {
    pub detail: String,
    pub analysis: Option<CapacityAnalysisDto>,
    pub submitted: bool,
}
#[derive(Default)]
pub(crate) struct Jobs {
    pub records: VecDeque<Job>,
    pub active: bool,
    next: u64,
}
impl Jobs {
    pub fn start(&mut self, name: &str) -> Result<Job> {
        if self.active {
            return Err(Error::Conflict(
                "another management operation is running".into(),
            ));
        }
        self.next = self
            .next
            .checked_add(1)
            .ok_or(Error::ResourceExhausted("job IDs exhausted".into()))?;
        self.active = true;
        let job = Job {
            id: self.next,
            name: name.into(),
            state: "running".into(),
            progress: None,
            detail: String::new(),
            updated_at_ms: crate::provider::now_ms(),
        };
        self.records.push_front(job.clone());
        self.records.truncate(16);
        Ok(job)
    }
    pub fn finish(&mut self, id: u64, result: Result<Outcome>) {
        if let Some(job) = self.records.iter_mut().find(|j| j.id == id) {
            let (state, detail) = match result {
                Ok(o) => (if o.submitted { "submitted" } else { "complete" }, o.detail),
                Err(e) => ("failed", e.to_string()),
            };
            job.state = state.into();
            job.detail = model::text::truncate_utf8_owned(&detail, MAX_JOB_DETAIL_BYTES);
            job.updated_at_ms = crate::provider::now_ms();
        }
        self.active = false;
    }
}

