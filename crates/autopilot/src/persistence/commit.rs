//! One lease-bound transaction for a snapshot or cursor advancement.
use super::*;
use contracts::table::{TransactWriteAction as Action, TransactWriteReq};
use std::num::NonZeroU64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitFence {
    pub holder_id: String,
    pub epoch: NonZeroU64,
    pub expires_at_ms: u64,
    pub revision: u64,
}

impl CommitFence {
    pub(super) fn new(
        lease: ReplicaLeaseRecord,
        revision: u64,
    ) -> std::result::Result<Self, String> {
        Ok(Self {
            holder_id: lease.holder_id,
            epoch: NonZeroU64::new(lease.fence_epoch).ok_or("invalid zero lease epoch")?,
            expires_at_ms: lease.expires_at_ms,
            revision,
        })
    }
}

#[derive(Clone, Copy)]
pub enum StateWrite<'a> {
    Snapshot(&'a PersistedEngineState),
    Cursor(u64),
}

impl PlatformTableAutopilotStore {
    pub(super) fn revision(item: &Item) -> std::result::Result<u64, String> {
        let revision = parse_u64_attr(item, "revision")?;
        if revision == 0 {
            return Err("corrupt zero autopilot revision".into());
        }
        Ok(revision)
    }

    /// Capture before fetching the initial tail or processing an event.
    pub fn capture_cursor(
        &self,
        expected: Option<u64>,
    ) -> std::result::Result<CommitFence, String> {
        let lease = self.active_lease(now_ms())?;
        let row = self.read_state(CURSOR_STATE_KEY)?;
        if row
            .as_ref()
            .map(|r| parse_u64_attr(r, "last_seq"))
            .transpose()?
            != expected
        {
            return Err("stale autopilot cursor".into());
        }
        CommitFence::new(
            lease,
            row.as_ref().map(Self::revision).transpose()?.unwrap_or(0),
        )
    }

    pub(super) fn decide_before(&self, actions: Vec<Action>, expiry: u64) -> Result<()> {
        let mut request = TransactWriteReq::untokenized(actions);
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)
            .map_err(|err| Error::backend_message(format!("autopilot transaction token: {err}")))?;
        let token = u128::from_le_bytes(bytes);
        request.client_request_token = Some(format!("autopilot-{token:032x}"));
        self.client.tables().transact_write_before(&request, expiry)
    }

    pub(super) fn commit_state(
        &self,
        fence: &CommitFence,
        write: StateWrite<'_>,
    ) -> std::result::Result<u64, String> {
        let epoch = fence.epoch.get();
        if self.usable_epoch() != Some(epoch) || self.holder_id != fence.holder_id {
            return Err("autopilot commit fenced".into());
        }
        let revision = fence
            .revision
            .checked_add(1)
            .ok_or("autopilot revision exhausted")?;
        let seq = match write {
            StateWrite::Snapshot(state) => {
                return self
                    .publish_records(
                        fence,
                        (
                            state.next_card_seq,
                            state.audit_checkpoint,
                            state.outbox.clone(),
                            &state.asks,
                            state.approval_window.clone(),
                        ),
                        state.cards.iter().map(records::Source::Owned),
                        state.prescriptions.iter().map(records::Source::Owned),
                        state.audit_entries.iter(),
                    )
                    .and_then(|outcome| outcome.into_result().map(|(revision, _)| revision));
            }
            StateWrite::Cursor(seq) => seq,
        };
        let key = CURSOR_STATE_KEY;
        let mut condition = records::cas(fence.revision);
        if fence.revision != 0 {
            condition.expression.push_str(" AND last_seq < :seq");
            condition
                .expr_attr_values
                .insert(":seq".into(), AttributeValue::N(seq.to_string()));
        }
        let item = BTreeMap::from([
            (STATE_PK_ATTR.into(), AttributeValue::S(key.into())),
            ("last_seq".into(), AttributeValue::N(seq.to_string())),
            ("revision".into(), AttributeValue::N(revision.to_string())),
            ("fence_epoch".into(), AttributeValue::N(epoch.to_string())),
            (
                "updated_at_ms".into(),
                AttributeValue::N(now_ms().to_string()),
            ),
        ]);
        self.fenced_put(fence, item, condition)
            .map_err(|e| format!("autopilot {key} commit failed: {e}"))?;
        Ok(revision)
    }
    pub(super) fn fenced_put(
        &self,
        fence: &CommitFence,
        item: Item,
        condition: ConditionExpr,
    ) -> Result<()> {
        self.fenced_actions(
            fence,
            vec![Action::Put {
                table_id: self.state_table,
                item,
                condition: Some(condition),
            }],
        )
    }

    pub(super) fn fenced_actions(
        &self,
        fence: &CommitFence,
        mut actions: Vec<Action>,
    ) -> Result<()> {
        let epoch = fence.epoch.get();
        let mut lease = self.owned_lease_condition(epoch);
        lease.expression.push_str(" AND expires_at_ms = :expiry");
        lease.expr_attr_values.insert(
            ":expiry".into(),
            AttributeValue::N(fence.expires_at_ms.to_string()),
        );
        actions.insert(
            0,
            Action::ConditionCheck {
                table_id: self.leases_table,
                key: TableKey {
                    pk: KeyScalar::String(ACTIVE_LEASE_KEY.into()),
                    sk: None,
                },
                condition: lease,
            },
        );
        self.decide_before(actions, fence.expires_at_ms)
    }
}
