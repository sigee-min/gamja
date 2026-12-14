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
        let (key, field, value) = match write {
            StateWrite::Snapshot(state) => (
                ENGINE_STATE_KEY,
                "payload",
                AttributeValue::B(serde_json::to_vec(state).map_err(|e| e.to_string())?),
            ),
            StateWrite::Cursor(seq) => (
                CURSOR_STATE_KEY,
                "last_seq",
                AttributeValue::N(seq.to_string()),
            ),
        };
        let mut condition = ConditionExpr {
            expression: "attribute_not_exists(state_key)".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        };
        if fence.revision != 0 {
            condition.expression = "revision = :revision".into();
            condition.expr_attr_values.insert(
                ":revision".into(),
                AttributeValue::N(fence.revision.to_string()),
            );
            if let StateWrite::Cursor(seq) = write {
                condition.expression.push_str(" AND last_seq < :seq");
                condition
                    .expr_attr_values
                    .insert(":seq".into(), AttributeValue::N(seq.to_string()));
            }
        }
        let item = BTreeMap::from([
            (STATE_PK_ATTR.into(), AttributeValue::S(key.into())),
            (field.into(), value),
            ("revision".into(), AttributeValue::N(revision.to_string())),
            ("fence_epoch".into(), AttributeValue::N(epoch.to_string())),
            (
                "updated_at_ms".into(),
                AttributeValue::N(now_ms().to_string()),
            ),
        ]);
        self.fenced_put(fence, item, condition)
            .map_err(|e| format!("autopilot {key} commit failed: {e}"))?;
        if let StateWrite::Snapshot(state) = write {
            self.sync_audit_entries(&state.audit_entries);
        }
        Ok(revision)
    }
    pub(super) fn fenced_put(
        &self,
        fence: &CommitFence,
        item: Item,
        condition: ConditionExpr,
    ) -> Result<()> {
        let epoch = fence.epoch.get();
        let mut lease = self.owned_lease_condition(epoch);
        lease.expression.push_str(" AND expires_at_ms = :expiry");
        lease.expr_attr_values.insert(
            ":expiry".into(),
            AttributeValue::N(fence.expires_at_ms.to_string()),
        );
        self.decide_before(
            vec![
                Action::ConditionCheck {
                    table_id: self.leases_table,
                    key: TableKey {
                        pk: KeyScalar::String(ACTIVE_LEASE_KEY.into()),
                        sk: None,
                    },
                    condition: lease,
                },
                Action::Put {
                    table_id: self.state_table,
                    item,
                    condition: Some(condition),
                },
            ],
            fence.expires_at_ms,
        )
    }
}
