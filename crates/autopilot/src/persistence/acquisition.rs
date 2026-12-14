//! Lease reservation and policy publication before exposing leadership.
use super::*;

impl ReplicaLeaseRecord {
    fn standby_outcome(&self) -> LeaseAcquireOutcome {
        if self.policy_init_epoch == 0 {
            LeaseAcquireOutcome::PendingPolicy
        } else {
            LeaseAcquireOutcome::Standby {
                holder_id: self.holder_id.clone(),
                fence_epoch: self.fence_epoch,
            }
        }
    }
}

impl PlatformTableAutopilotStore {
    /// Acquire or renew the active replica lease at `at_ms` using conditional CAS.
    pub fn try_become_leader(&self, at_ms: u64) -> Result<LeaseAcquireOutcome> {
        let existing = self.read_lease().map_err(Error::backend_message)?;

        if let Some(rec) = &existing
            && rec.holder_id != self.holder_id
            && rec.expires_at_ms > at_ms
        {
            *self.held_epoch.lock() = None;
            return Ok(rec.standby_outcome());
        }

        let my_epoch = self.usable_epoch();
        // Leave the expiry stable for work already dispatched. Renewals
        // intentionally invalidate outstanding attempts at the old deadline.
        if let Some(rec) = &existing
            && rec.holder_id == self.holder_id
            && my_epoch == Some(rec.fence_epoch)
            && rec.expires_at_ms.saturating_sub(at_ms) > self.lease_ttl_ms / 2
        {
            return self.confirm_renewal(rec.fence_epoch);
        }
        let (next_epoch, acquired_at_ms, condition) = match &existing {
            None => (
                1,
                at_ms,
                ConditionExpr {
                    expression: format!("attribute_not_exists({LEASE_PK_ATTR})"),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::new(),
                },
            ),
            Some(rec) => {
                let same_active = rec.holder_id == self.holder_id
                    && my_epoch == Some(rec.fence_epoch)
                    && rec.expires_at_ms > at_ms;
                let epoch = if same_active {
                    rec.fence_epoch
                } else {
                    rec.fence_epoch
                        .checked_add(1)
                        .ok_or_else(|| Error::corruption("lease epoch exhausted"))?
                };
                let acq = if same_active {
                    rec.acquired_at_ms
                } else {
                    at_ms
                };
                let cond = ConditionExpr {
                    expression:
                        "holder_id = :prev_holder AND fence_epoch = :prev_epoch AND expires_at_ms = :prev_exp AND policy_init_epoch = :init"
                            .to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([
                        (
                            ":prev_holder".to_owned(),
                            AttributeValue::S(rec.holder_id.clone()),
                        ),
                        (
                            ":prev_epoch".to_owned(),
                            AttributeValue::N(rec.fence_epoch.to_string()),
                        ),
                        (
                            ":init".to_owned(),
                            AttributeValue::N(rec.policy_init_epoch.to_string()),
                        ),
                        (
                            ":prev_exp".to_owned(),
                            AttributeValue::N(rec.expires_at_ms.to_string()),
                        ),
                    ]),
                };
                (epoch, acq, cond)
            }
        };

        let mut next = ReplicaLeaseRecord {
            holder_id: self.holder_id.clone(),
            fence_epoch: next_epoch,
            acquired_at_ms,
            expires_at_ms: at_ms.saturating_add(self.lease_ttl_ms),
            policy_init_epoch: existing.as_ref().map_or(0, |rec| rec.policy_init_epoch),
        };
        // Takeover compares the marker too, so a pending read cannot undo
        // completion even if the holder and expiry have not changed.
        let won = if let Some(old) = &existing
            && my_epoch == Some(next_epoch)
        {
            match self.decide_before(
                vec![contracts::table::TransactWriteAction::Put {
                    table_id: self.leases_table,
                    item: encode_lease_item(&next),
                    condition: Some(condition),
                }],
                old.expires_at_ms,
            ) {
                Ok(()) => true,
                Err(Error::Conflict(_)) => false,
                Err(err) => {
                    *self.held_epoch.lock() = None;
                    return Err(err);
                }
            }
        } else {
            self.put_lease_cas(&next, condition)
                .map_err(Error::backend_message)?
        };
        if won {
            if my_epoch != Some(next_epoch) {
                *self.held_epoch.lock() = None;
                self.advance_policy_epoch(&next)?;
                if next.policy_init_epoch == 0 {
                    next.policy_init_epoch = next_epoch;
                    let owned = self.owned_lease_condition(next_epoch);
                    if !self
                        .put_lease_cas(&next, owned)
                        .map_err(Error::backend_message)?
                    {
                        return Err(Error::Conflict("autopilot bootstrap superseded".into()));
                    }
                }
                *self.held_epoch.lock() = std::num::NonZeroU64::new(next_epoch);
            } else {
                return self.confirm_renewal(next_epoch);
            }
            return Ok(LeaseAcquireOutcome::Leader {
                fence_epoch: next_epoch,
            });
        }

        // A refused renewal must never reopen the old epoch, even when
        // the server rejected only the deadline and no successor exists.
        let winner = self.read_lease().map_err(Error::backend_message);
        *self.held_epoch.lock() = None;
        match winner? {
            Some(winner) => Ok(winner.standby_outcome()),
            None => Err(Error::Conflict(
                "autopilot lease CAS raced with delete".into(),
            )),
        }
    }

    fn confirm_renewal(&self, fence_epoch: u64) -> Result<LeaseAcquireOutcome> {
        if let Err(err) = self.read_policy() {
            *self.held_epoch.lock() = None;
            return Err(err);
        }
        Ok(LeaseAcquireOutcome::Leader { fence_epoch })
    }

    pub(super) fn owned_lease_condition(&self, epoch: u64) -> ConditionExpr {
        ConditionExpr {
            expression: "holder_id = :me AND fence_epoch = :epoch".to_owned(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([
                (":me".to_owned(), AttributeValue::S(self.holder_id.clone())),
                (":epoch".to_owned(), AttributeValue::N(epoch.to_string())),
            ]),
        }
    }
}
