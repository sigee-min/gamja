//! Resolve mutations outside shard guards. The authority can share a store and write shard
//! with this participant. Terminal decisions are immutable for each action ID.
use super::*;
use contracts::table::decision::*;
use std::sync::Arc;

fn unavailable() -> Error {
    Error::outcome_unknown("2PC decision unavailable or inconsistent")
}

impl TableEngine {
    pub fn attach_decisions(&self, port: Arc<dyn DecisionPort>) -> Result<()> {
        self.decisions
            .set(port)
            .map_err(|_| Error::invalid_input("decisions", "authority already attached"))
    }

    /// Help an expired holder only after the failed write has released its
    /// shard guard. Return the original conflict so callers recheck conditions.
    pub(crate) fn help_locked_row<T>(
        &self,
        result: Result<T>,
        table: TableId,
        key: impl FnOnce() -> Result<contracts::table::TableKey>,
    ) -> Result<T> {
        if result.as_ref().err().and_then(TableConflict::of) != Some(TableConflict::ItemLocked) {
            return result;
        }
        let row = keys::row_key(table, &key()?)?;
        let lock = PreparedTxRecord::global_lock_key(&row)?;
        let holder = self.store.snapshot()?.get_with(&lock, RowLock::decode)?;
        if let Some(holder) = holder
            && holder.participant.table == table
            && (self.now_ms)() >= holder.expiry
        {
            // Never retain a snapshot or shard guard across authority calls.
            self.settle(holder, Some(&lock))?;
        }
        result
    }

    fn prepared(
        &self,
        tx_id: TransactId,
        partition_id: PartitionId,
    ) -> Result<Option<PreparedTxRecord>> {
        let key = PreparedTxRecord::global_record_key(tx_id, partition_id)?;
        self.store.snapshot()?.get_with(&key, |raw| {
            let bytes = crate::engine::codec::decode_raw_or_slab(self.slab_port().as_ref(), raw)?;
            let rec = PreparedTxRecord::decode(&bytes)?;
            if rec.tx_id != tx_id || rec.partition_id != partition_id {
                return Err(Error::corruption("misaddressed prepare"));
            }
            Ok(rec)
        })
    }

    fn lookup(&self, id: DecisionId, p: Participant) -> Result<DecisionRecord> {
        let port = self.decisions.get().ok_or_else(unavailable)?;
        match port.decision(&DecisionRequest::Lookup(id))? {
            DecisionReply::Record(r)
                if r.reservation.id == id
                    && r.reservation
                        .participants
                        .binary_search(&p)
                        .is_ok_and(|index| {
                            // Local shard coordinators omit routes. Their actions
                            // belong exclusively to the reserving group.
                            let group = r
                                .reservation
                                .groups
                                .get(index)
                                .copied()
                                .or_else(|| id.authority.map(|owner| owner.group));
                            group.is_none_or(|g| port.owns_participant_group(g))
                        }) =>
            {
                Ok(r)
            }
            _ => Err(unavailable()),
        }
    }

    pub(super) fn resolve_prepare(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<Option<PrepareTransactResp>> {
        let p = Participant {
            table: req.action.table_id(),
            partition: req.partition_id,
            action: req.tx_id,
        };
        if let Some(rec) = self.prepared(p.action, p.partition)? {
            if rec.decision_id != req.decision_id || rec.action != req.action {
                return Err(TableConflict::TxIdPreparedWithDifferentAction.into());
            }
            if (self.now_ms)() >= rec.expires_at_ms {
                return prepared_response(self.settle(rec.row_lock(), None)?);
            }
        }
        self.check_admission(req)
    }

    // Lookup is a consistent point read. It never provisions or mutates the
    // authority, even when the decision table shares this write shard.
    pub(super) fn check_admission(
        &self,
        req: &PrepareTransactReq,
    ) -> Result<Option<PrepareTransactResp>> {
        let p = Participant {
            table: req.action.table_id(),
            partition: req.partition_id,
            action: req.tx_id,
        };
        let r = self.lookup(req.decision_id, p)?;
        if let Some(outcome) = r.decision {
            return prepared_response(outcome);
        }
        Ok(None)
    }

    pub(super) fn recover_expired(
        &self,
        table: TableId,
        action: TransactId,
        partition: PartitionId,
        expiry: u64,
    ) -> Result<bool> {
        let Some(rec) = self.prepared(action, partition)? else {
            return Ok(false);
        };
        if rec.table_id != table || rec.expires_at_ms != expiry || (self.now_ms)() < expiry {
            return Ok(false);
        }
        self.settle(rec.row_lock(), None)?;
        Ok(true)
    }

    pub(super) fn resolve_delivery(
        &self,
        id: DecisionId,
        table: TableId,
        action: TransactId,
        partition: PartitionId,
        commit: bool,
    ) -> Result<()> {
        let p = Participant {
            table,
            action,
            partition,
        };
        let record = self.lookup(id, p)?;
        let outcome = if let Some(outcome) = record.decision {
            if record.acknowledged.binary_search(&p).is_err() {
                self.apply_outcome(id, p, outcome, None)?;
            }
            outcome
        } else {
            let rec = self.prepared(action, partition)?.ok_or_else(unavailable)?;
            if rec.decision_id != id || rec.table_id != table || (self.now_ms)() < rec.expires_at_ms
            {
                return Err(unavailable());
            }
            self.settle(rec.row_lock(), None)?
        };
        match (commit, outcome) {
            (true, Outcome::Abort) => Err(TableConflict::TransactionAborted.into()),
            (false, Outcome::Commit) => Err(TableConflict::TransactionCommitted.into()),
            _ => Ok(()),
        }
    }

    fn apply_outcome(
        &self,
        decision_id: DecisionId,
        p: Participant,
        outcome: Outcome,
        witness: Option<LockWitness<'_>>,
    ) -> Result<()> {
        match outcome {
            Outcome::Commit => self.apply_commit(
                &CommitTransactReq {
                    decision_id,
                    table_id: p.table,
                    tx_id: p.action,
                    partition_id: p.partition,
                },
                witness,
            ),
            Outcome::Abort => self.apply_abort(
                &AbortTransactReq {
                    decision_id,
                    table_id: p.table,
                    tx_id: p.action,
                    partition_id: p.partition,
                },
                witness,
            ),
        }
    }

    fn settle(&self, holder: RowLock, lock_key: Option<&[u8]>) -> Result<Outcome> {
        let p = holder.participant;
        let port = self.decisions.get().ok_or_else(unavailable)?;
        let mut r = self.lookup(holder.decision, p)?;
        if r.decision.is_none() {
            // A racing coordinator may have committed between Lookup and Decide.
            let reply = port.decision(&DecisionRequest::Decide {
                reservation: r.reservation.clone(),
                revision: r.revision,
                outcome: Outcome::Abort,
                votes: vec![],
            })?;
            let winner = match reply {
                DecisionReply::Record(w) => w,
                DecisionReply::Rejected => self.lookup(holder.decision, p)?,
                _ => return Err(unavailable()),
            };
            if winner.reservation != r.reservation {
                return Err(unavailable());
            }
            r = winner;
        }
        let outcome = r.decision.ok_or_else(unavailable)?;
        if r.acknowledged.binary_search(&p).is_err() {
            self.apply_outcome(
                holder.decision,
                p,
                outcome,
                lock_key.map(|key| LockWitness { key, holder }),
            )?;
            r.acknowledge(port.as_ref(), p)?;
        }
        Ok(outcome)
    }
}

fn prepared_response(outcome: Outcome) -> Result<Option<PrepareTransactResp>> {
    match outcome {
        Outcome::Commit => Ok(Some(PrepareTransactResp { prepared: true })),
        Outcome::Abort => Err(TableConflict::TransactionAborted.into()),
    }
}
