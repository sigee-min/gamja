//! Expired-work discovery, recovery hydration, expired restore pins, and malformed accounting.
use super::*;
use contracts::table::platform_specs::BRANCH_STACKS_BY_STATE_INDEX;
use std::hash::{DefaultHasher, Hash, Hasher};

impl StackRegistry {
    /// Queries stuck rows in `state` with `updated_at_ms <= cutoff_ms` via synchronous GSI `by_state`.
    pub(in crate::catalog::stack_branch) fn query_expired_in_state(
        &self,
        table_id: TableId,
        state: StackState,
        cutoff_ms: u64,
        limit: usize,
        errors: &mut usize,
    ) -> StackBranchResult<Vec<StackRow>> {
        let checkpoints = self.due(table_id, state.as_str(), cutoff_ms, limit)?;
        self.hydrate_recovery(table_id, checkpoints, errors)
    }

    fn hydrate_recovery(
        &self,
        table_id: TableId,
        mut items: Vec<Item>,
        errors: &mut usize,
    ) -> StackBranchResult<Vec<StackRow>> {
        items.retain(|item| {
            let valid = matches!(
                (stored_scope(item), item.get(attrs::STACK_NAME), item.get(attrs::PK)),
                (Some((account, _)), Some(AttributeValue::S(name)), Some(AttributeValue::S(pk)))
                    if branch_stack_pk(account, name) == *pk
                        && stored_owner(item).is_some_and(|owner| owner.account_id() == account)
            );
            if !valid {
                malformed(item, errors);
            }
            valid
        });
        self.hydrate(
            table_id,
            items,
            |item, _| {
                malformed(item, errors);
                Ok(())
            },
            decode_row,
        )
    }

    pub(in crate::catalog::stack_branch) fn expired_pins(
        &self,
        table_id: TableId,
        now: u64,
        limit: usize,
        errors: &mut usize,
    ) -> StackBranchResult<Vec<StackRow>> {
        let mut pins = BTreeMap::new();
        for item in self.due(table_id, RESTORE_PIN, now, limit)? {
            match (req_str(&item, CHECKPOINT), req_str(&item, attrs::PK)) {
                (Ok(name), Ok(pk))
                    if !name.is_empty()
                        && name.len() <= contracts::table::MAX_PARTITION_KEY_BYTES =>
                {
                    pins.insert(name, pk);
                }
                _ => malformed(&item, errors),
            }
        }
        let records = self.batch_records(table_id, pins.keys().cloned().map(key).collect())?;
        let mut expired = Vec::new();
        for (name, item) in records {
            // Never follow a stale index entry to a replacement or an active rollback.
            match (
                req_str(&item, attrs::STATE).and_then(|s| StackState::parse(&s)),
                req_str(&item, attrs::STACK_ID),
            ) {
                (Ok(StackState::Ready | StackState::Failed), Ok(id))
                    if pins.get(&name) == Some(&StackPlanPart::Members.pk(&id)) =>
                {
                    expired.push(item)
                }
                (Err(_), _) | (_, Err(_)) => malformed(&item, errors),
                _ => {}
            }
        }
        self.hydrate_recovery(table_id, expired, errors)
    }

    fn due(
        &self,
        table_id: TableId,
        state: &'static str,
        cutoff_ms: u64,
        limit: usize,
    ) -> StackBranchResult<Vec<Item>> {
        let start = self.recovery.lock().get(state).cloned();
        let resp = self
            .table
            .query(&QueryReq {
                table_id,
                index_name: Some(BRANCH_STACKS_BY_STATE_INDEX.to_owned()),
                key_condition: KeyCondition {
                    expression: format!("#st = :st AND {} <= :cutoff", attrs::UPDATED_AT_MS),
                    expr_attr_names: BTreeMap::from([("#st".to_owned(), attrs::STATE.to_owned())]),
                    expr_attr_values: BTreeMap::from([
                        (":st".to_owned(), AttributeValue::S(state.to_owned())),
                        (
                            ":cutoff".to_owned(),
                            AttributeValue::N(cutoff_ms.to_string()),
                        ),
                    ]),
                },
                filter: None,
                selection: Default::default(),
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: limit.max(1),
                exclusive_start_key: start,
            })
            .map_err(map_table_err)?;

        // One page per state per sweep, even when every row lacks scope.
        // Wrap at the end so earlier leases can become eligible again.
        let mut recovery = self.recovery.lock();
        if let Some(key) = resp.last_evaluated_key {
            recovery.insert(state, key);
        } else {
            recovery.remove(state);
        }
        Ok(resp.items)
    }
}

fn malformed(item: &Item, errors: &mut usize) {
    *errors += 1;
    let mut hash = DefaultHasher::new();
    if let Some(AttributeValue::S(pk)) = item.get(attrs::PK) {
        pk.hash(&mut hash);
    }
    model::log::warn(
        "agent.stack",
        "invalid_recovery_row",
        &[model::log::Field::u64("key_hash", hash.finish())],
    );
}
