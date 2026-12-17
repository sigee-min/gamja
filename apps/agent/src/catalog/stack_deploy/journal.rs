use super::*;
use contracts::table::{AttributeValue, BatchGetReq, BatchGetTableKeys, TransactWriteAction};
use stack::{
    engine::{JournalEntry, PhysicalId, ResourceAddr, StackBranchBinding},
    registry::{Changes, Key, MAX_JOURNAL_ACTIONS, MAX_JOURNAL_PROBES, OwnershipMark, Rows},
};
use std::collections::BTreeSet;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Owner {
    stack: String,
    target: String,
    addr: ResourceAddr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compact_id: Option<PhysicalId>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct StackBranchOwner {
    stack: String,
    target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    compact_id: Option<String>,
}

pub(super) enum Claim {
    Resource(String, Option<Owner>),
    StackBranch(String, Option<StackBranchOwner>),
}

impl Db<'_> {
    pub(super) fn owner(&self, addr: ResourceAddr, compact_id: Option<&PhysicalId>) -> Owner {
        Owner {
            stack: self.t.stack.clone(),
            target: self.t.target.clone(),
            addr,
            compact_id: compact_id.cloned(),
        }
    }
    fn stack_branch_owner(&self, compact_id: Option<&str>) -> StackBranchOwner {
        StackBranchOwner {
            stack: self.t.stack.clone(),
            target: self.t.target.clone(),
            compact_id: compact_id.map(str::to_owned),
        }
    }
    pub(super) fn verify_claims(&self, claims: &[Claim]) -> Result<()> {
        for claim in claims {
            match claim {
                Claim::Resource(key, expected) => {
                    if let Some(bytes) = self.get(key)? {
                        let actual: Owner = unpack(&bytes)?;
                        if Some(&actual) != expected.as_ref() {
                            return Err(StateError::OwnedByOther {
                                stack: actual.stack,
                                target: actual.target,
                            });
                        }
                    } else if expected.is_some() {
                        return Err(storage("missing ownership row"));
                    }
                }
                Claim::StackBranch(key, expected) => {
                    if let Some(bytes) = self.get(key)? {
                        let actual: StackBranchOwner = unpack(&bytes)?;
                        if Some(&actual) != expected.as_ref() {
                            return Err(StateError::OwnedByOther {
                                stack: actual.stack,
                                target: actual.target,
                            });
                        }
                    } else if expected.is_some() {
                        return Err(storage("missing stack branch ownership row"));
                    }
                }
            }
        }
        Ok(())
    }
    // Changes coalesces every touched address, so subtract each existing
    // pending row once, even for a Pending -> Committed batch.
    fn pending_before(&self, changes: &Changes) -> Result<usize> {
        let keys: Vec<_> = changes
            .rows
            .keys()
            .filter(|key| matches!(key, Key::Pending(_)))
            .map(|key| self.key(&key.sk(self.t)))
            .collect();
        if keys.is_empty() {
            return Ok(0);
        }
        let response = self
            .table
            .batch_get(&BatchGetReq {
                page_bytes: None,
                tables: vec![BatchGetTableKeys {
                    table_id: self.id,
                    keys,
                    consistent_read: true,
                    projection_expr: Some("sk".into()),
                    expr_attr_names: BTreeMap::new(),
                }],
            })
            .map_err(storage)?;
        match response.tables.as_slice() {
            [table] if table.table_id == self.id && table.unprocessed_keys.is_empty() => {
                Ok(table.items.len())
            }
            _ => Err(storage("incomplete pending key lookup")),
        }
    }

    pub(super) fn journal(
        &self,
        entries: Vec<JournalEntry>,
        claims: &mut Vec<Claim>,
        header: &mut Header,
    ) -> Result<Vec<TransactWriteAction>> {
        if entries.is_empty() {
            return Err(storage("empty journal"));
        }
        let mut keys = BTreeSet::new();
        let mut writes = BTreeSet::new();
        for entry in &entries {
            if let Some(addr) = entry.address() {
                Key::validate_address(self.t, addr)?;
            } else {
                Key::validate_stack_branch(self.t)?;
            }
            writes.extend(entry.mandatory_writes());
            if writes.len() > MAX_JOURNAL_ACTIONS {
                return Err(storage("journal exceeds transaction limit"));
            }
            for key in entry.probes() {
                if matches!(&key, Key::Retirement(_, id) if id.as_str().is_empty()) {
                    return Err(storage("empty physical identity"));
                }
                keys.insert(key);
                if keys.len() > MAX_JOURNAL_PROBES {
                    return Err(storage("journal exceeds probe limit"));
                }
            }
        }
        // Only a settled lease needs a before-image to distinguish an
        // effective mutation from a redundant publish or absent delete.
        let mut settled = (header.summary.state == Status::Idle).then(BTreeMap::new);
        let mut rows = Rows::default();
        for key in keys {
            if let Some(bytes) = self.get(&key.sk(self.t))? {
                let row = unpack(&bytes)?;
                if !key.matches_row(&row) {
                    return Err(storage("registry key identity mismatch"));
                }
                if let Some(original) = &mut settled {
                    original.insert(key, bytes);
                }
                rows.push(row)?
            }
        }
        let mut r = rows.build()?;
        let before = r.retiring().len();
        let before_pending_branch =
            usize::from(r.stack_branch().is_some_and(StackBranchBinding::is_pending));
        let mut changes = Changes::default();
        for entry in entries {
            if let Err(e) = changes.append(&mut r, entry) {
                return Err(match e {
                    StateError::PhysicalOwnershipConflict { .. } => StateError::OwnedByOther {
                        stack: self.t.stack.clone(),
                        target: self.t.target.clone(),
                    },
                    other => other,
                });
            }
            if changes.rows.len() > MAX_JOURNAL_ACTIONS {
                return Err(storage("journal exceeds transaction limit"));
            }
        }
        let count = header.blockers;
        let pending = if count > before + before_pending_branch {
            self.pending_before(&changes)?
        } else {
            0
        };
        let after_pending_branch =
            usize::from(r.stack_branch().is_some_and(StackBranchBinding::is_pending));
        header.blockers = count
            .checked_sub(before + pending + before_pending_branch)
            .and_then(|n| {
                n.checked_add(r.pending().len() + r.retiring().len() + after_pending_branch)
            })
            .ok_or_else(|| storage("invalid blocker count"))?;
        let mut actions = Vec::new();
        let mut written = BTreeSet::new();
        for (key, (before, after)) in changes.rows {
            let (sk, compact) = key.encode_key(self.t);
            if compact && !written.insert(sk.clone()) {
                return Err(storage("registry key collision"));
            }
            match &key {
                Key::Owner(_, id) => {
                    let compact_id = compact.then_some(id);
                    let expected = before
                        .map(|m| match m {
                            OwnershipMark::Resource(a) => Ok(self.owner(a, compact_id)),
                            OwnershipMark::StackBranch => {
                                Err(storage("invalid resource owner mark"))
                            }
                        })
                        .transpose()?;
                    let condition = db::condition(
                        "payload",
                        expected
                            .as_ref()
                            .map(pack)
                            .transpose()?
                            .map(AttributeValue::B),
                    );
                    claims.push(Claim::Resource(sk.clone(), expected));
                    let value = after
                        .map(|m| match m {
                            OwnershipMark::Resource(a) => pack(&self.owner(a, compact_id)),
                            OwnershipMark::StackBranch => {
                                Err(storage("invalid resource owner mark"))
                            }
                        })
                        .transpose()?;
                    actions.push(self.write(sk, value, Some(condition)));
                }
                Key::StackBranchOwner(id) => {
                    let compact_id = compact.then_some(id.as_str());
                    let expected = before.map(|_| self.stack_branch_owner(compact_id));
                    let condition = db::condition(
                        "payload",
                        expected
                            .as_ref()
                            .map(pack)
                            .transpose()?
                            .map(AttributeValue::B),
                    );
                    claims.push(Claim::StackBranch(sk.clone(), expected));
                    let value = after
                        .map(|_| pack(&self.stack_branch_owner(compact_id)))
                        .transpose()?;
                    actions.push(self.write(sk, value, Some(condition)));
                }
                _ => {
                    let original = settled.as_ref().and_then(|rows| rows.get(&key));
                    let value = key.into_row(&r).as_ref().map(pack).transpose()?;
                    if settled.is_some() && original != value.as_ref() {
                        header.activate();
                    }
                    actions.push(self.write(sk, value, None));
                }
            }
        }
        #[cfg(test)]
        tests::pause(tests::Stage::Claims);
        self.verify_claims(claims)?;
        Ok(actions)
    }
}
