//! Shared transaction footprint and row projection, derived from the engine transition.
use crate::engine::*;
use contracts::{stack_rpc::Protocol, table::MAX_SORT_KEY_BYTES};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

/// Reserve one transaction item for the deployment header. Missing retirements
/// may produce no writes, so give strong reads an independent ceiling.
pub const MAX_JOURNAL_ACTIONS: usize = contracts::table::MAX_TRANSACT_WRITE_ITEMS - 1;
pub const MAX_JOURNAL_PROBES: usize = contracts::table::MAX_TRANSACT_WRITE_ITEMS;

pub struct Registry;
impl Protocol for Registry {
    type Journal = JournalEntry;
    type Row = Row;
    type Address = ResourceAddr;
    type Id = PhysicalId;
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Row {
    Inventory(ResourceAddr, InventoryItem),
    Pending(Pending),
    Retirement(Retirement),
    StackBranch(StackBranchBinding),
}

/// Same externally tagged wire representation as Row, borrowing the final state.
#[derive(Serialize)]
pub enum RowRef<'a> {
    Inventory(&'a ResourceAddr, &'a InventoryItem),
    Pending(&'a Pending),
    Retirement(&'a Retirement),
    StackBranch(&'a StackBranchBinding),
}

#[derive(Default)]
pub struct Rows {
    inventory: BTreeMap<ResourceAddr, InventoryItem>,
    pending: Vec<Pending>,
    retiring: Vec<Retirement>,
    stack_branch: Option<StackBranchBinding>,
}
impl Rows {
    pub fn push(&mut self, row: Row) -> Result<(), StateError> {
        match row {
            Row::Inventory(addr, item) => {
                if self.inventory.insert(addr, item).is_some() {
                    return Err(StateError::Storage("duplicate inventory".into()));
                }
            }
            Row::Pending(p) => self.pending.push(p),
            Row::Retirement(r) => self.retiring.push(r),
            Row::StackBranch(b) => {
                if self.stack_branch.replace(b).is_some() {
                    return Err(StateError::Storage("duplicate stack branch binding".into()));
                }
            }
        }
        Ok(())
    }
    pub fn build(self) -> Result<DeploymentRecord, StateError> {
        DeploymentRecord::from_rows_with_branch(
            self.inventory,
            self.pending,
            self.retiring,
            self.stack_branch,
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Inventory(ResourceAddr),
    Pending(ResourceAddr),
    Retirement(ResourceAddr, PhysicalId),
    Owner(ResourceKind, PhysicalId),
    StackBranch,
    StackBranchOwner(String),
}
impl Key {
    /// Validate the pending address before the driver runs. The longest
    /// possible compact retirement suffix is independent of the returned ID.
    pub fn validate_address(t: &StackTarget, a: &ResourceAddr) -> Result<(), StateError> {
        a.validate_logical()
            .map_err(|e| StateError::Storage(e.to_string()))?;
        let base_len = t.stack.len() + 1 + t.target.len();
        let pending = "pend/".len() + base_len + 1 + a.to_key().len();
        let compact = "ret/".len() + base_len + "/#".len() + 2 * size_of::<[u8; 32]>();
        if pending.max(compact) > MAX_SORT_KEY_BYTES {
            return Err(StateError::Storage(
                "stack registry key exceeds table limit".into(),
            ));
        }
        Ok(())
    }

    pub fn validate_stack_branch(t: &StackTarget) -> Result<(), StateError> {
        if Self::StackBranch.sk(t).len() > MAX_SORT_KEY_BYTES {
            return Err(StateError::Storage(
                "stack branch binding key exceeds table limit".into(),
            ));
        }
        Ok(())
    }

    /// Keep every representable key stable. A '#' in place of the resource
    /// kind is disjoint from every valid kind. The journal checks the full
    /// identity in the row before accepting a compact key.
    pub fn sk(&self, t: &StackTarget) -> String {
        self.encode_key(t).0
    }

    /// The compact flag requires identity verification for ownership CAS.
    pub fn encode_key(&self, t: &StackTarget) -> (String, bool) {
        let base = format!("{}/{}", t.stack, t.target);
        let (prefix, suffix) = match self {
            Self::Inventory(a) => return (format!("inv/{base}/{}", a.to_key()), false),
            Self::Pending(a) => return (format!("pend/{base}/{}", a.to_key()), false),
            Self::Retirement(a, id) => (format!("ret/{base}/"), format!("{}/{id}", a.to_key())),
            Self::Owner(kind, id) => ("own/".to_owned(), format!("{}/{id}", kind.as_str())),
            Self::StackBranch => return (format!("sb/{base}/binding"), false),
            Self::StackBranchOwner(id) => ("own/".to_owned(), format!("stackBranch/{id}")),
        };
        if prefix.len() + suffix.len() > MAX_SORT_KEY_BYTES {
            (
                format!("{prefix}#{}", model::hex::encode(&Sha256::digest(suffix))),
                true,
            )
        } else {
            (prefix + &suffix, false)
        }
    }

    pub fn matches_row(&self, row: &Row) -> bool {
        match (self, row) {
            (Self::Inventory(a), Row::Inventory(addr, _)) => a == addr,
            (Self::Pending(a), Row::Pending(p)) => a == &p.addr,
            (Self::Retirement(a, id), Row::Retirement(r)) => a == &r.addr && id == &r.old.id,
            (Self::StackBranch, Row::StackBranch(_)) => true,
            _ => false,
        }
    }

    pub fn into_row(self, r: &DeploymentRecord) -> Option<RowRef<'_>> {
        match self {
            Self::Inventory(a) => r
                .inventory()
                .get_key_value(&a)
                .map(|(addr, i)| RowRef::Inventory(addr, i)),
            Self::Pending(a) => r.pending().get(&a).map(RowRef::Pending),
            Self::Retirement(a, id) => r.retiring().get(&(a, id)).map(RowRef::Retirement),
            Self::StackBranch => r.stack_branch().map(RowRef::StackBranch),
            Self::Owner(..) | Self::StackBranchOwner(_) => None,
        }
    }
}

impl JournalEntry {
    pub fn address(&self) -> Option<&ResourceAddr> {
        match self {
            Self::Pending(p) => Some(&p.addr),
            Self::Committed { addr, .. }
            | Self::ReplacementCreated { addr, .. }
            | Self::Removed { addr }
            | Self::Retired { addr, .. } => Some(addr),
            Self::StackBranchPendingCreate { .. }
            | Self::StackBranchOwned { .. }
            | Self::StackBranchCleared => None,
        }
    }
    pub fn probes(&self) -> std::vec::IntoIter<Key> {
        let Some(addr) = self.address() else {
            return vec![Key::StackBranch].into_iter();
        };
        std::iter::once(Key::Inventory(addr.clone()))
            .chain(
                self.identities()
                    .into_iter()
                    .map(|id| Key::Retirement(addr.clone(), id.clone())),
            )
            .collect::<Vec<_>>()
            .into_iter()
    }

    // A replacement may be an exact replay. Only include its writes once
    // the loaded before-image proves that it will publish.
    fn writes(&self, publishing: bool) -> std::vec::IntoIter<Key> {
        let Some(addr) = self.address() else {
            return vec![Key::StackBranch].into_iter();
        };
        let (pending, inventory) = match self {
            Self::Pending(_) => (true, false),
            Self::Committed { .. } | Self::Removed { .. } => (true, true),
            Self::ReplacementCreated { .. } => (publishing, publishing),
            Self::Retired { .. } => (false, false),
            Self::StackBranchPendingCreate { .. }
            | Self::StackBranchOwned { .. }
            | Self::StackBranchCleared => unreachable!(),
        };
        pending
            .then(|| Key::Pending(addr.clone()))
            .into_iter()
            .chain(inventory.then(|| Key::Inventory(addr.clone())))
            .collect::<Vec<_>>()
            .into_iter()
    }

    pub fn mandatory_writes(&self) -> std::vec::IntoIter<Key> {
        self.writes(false)
    }

    /// Only a named identity can be newly claimed or retired.
    pub fn identities(&self) -> Vec<&PhysicalId> {
        match self {
            Self::Committed { id, .. } | Self::Retired { id, .. } => vec![id],
            Self::ReplacementCreated { item, old, .. } => vec![&item.id, &old.id],
            Self::Removed { .. }
            | Self::Pending(_)
            | Self::StackBranchPendingCreate { .. }
            | Self::StackBranchOwned { .. }
            | Self::StackBranchCleared => vec![],
        }
    }
}

/// Ownership marker tracked in [`Changes::rows`] for resource and stack-branch CAS keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OwnershipMark {
    Resource(ResourceAddr),
    StackBranch,
}

/// First and last ownership of a coalesced key. An absent-to-absent
/// transition still checks absence so a short-lived claim cannot bypass CAS.
#[derive(Debug, Default)]
pub struct Changes {
    pub rows: BTreeMap<Key, (Option<OwnershipMark>, Option<OwnershipMark>)>,
}
impl Changes {
    pub fn append(&mut self, r: &mut DeploymentRecord, e: JournalEntry) -> Result<(), StateError> {
        let Some(addr) = e.address().cloned() else {
            let before_id = r
                .stack_branch()
                .and_then(StackBranchBinding::stack_id)
                .map(str::to_owned);
            r.apply_journal(e)?;
            let after_id = r
                .stack_branch()
                .and_then(StackBranchBinding::stack_id)
                .map(str::to_owned);
            self.rows.entry(Key::StackBranch).or_default();
            if before_id != after_id {
                if let Some(old_id) = before_id {
                    self.rows
                        .entry(Key::StackBranchOwner(old_id))
                        .or_insert((Some(OwnershipMark::StackBranch), None))
                        .1 = None;
                }
                if let Some(new_id) = after_id {
                    self.rows
                        .entry(Key::StackBranchOwner(new_id))
                        .or_insert((None, None))
                        .1 = Some(OwnershipMark::StackBranch);
                }
            }
            return Ok(());
        };
        let before = r.inventory().get(&addr).map(|i| i.id.clone());
        let mut ids = e.identities().into_iter().cloned().collect::<Vec<_>>();
        if let Some(id) = &before {
            ids.push(id.clone())
        }
        ids.sort();
        ids.dedup();
        let held = |r: &DeploymentRecord, id: &PhysicalId| {
            r.retiring().contains_key(&(addr.clone(), id.clone()))
        };
        let retired: Vec<_> = ids.iter().map(|id| held(r, id)).collect();
        let writes = e.writes(true);
        let replacement_retry =
            matches!(&e, JournalEntry::ReplacementCreated { old, .. } if held(r, &old.id));
        r.apply_journal(e)?;
        // Only an exact replay can succeed with an already retired old ID.
        // Emitting a pending delete here could erase newer work at this address.
        if replacement_retry {
            return Ok(());
        }
        for key in writes {
            self.rows.entry(key).or_default();
        }
        let after = r.inventory().get(&addr).map(|i| &i.id);
        for (id, was_retired) in ids.into_iter().zip(retired) {
            let is_retired = held(r, &id);
            if was_retired != is_retired {
                self.rows
                    .entry(Key::Retirement(addr.clone(), id.clone()))
                    .or_default();
            }
            let was = was_retired || before.as_ref() == Some(&id);
            let now = is_retired || after == Some(&id);
            if was != now {
                let key = Key::Owner(addr.kind, id);
                self.rows
                    .entry(key)
                    .or_insert_with(|| (was.then(|| OwnershipMark::Resource(addr.clone())), None))
                    .1 = now.then(|| OwnershipMark::Resource(addr.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projections_pack_without_allocating_and_reopen_identically() {
        let addr = ResourceAddr::new(ResourceKind::Queue, "jobs");
        let pending = Pending {
            addr: addr.clone(),
            op: PendingOp::Create,
            physical: "jobs".into(),
            desired_digest: "d".into(),
            operation_id: "op".into(),
            desired: serde_json::Value::String("x".repeat(390 * 1024)),
            deletion: DeletionPolicy::Delete,
            deps: vec![addr.clone(); 128],
            bindings: vec![],
        };
        let current = pending.item("new".into());
        let old = pending.item("old".into());
        let retirement = Retirement {
            addr: addr.clone(),
            old,
        };
        let binding = StackBranchBinding::Owned {
            name: "shop--pr-1".into(),
            stack_id: "01JSTACKBRANCH000000000001".into(),
        };
        let rows = [
            (
                Key::Inventory(addr.clone()),
                Row::Inventory(addr.clone(), current),
            ),
            (Key::Pending(addr.clone()), Row::Pending(pending)),
            (
                Key::Retirement(addr, retirement.old.id.clone()),
                Row::Retirement(retirement),
            ),
            (Key::StackBranch, Row::StackBranch(binding)),
        ];
        let mut original = Rows::default();
        for (_, row) in &rows {
            original.push(row.clone()).unwrap();
        }
        let record = original.build().unwrap();
        let mut reopened = Rows::default();
        for (key, row) in rows {
            let bytes = serde_json::to_vec(&row).unwrap();
            let mut packed = Vec::with_capacity(bytes.len());
            let mut key = Some(key);
            let stats = allocation_counter::measure(|| {
                let projection = key.take().unwrap().into_row(&record).unwrap();
                serde_json::to_writer(&mut packed, &projection).unwrap();
            });
            assert_eq!(stats.count_total, 0);
            assert_eq!(packed, bytes);
            reopened
                .push(serde_json::from_slice(&packed).unwrap())
                .unwrap();
        }
        assert_eq!(reopened.build().unwrap(), record);
    }

    #[test]
    fn compact_keys_preserve_the_exact_sort_key_boundary() {
        let t = StackTarget::new("a", "s".repeat(128), format!("branch/{}", "b".repeat(128)));
        let addr = ResourceAddr::rdb_role(&"d".repeat(255), &"r".repeat(128)).unwrap();
        Key::validate_address(&t, &addr).unwrap();
        let invalid = StackTarget::new("a", "x".repeat(MAX_SORT_KEY_BYTES), "main");
        assert!(Key::validate_address(&invalid, &addr).is_err());
        let prefix = format!("ret/{}/{}/{}/", t.stack, t.target, addr.to_key());
        for len in [1023, 1024, 1025] {
            let id = "i".repeat(len - prefix.len());
            let sk = Key::Retirement(addr.clone(), id.clone().into()).sk(&t);
            assert!(sk.len() <= MAX_SORT_KEY_BYTES);
            assert_eq!(sk == format!("{prefix}{id}"), len <= MAX_SORT_KEY_BYTES);
        }
        assert!(Key::Owner(addr.kind, "x".repeat(2048).into()).sk(&t).len() <= MAX_SORT_KEY_BYTES);
    }
}
