//! Shared transaction footprint and row projection, derived from the engine transition.
use crate::engine::*;
use contracts::stack_rpc::Protocol;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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
}

#[derive(Default)]
pub struct Rows {
    inventory: BTreeMap<ResourceAddr, InventoryItem>,
    pending: Vec<Pending>,
    retiring: Vec<Retirement>,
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
        }
        Ok(())
    }
    pub fn build(self) -> Result<DeploymentRecord, StateError> {
        DeploymentRecord::from_rows(self.inventory, self.pending, self.retiring)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Inventory(ResourceAddr),
    Pending(ResourceAddr),
    Retirement(ResourceAddr, PhysicalId),
    Owner(ResourceKind, PhysicalId),
}
impl Key {
    pub fn sk(&self, t: &StackTarget) -> String {
        let base = format!("{}/{}", t.stack, t.target);
        match self {
            Self::Inventory(a) => format!("inv/{base}/{}", a.to_key()),
            Self::Pending(a) => format!("pend/{base}/{}", a.to_key()),
            Self::Retirement(a, id) => format!("ret/{base}/{}/{id}", a.to_key()),
            Self::Owner(kind, id) => format!("own/{}/{id}", kind.as_str()),
        }
    }
    pub fn row(&self, r: &DeploymentRecord) -> Option<Row> {
        match self {
            Self::Inventory(a) => r
                .inventory()
                .get(a)
                .map(|i| Row::Inventory(a.clone(), i.clone())),
            Self::Pending(a) => r.pending().get(a).cloned().map(Row::Pending),
            Self::Retirement(a, id) => r
                .retiring()
                .get(&(a.clone(), id.clone()))
                .cloned()
                .map(Row::Retirement),
            Self::Owner(..) => None,
        }
    }
}

impl JournalEntry {
    pub fn address(&self) -> &ResourceAddr {
        match self {
            Self::Pending(p) => &p.addr,
            Self::Committed { addr, .. }
            | Self::ReplacementCreated { addr, .. }
            | Self::Removed { addr }
            | Self::Retired { addr, .. } => addr,
        }
    }
    /// Only a named identity can be newly claimed or retired.
    pub fn identities(&self) -> Vec<&PhysicalId> {
        match self {
            Self::Committed { id, .. } | Self::Retired { id, .. } => vec![id],
            Self::ReplacementCreated { item, old, .. } => vec![&item.id, &old.id],
            Self::Removed { .. } | Self::Pending(_) => vec![],
        }
    }
}

/// First and last ownership of a coalesced key. An absent-to-absent
/// transition still checks absence so a short-lived claim cannot bypass CAS.
#[derive(Debug, Default)]
pub struct Changes {
    pub rows: BTreeMap<Key, (Option<ResourceAddr>, Option<ResourceAddr>)>,
}
impl Changes {
    pub fn append(&mut self, r: &mut DeploymentRecord, e: JournalEntry) -> Result<(), StateError> {
        let addr = e.address().clone();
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
        let pending = matches!(e, JournalEntry::Pending(_));
        let retire = matches!(e, JournalEntry::Retired { .. });
        r.apply_journal(e)?;
        if !retire {
            self.rows.entry(Key::Pending(addr.clone())).or_default();
            if !pending {
                self.rows.entry(Key::Inventory(addr.clone())).or_default();
            }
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
                    .or_insert_with(|| (was.then(|| addr.clone()), None))
                    .1 = now.then(|| addr.clone());
            }
        }
        Ok(())
    }
}
