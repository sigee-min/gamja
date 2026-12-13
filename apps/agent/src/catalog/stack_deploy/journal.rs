use super::*;
use contracts::table::{AttributeValue, MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction};
use stack::{
    engine::{JournalEntry, PhysicalId, ResourceAddr},
    registry::{Changes, Key, Rows},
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
type Claim = (String, Option<Owner>);

impl Db<'_> {
    fn owner(&self, addr: ResourceAddr, compact_id: Option<&PhysicalId>) -> Owner {
        Owner {
            stack: self.t.stack.clone(),
            target: self.t.target.clone(),
            addr,
            compact_id: compact_id.cloned(),
        }
    }
    pub(super) fn verify_claims(&self, claims: &[Claim]) -> Result<()> {
        for (key, expected) in claims {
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
        Ok(())
    }
    pub(super) fn journal(
        &self,
        entries: Vec<JournalEntry>,
        claims: &mut Vec<Claim>,
    ) -> Result<Vec<TransactWriteAction>> {
        if entries.is_empty() {
            return Err(storage("empty journal"));
        }
        let mut keys = BTreeSet::new();
        for entry in &entries {
            let a = entry.address();
            Key::validate_address(self.t, a)?;
            keys.insert(Key::Inventory(a.clone()));
            for id in entry.identities() {
                if id.as_str().is_empty() {
                    return Err(storage("empty physical identity"));
                }
                keys.insert(Key::Retirement(a.clone(), id.clone()));
            }
        }
        let mut rows = Rows::default();
        for key in keys {
            if let Some(bytes) = self.get(&key.sk(self.t))? {
                let row = unpack(&bytes)?;
                if !key.matches_row(&row) {
                    return Err(storage("registry key identity mismatch"));
                }
                rows.push(row)?
            }
        }
        let mut r = rows.build()?;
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
            if changes.rows.len() + 1 > MAX_TRANSACT_WRITE_ITEMS {
                return Err(storage("journal exceeds transaction limit"));
            }
        }
        let mut actions = Vec::new();
        let mut written = BTreeSet::new();
        for (key, (before, after)) in changes.rows {
            let (sk, compact) = key.encode_key(self.t);
            if compact && !written.insert(sk.clone()) {
                return Err(storage("registry key collision"));
            }
            if let Key::Owner(_, id) = &key {
                let compact_id = compact.then_some(id);
                let expected = before.map(|a| self.owner(a, compact_id));
                let condition = db::condition(
                    "payload",
                    expected
                        .as_ref()
                        .map(pack)
                        .transpose()?
                        .map(AttributeValue::B),
                );
                claims.push((sk.clone(), expected));
                let value = after
                    .map(|a| pack(&self.owner(a, compact_id)))
                    .transpose()?;
                actions.push(self.write(sk, value, Some(condition)));
            } else {
                actions.push(self.write(
                    sk,
                    key.into_row(&r).as_ref().map(pack).transpose()?,
                    None,
                ));
            }
        }
        self.verify_claims(claims)?;
        Ok(actions)
    }
}
