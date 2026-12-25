//! Deployment state port and lease-fenced write-ahead journal types.

use crate::engine::error::StateError;
use crate::engine::graph::PhysicalKey;
use crate::engine::types::{
    DeletionPolicy, DependencyBinding, Digest, PhysicalId, PhysicalName, ReplaceStrategy,
    ResourceAddr, ResourceNode,
};
use async_trait::async_trait;
pub use contracts::stack_rpc::{Lease, LeaseIntent, StackTarget};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Duration;

/// Kind of in-flight driver mutation recorded in the crash-resume journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum PendingOp {
    Create,
    Update {
        id: PhysicalId,
    },
    Replace {
        old: InventoryItem,
        strategy: ReplaceStrategy,
    },
    Delete {
        id: PhysicalId,
    },
    DisableRetain {
        id: PhysicalId,
    },
    Orphan,
    Adopt {
        id: PhysicalId,
    },
}

/// One unresolved write-ahead journal entry persisted before a driver mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub addr: ResourceAddr,
    pub op: PendingOp,
    pub physical: PhysicalName,
    pub desired_digest: Digest,
    pub desired: Value,
    /// Idempotency identity of the journaled mutation, not of the incoming specification.
    pub operation_id: Digest,
    pub deletion: DeletionPolicy,
    pub deps: Vec<ResourceAddr>,
    pub bindings: Vec<DependencyBinding>,
}

pub(crate) fn publication_context(desired: &Value) -> Value {
    let mut context = desired["publication"].clone();
    // A revision is a precondition for one operation, not the resulting revision.
    if let Some(o) = context.as_object_mut() {
        o.remove("revision");
    }
    context
}

impl Pending {
    pub(crate) fn node(&self) -> ResourceNode {
        ResourceNode {
            addr: self.addr.clone(),
            physical: self.physical.clone(),
            desired: self.desired.clone(),
            desired_digest: self.desired_digest.clone(),
            deletion: self.deletion,
            deps: self.deps.clone(),
            adopt: false,
        }
    }

    pub(crate) fn item(&self, id: PhysicalId) -> InventoryItem {
        InventoryItem {
            context: publication_context(&self.desired),
            adopted: matches!(self.op, PendingOp::Adopt { .. }),
            id,
            digest: self.desired_digest.clone(),
            physical: self.physical.clone(),
            deletion: self.deletion,
            deps: self.deps.clone(),
            bindings: self.bindings.clone(),
        }
    }
}

/// Durable inventory metadata recorded for each resource owned by a stack deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryItem {
    /// Nonsecret addressing and reviewed bindings needed after the spec is removed.
    #[serde(skip_serializing_if = "Value::is_null", default)]
    pub context: Value,
    /// Provenance of this exact incarnation, independent of later spec edits.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub adopted: bool,
    pub id: PhysicalId,
    pub digest: Digest,
    pub physical: PhysicalName,
    pub deletion: DeletionPolicy,
    pub deps: Vec<ResourceAddr>,
    pub bindings: Vec<DependencyBinding>,
}

impl InventoryItem {
    pub(crate) fn committed(self, addr: ResourceAddr) -> JournalEntry {
        JournalEntry::Committed {
            context: self.context,
            adopted: self.adopted,
            addr,
            id: self.id,
            digest: self.digest,
            physical: self.physical,
            deletion: self.deletion,
            deps: self.deps,
            bindings: self.bindings,
        }
    }

    pub(crate) fn probe(&self, addr: ResourceAddr) -> ResourceNode {
        ResourceNode {
            addr,
            physical: self.physical.clone(),
            desired: if self.context.is_null() {
                Value::Null
            } else {
                serde_json::json!({"publication":self.context})
            },
            desired_digest: self.digest.clone(),
            deps: self.deps.clone(),
            deletion: self.deletion,
            adopt: false,
        }
    }
}

/// An old physical resource awaiting dependency-safe cleanup after its successor exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Retirement {
    pub addr: ResourceAddr,
    pub old: InventoryItem,
}

/// Durable ownership binding between a branch deployment record and its CoW stack branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum StackBranchBinding {
    /// Write-ahead create intent persisted before calling `StackBranchPort::create`.
    PendingCreate {
        name: String,
        creation_token: String,
        as_of: contracts::branch::AsOfPoint,
        #[serde(deserialize_with = "member_specs_serde::deserialize")]
        members: Vec<contracts::branch_stack::MemberSpec>,
    },
    /// Confirmed ownership of the stack branch identified by its server-minted `stack_id`.
    Owned { name: String, stack_id: String },
}

impl StackBranchBinding {
    pub fn name(&self) -> &str {
        match self {
            Self::PendingCreate { name, .. } | Self::Owned { name, .. } => name,
        }
    }

    pub fn stack_id(&self) -> Option<&str> {
        match self {
            Self::PendingCreate { .. } => None,
            Self::Owned { stack_id, .. } => Some(stack_id),
        }
    }

    pub fn is_pending(&self) -> bool {
        matches!(self, Self::PendingCreate { .. })
    }
}

/// Write-ahead journal mutation applied atomically to a [`DeploymentRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry", rename_all = "camelCase")]
pub enum JournalEntry {
    Pending(Pending),
    Committed {
        #[serde(skip_serializing_if = "Value::is_null", default)]
        context: Value,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        adopted: bool,
        addr: ResourceAddr,
        id: PhysicalId,
        digest: Digest,
        physical: PhysicalName,
        deletion: DeletionPolicy,
        deps: Vec<ResourceAddr>,
        bindings: Vec<DependencyBinding>,
    },
    Removed {
        addr: ResourceAddr,
    },
    /// Atomically publish the new inventory identity and retain the superseded physical identity.
    ReplacementCreated {
        addr: ResourceAddr,
        item: InventoryItem,
        old: InventoryItem,
    },
    Retired {
        addr: ResourceAddr,
        id: PhysicalId,
    },
    /// Persist a write-ahead create intent before calling `StackBranchPort::create`.
    StackBranchPendingCreate {
        name: String,
        creation_token: String,
        as_of: contracts::branch::AsOfPoint,
        #[serde(deserialize_with = "member_specs_serde::deserialize")]
        members: Vec<contracts::branch_stack::MemberSpec>,
    },
    /// Record the server-minted `stack_id` once created or crash-recovered.
    StackBranchOwned {
        name: String,
        stack_id: String,
    },
    /// Clear the stack-branch binding after the stack branch has been deleted or aborted.
    StackBranchCleared,
}

/// Persisted deployment record for one [`StackTarget`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RecordWire")]
pub struct DeploymentRecord {
    pub generation: u64,
    pub spec_digest: Digest,
    pub applied_digest: Digest,
    stack_branch: Option<StackBranchBinding>,
    inventory: BTreeMap<ResourceAddr, InventoryItem>,
    pending: BTreeMap<ResourceAddr, Pending>,
    retiring: BTreeMap<(ResourceAddr, PhysicalId), Retirement>,
    owners: BTreeMap<PhysicalKey, ResourceAddr>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecordView<'a> {
    generation: u64,
    spec_digest: &'a Digest,
    applied_digest: &'a Digest,
    #[serde(skip_serializing_if = "Option::is_none")]
    stack_branch: Option<&'a StackBranchBinding>,
    #[serde(serialize_with = "inventory_serde::serialize")]
    inventory: &'a BTreeMap<ResourceAddr, InventoryItem>,
    #[serde(serialize_with = "serialize_rows")]
    pending: &'a BTreeMap<ResourceAddr, Pending>,
    #[serde(serialize_with = "serialize_rows")]
    retiring: &'a BTreeMap<(ResourceAddr, PhysicalId), Retirement>,
}

impl Serialize for DeploymentRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.view_with_branch(self.stack_branch.as_ref())
            .serialize(serializer)
    }
}

fn serialize_rows<K, V: Serialize, S: serde::Serializer>(
    rows: &BTreeMap<K, V>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(rows.values())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordWire {
    generation: u64,
    spec_digest: Digest,
    applied_digest: Digest,
    #[serde(default)]
    stack_branch: Option<StackBranchBinding>,
    #[serde(deserialize_with = "inventory_serde::deserialize")]
    inventory: BTreeMap<ResourceAddr, InventoryItem>,
    pending: Vec<Pending>,
    retiring: Vec<Retirement>,
}

impl TryFrom<RecordWire> for DeploymentRecord {
    type Error = StateError;

    fn try_from(wire: RecordWire) -> Result<Self, StateError> {
        let mut record = Self {
            generation: wire.generation,
            spec_digest: wire.spec_digest,
            applied_digest: wire.applied_digest,
            stack_branch: wire.stack_branch,
            inventory: wire.inventory,
            ..Self::default()
        };
        // A reload has no update-in-place exception. Each physical
        // identity must occur exactly once, even at the same address.
        for (addr, item) in record
            .inventory
            .iter()
            .chain(wire.retiring.iter().map(|row| (&row.addr, &row.old)))
        {
            if let Some(other) = record
                .owners
                .insert((addr.kind, item.id.clone()), addr.clone())
            {
                return Err(StateError::PhysicalOwnershipConflict {
                    addr: addr.clone(),
                    other,
                    id: item.id.clone(),
                });
            }
        }
        for row in wire.retiring {
            record.insert_retirement(row);
        }
        for row in wire.pending {
            if record.pending.insert(row.addr.clone(), row).is_some() {
                return Err(StateError::Storage("duplicate pending address".into()));
            }
        }
        Ok(record)
    }
}

// Resolve a live physical reference only when kind, name and identity agree.
// Desired graph edges cannot prove which incarnation a policy references.
pub(super) type BindingNames<'a> =
    BTreeMap<(super::types::ResourceKind, &'a str, &'a PhysicalId), &'a ResourceAddr>;
pub(super) fn binding_names(items: &BTreeMap<ResourceAddr, InventoryItem>) -> BindingNames<'_> {
    items
        .iter()
        .map(|(addr, item)| ((addr.kind, item.physical.as_str(), &item.id), addr))
        .collect()
}

pub(super) fn validate_pending_create<'a>(
    name: &str,
    creation_token: &str,
    as_of: contracts::branch::AsOfPoint,
    mut members: Cow<'a, [contracts::branch_stack::MemberSpec]>,
) -> Result<Cow<'a, [contracts::branch_stack::MemberSpec]>, StateError> {
    if name.is_empty() || creation_token.is_empty() {
        return Err(StateError::Storage(
            "empty stack branch name or creation token".into(),
        ));
    }
    if matches!(as_of, contracts::branch::AsOfPoint::Generation(_)) {
        return Err(StateError::Storage(
            "stack branch create intent requires Latest or TimestampMs as_of".into(),
        ));
    }
    if members.is_empty() || members.len() > contracts::branch_stack::MAX_STACK_MEMBERS {
        return Err(StateError::Storage(
            "stack branch create intent requires between 1 and MAX_STACK_MEMBERS members".into(),
        ));
    }
    for member in members.iter() {
        member
            .validate()
            .map_err(|err| StateError::Storage(err.to_string()))?;
    }
    if !members.is_sorted_by(|a, b| a < b) {
        let canonical = members.to_mut();
        canonical.sort();
        canonical.dedup();
    }
    Ok(members)
}

impl DeploymentRecord {
    /// Rebuild the same checked identity index as a serialized record reload.
    pub fn from_rows(
        inventory: BTreeMap<ResourceAddr, InventoryItem>,
        pending: Vec<Pending>,
        retiring: Vec<Retirement>,
    ) -> Result<Self, StateError> {
        Self::from_rows_with_branch(inventory, pending, retiring, None)
    }

    /// Rebuild a checked deployment record including an optional stack-branch ownership binding.
    pub fn from_rows_with_branch(
        inventory: BTreeMap<ResourceAddr, InventoryItem>,
        pending: Vec<Pending>,
        retiring: Vec<Retirement>,
        stack_branch: Option<StackBranchBinding>,
    ) -> Result<Self, StateError> {
        RecordWire {
            generation: 0,
            spec_digest: Digest::default(),
            applied_digest: Digest::default(),
            stack_branch,
            inventory,
            pending,
            retiring,
        }
        .try_into()
    }

    pub(crate) fn view_with_branch<'a>(
        &'a self,
        stack_branch: Option<&'a StackBranchBinding>,
    ) -> impl Serialize + 'a {
        let Self {
            generation,
            spec_digest,
            applied_digest,
            stack_branch: _,
            inventory,
            pending,
            retiring,
            owners: _,
        } = self;
        RecordView {
            generation: *generation,
            spec_digest,
            applied_digest,
            stack_branch,
            inventory,
            pending,
            retiring,
        }
    }

    pub fn stack_branch(&self) -> Option<&StackBranchBinding> {
        self.stack_branch.as_ref()
    }

    pub fn inventory(&self) -> &BTreeMap<ResourceAddr, InventoryItem> {
        &self.inventory
    }

    pub fn pending(&self) -> &BTreeMap<ResourceAddr, Pending> {
        &self.pending
    }

    pub fn retiring(&self) -> &BTreeMap<(ResourceAddr, PhysicalId), Retirement> {
        &self.retiring
    }

    pub(super) fn rebind_retirement(
        &mut self,
        key: &(ResourceAddr, PhysicalId),
        bindings: Vec<DependencyBinding>,
        context: Option<Value>,
    ) {
        if let Some(row) = self.retiring.get_mut(key) {
            if let Some(context) = context {
                row.old.context = context;
            }
            row.old.bindings = bindings;
        }
    }

    fn unpublish(&mut self, addr: &ResourceAddr) {
        self.pending.remove(addr);
        if let Some(item) = self.inventory.remove(addr) {
            self.owners.remove(&(addr.kind, item.id));
        }
    }

    fn publish(&mut self, addr: ResourceAddr, item: InventoryItem) {
        self.unpublish(&addr);
        self.owners
            .insert((addr.kind, item.id.clone()), addr.clone());
        self.inventory.insert(addr, item);
    }

    fn insert_retirement(&mut self, row: Retirement) {
        self.retiring
            .insert((row.addr.clone(), row.old.id.clone()), row);
    }

    /// Canonical journal transition, used both by state stores and read-only recovery projection.
    pub fn apply_journal(&mut self, entry: JournalEntry) -> Result<(), StateError> {
        match entry {
            JournalEntry::Pending(pending) => {
                self.pending.insert(pending.addr.clone(), pending);
            }
            JournalEntry::Committed {
                context,
                adopted,
                addr,
                id,
                digest,
                physical,
                deletion,
                deps,
                bindings,
            } => {
                self.check_identity(&addr, &id)?;
                self.publish(
                    addr,
                    InventoryItem {
                        context,
                        adopted,
                        id,
                        digest,
                        physical,
                        deletion,
                        deps,
                        bindings,
                    },
                );
            }
            JournalEntry::Removed { addr } => {
                self.unpublish(&addr);
            }
            JournalEntry::ReplacementCreated { addr, item, old } => {
                // A replay can arrive after the replacement was published.
                // Both complete rows must match, including dependency bindings.
                if !self.pending.contains_key(&addr)
                    && self.inventory.get(&addr) == Some(&item)
                    && self
                        .retiring
                        .get(&(addr.clone(), old.id.clone()))
                        .is_some_and(|row| row.old == old)
                {
                    return Ok(());
                }
                self.check_identity(&addr, &item.id)?;
                self.check_identity(&addr, &old.id)?;
                if item.id == old.id {
                    return Err(StateError::PhysicalOwnershipConflict {
                        addr: addr.clone(),
                        other: addr,
                        id: item.id,
                    });
                }
                self.publish(addr.clone(), item);
                self.owners
                    .insert((addr.kind, old.id.clone()), addr.clone());
                self.insert_retirement(Retirement { addr, old });
            }
            JournalEntry::Retired { addr, id } => {
                if addr.kind == super::ResourceKind::AutoIndex {
                    if let Some(p) = self.pending.get(&addr)
                        && !matches!(&p.op, PendingOp::DisableRetain{id: old} if old == &id)
                    {
                        return Err(StateError::Storage(
                            "Conflicting Auto-Index retirement".into(),
                        ));
                    }
                    self.pending.remove(&addr);
                }
                if self.retiring.remove(&(addr.clone(), id.clone())).is_some() {
                    self.owners.remove(&(addr.kind, id));
                }
            }
            JournalEntry::StackBranchPendingCreate {
                name,
                creation_token,
                as_of,
                members,
            } => {
                let members =
                    validate_pending_create(&name, &creation_token, as_of, Cow::Owned(members))?
                        .into_owned();
                if matches!(self.stack_branch, Some(StackBranchBinding::Owned { .. })) {
                    return Err(StateError::Storage(
                        "cannot record create intent while stack branch is already owned".into(),
                    ));
                }
                if let Some(StackBranchBinding::PendingCreate {
                    name: existing_name,
                    creation_token: existing_token,
                    as_of: existing_as_of,
                    members: existing_members,
                }) = &self.stack_branch
                    && (existing_name != &name
                        || existing_token != &creation_token
                        || existing_as_of != &as_of
                        || existing_members != &members)
                {
                    return Err(StateError::Storage(
                        "cannot overwrite existing stack branch create intent".into(),
                    ));
                }
                self.stack_branch = Some(StackBranchBinding::PendingCreate {
                    name,
                    creation_token,
                    as_of,
                    members,
                });
            }
            JournalEntry::StackBranchOwned { name, stack_id } => {
                if name.is_empty() || stack_id.is_empty() {
                    return Err(StateError::Storage(
                        "empty stack branch name or stack_id".into(),
                    ));
                }
                if let Some(StackBranchBinding::Owned {
                    name: existing_name,
                    stack_id: existing_id,
                }) = &self.stack_branch
                    && (existing_name != &name || existing_id != &stack_id)
                {
                    return Err(StateError::Storage(
                        "cannot overwrite existing stack branch ownership".into(),
                    ));
                }
                self.stack_branch = Some(StackBranchBinding::Owned { name, stack_id });
            }
            JournalEntry::StackBranchCleared => {
                self.stack_branch = None;
            }
        }
        Ok(())
    }

    fn check_identity(&self, addr: &ResourceAddr, id: &PhysicalId) -> Result<(), StateError> {
        // A normal commit may update its own current inventory item, but cannot claim
        // anyone else's physical identity or reuse a superseded identity awaiting cleanup.
        if let Some(other) = self.owners.get(&(addr.kind, id.clone()))
            && (other != addr || self.inventory.get(addr).is_none_or(|item| item.id != *id))
        {
            return Err(StateError::PhysicalOwnershipConflict {
                addr: addr.clone(),
                other: other.clone(),
                id: id.clone(),
            });
        }
        Ok(())
    }
}

mod member_specs_serde {
    use contracts::branch_stack::{MemberService, MemberSpec};
    use serde::{Deserialize, Deserializer};

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WireMemberSpec {
        service: MemberService,
        resource: String,
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<MemberSpec>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = Vec::<WireMemberSpec>::deserialize(deserializer)?;
        Ok(raw
            .into_iter()
            .map(|m| MemberSpec::new(m.service, m.resource))
            .collect())
    }
}

mod inventory_serde {
    use super::{InventoryItem, ResourceAddr};
    use crate::engine::types::ResourceKind;
    use serde::de::{self, MapAccess, Visitor};
    use serde::ser::SerializeMap;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;
    use std::collections::btree_map::Entry;
    use std::fmt;
    use std::ops::Bound;

    fn cmp_kind_key(a: ResourceKind, b: ResourceKind) -> std::cmp::Ordering {
        a.as_str()
            .bytes()
            .chain(std::iter::once(b':'))
            .cmp(b.as_str().bytes().chain(std::iter::once(b':')))
    }

    struct WireKey<'a>(&'a ResourceAddr);

    impl Serialize for WireKey<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_str(&format_args!("{}:{}", self.0.kind.as_str(), self.0.logical))
        }
    }

    pub fn serialize<S>(
        map: &BTreeMap<ResourceAddr, InventoryItem>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut out = serializer.serialize_map(Some(map.len()))?;
        let mut remaining = map.len();
        if remaining > 0 {
            let mut kinds = ResourceKind::ALL;
            kinds.sort_unstable_by(|a, b| cmp_kind_key(*a, *b));
            for kind in kinds {
                let start = ResourceAddr::new(kind, String::new());
                for (addr, item) in map
                    .range((Bound::Included(&start), Bound::Unbounded))
                    .take_while(|(addr, _)| addr.kind == kind)
                {
                    out.serialize_entry(&WireKey(addr), item)?;
                    remaining -= 1;
                }
                if remaining == 0 {
                    break;
                }
            }
        }
        out.end()
    }

    struct Key(ResourceAddr);

    impl<'de> Deserialize<'de> for Key {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct KeyVisitor;
            impl Visitor<'_> for KeyVisitor {
                type Value = Key;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("inventory resource key")
                }
                fn visit_str<E: de::Error>(self, raw: &str) -> Result<Self::Value, E> {
                    ResourceAddr::parse_key(raw)
                        .map(Key)
                        .ok_or_else(|| E::custom(format!("invalid inventory resource key `{raw}`")))
                }
            }
            deserializer.deserialize_str(KeyVisitor)
        }
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<ResourceAddr, InventoryItem>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct InventoryVisitor;
        impl<'de> Visitor<'de> for InventoryVisitor {
            type Value = BTreeMap<ResourceAddr, InventoryItem>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an inventory map")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some(Key(addr)) = map.next_key()? {
                    match out.entry(addr) {
                        Entry::Vacant(slot) => {
                            slot.insert(map.next_value()?);
                        }
                        Entry::Occupied(entry) => {
                            return Err(de::Error::custom(format!(
                                "duplicate inventory resource key `{}`",
                                entry.key().to_key()
                            )));
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(InventoryVisitor)
    }
}

/// Persistence and exclusive lease port for stack deployment records.
///
/// Implemented over `/stack/v1` in Phase S5 and in-memory in tests.
#[async_trait]
pub trait StackStatePort: Send + Sync {
    fn destroying(&self) -> bool {
        false
    }
    /// Registries whose service publications rotate the journal header share
    /// their writer lock with the driver for the duration of that RPC.
    fn publication_lock(&self) -> Option<&tokio::sync::Mutex<()>> {
        None
    }

    /// Loads the current deployment record (returning a zero-generation empty record if absent).
    async fn load(&self, target: &StackTarget) -> Result<DeploymentRecord, StateError>;

    /// Acquires an exclusive deployment lease for `ttl`, or returns [`StateError::StackBusy`]
    /// if another live holder currently owns it.
    async fn acquire_lease(
        &self,
        target: &StackTarget,
        holder: &str,
        intent: LeaseIntent,
        ttl: Duration,
    ) -> Result<Lease, StateError>;

    /// Extends an active lease held by the caller without changing its fencing token,
    /// or returns [`StateError::LeaseLost`].
    async fn renew_lease(
        &self,
        target: &StackTarget,
        lease: &Lease,
        ttl: Duration,
    ) -> Result<Lease, StateError>;

    /// Releases an active lease if still owned by `lease`.
    async fn release_lease(&self, target: &StackTarget, lease: &Lease) -> Result<(), StateError>;

    /// Checks the current authoritative lease without writing state. This is a pre-dispatch
    /// checkpoint; a driver must additionally enforce the lease at remote mutation commit.
    async fn check_lease(&self, target: &StackTarget, lease: &Lease) -> Result<(), StateError>;

    /// Applies one lease-fenced write-ahead journal entry to the target's deployment record
    /// atomically, using the canonical `DeploymentRecord::apply_journal` transition.
    async fn journal(
        &self,
        target: &StackTarget,
        lease: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError>;

    /// Publish a successful unchanged plan under the same generation.
    /// Stores without deployment summaries only need to fence completion.
    async fn finalize_unchanged(
        &self,
        target: &StackTarget,
        lease: &Lease,
        _generation: u64,
        _spec_digest: &Digest,
    ) -> Result<(), StateError> {
        self.check_lease(target, lease).await
    }

    /// Finalizes a generation after all mutations have settled (`pending` and `retiring` must be empty).
    async fn commit(
        &self,
        target: &StackTarget,
        lease: &Lease,
        generation: u64,
        spec_digest: &Digest,
    ) -> Result<DeploymentRecord, StateError>;
}
