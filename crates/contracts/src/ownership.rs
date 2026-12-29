//! Internal container lifetime. The opaque key selects a claim, never a principal.
use crate::{authz::validate_namespace, containers::Create, table::decision::DecisionId};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContainerClaim {
    pub tenant: String,
    pub incarnation: u64,
    pub generation: std::num::NonZeroU64,
    pub home: Option<[u8; 16]>,
    pub decision: DecisionId,
    pub request: Create,
    pub root_dataset: Option<u64>,
}

impl ContainerClaim {
    pub fn validate(&self) -> Result<()> {
        validate_namespace(&self.tenant)?;
        let mut request = self.request.clone();
        if let Some(dataset) = self.root_dataset {
            if dataset == 0
                || request.kind != crate::containers::Kind::Share
                || request.name != format!("dataset-{dataset}")
                || request.creation_token.is_some()
                || request.mode.is_some_and(|mode| mode > 0o7777)
            {
                return Err(Error::Unauthorized);
            }
            request.mode = None;
        }
        crate::containers::validate_create(&request)?;
        self.decision.transaction.validate()?;
        if self.incarnation == 0
            || self.home == Some([0; 16])
            || self.decision.scope != slot(self.request.kind, &self.request.name)
            || self.decision.authority.is_some()
        {
            return Err(Error::corruption("invalid container lifetime"));
        }
        Ok(())
    }
    pub fn token(&self) -> String {
        let (scope, transaction) = self.decision.logical_key();
        format!(
            "{}{}",
            model::hex::encode(scope),
            model::hex::encode(transaction)
        )
    }
}

/// The original catalog must attest a durable cancellation or completed retirement.
pub trait Settlement {
    fn settled(&self, claim: &ContainerClaim) -> Result<bool>;
    fn deleting(&self, claim: &ContainerClaim) -> Result<bool>;
}

/// Stored metadata and optional root-authored boundary policy for a namespace (`authz/v1/ns/<ns>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceRecord {
    pub namespace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boundary_policy_json: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimReceipt {
    claim: ContainerClaim,
    released: bool,
    cancelled: bool,
}
fn slot(kind: crate::containers::Kind, name: &str) -> [u8; 32] {
    model::ChunkId::from_parts([
        b"gamja/container/".as_slice(),
        kind.prefix().as_bytes(),
        name.as_bytes(),
    ])
    .0
}

/// Catalog-side decision fence. Insertion and cancellation compete for the
/// same absent key. A bound dataset can only advance to final retirement.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRecord {
    pub claim: ContainerClaim,
    pub state: OwnerState,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub enum OwnerState {
    Bound(u64),
    Cancelled,
    DeletePrepared(u64),
    Deleted(u64),
}

pub trait ClaimCatalog: Settlement {
    fn create_claimed(
        &self,
        authority: &Claims<'_>,
        claim: &ContainerClaim,
    ) -> Result<crate::containers::Container>;
    fn cancel_claimed(&self, authority: &Claims<'_>, claim: &ContainerClaim) -> Result<()>;
    fn verified_owner(&self, container: &crate::containers::Container) -> Result<ContainerClaim>;
}

use crate::containers::ownership::revision_condition;
use crate::stack_rpc::bucket::Record;
use crate::table::{
    AttributeValue as Value, GetItemReq, KeyScalar, PlatformTableClient, TableId, TableKey,
    TransactWriteAction as Write, TransactWriteReq, platform_specs::auth_policies_spec,
};
use model::ChunkId;
/// Stored S3 bucket resource policy (`authz-resource/v1/s3/<bucket>`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcePolicyRecord {
    pub bucket_id: String,
    pub owner_generation: u64,
    /// Resource epoch at publication. Removal and recreation cannot reuse a revision.
    pub revision: u64,
    pub bucket: String,
    pub authoring_namespace: String,
    pub policy_json: String,
    pub updated_at: u64,
}

/// Only the policy authority and the catalog share this protocol. Resolve existing
/// tables without provisioning anything on a failed catalog request.
pub struct Claims<'a> {
    tables: &'a PlatformTableClient,
    id: TableId,
}

fn key(pk: &str, sk: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: Some(KeyScalar::String(sk.into())),
    }
}

impl<'a> Claims<'a> {
    pub fn open(tables: &'a PlatformTableClient) -> Result<Self> {
        let id = tables
            .resolve_readonly(&auth_policies_spec().name)?
            .ok_or(Error::Unauthorized)?;
        Ok(Self { tables, id })
    }
    fn read(&self, pk: &str, sk: &str) -> Result<Option<Vec<u8>>> {
        let row = self
            .tables
            .tables()
            .get_item(&GetItemReq {
                table_id: self.id,
                key: key(pk, sk),
                consistent_read: true,
                projection_expr: Some("val".into()),
                expr_attr_names: Default::default(),
            })?
            .item;
        row.map(|mut r| match r.remove("val") {
            Some(Value::B(raw))
                if raw.len() <= crate::containers::ownership::MAX_AUTHZ_RECORD_BYTES =>
            {
                Ok(raw)
            }
            _ => Err(Error::corruption("invalid tenant authority record")),
        })
        .transpose()
    }
    fn put(&self, sk: &str, prior: Option<&[u8]>, raw: Vec<u8>) -> Write {
        self.record("other", sk, sk, prior, raw)
    }
    fn record(&self, pk: &str, sk: &str, full: &str, prior: Option<&[u8]>, raw: Vec<u8>) -> Write {
        Record {
            previous: prior.map(|v| ChunkId::from_bytes(v).0),
            value: Some(raw),
        }
        .action(self.id, pk, sk, full, None)
    }
    fn commit(&self, actions: Vec<Write>) -> Result<()> {
        self.tables
            .tables()
            .transact_write(&TransactWriteReq::untokenized(actions))
            .map(|_| ())
    }
    pub fn epoch_guard(&self, epoch: u64) -> Write {
        Write::ConditionCheck {
            table_id: self.id,
            key: key("meta", "epoch"),
            condition: revision_condition(ChunkId::from_bytes(&epoch.to_be_bytes())),
        }
    }

    fn bucket_owners(&self) -> Result<Self> {
        let id = self
            .tables
            .resolve_readonly(&crate::table::platform_specs::auth_resource_policies_spec().name)?
            .ok_or(Error::Unauthorized)?;
        Ok(Self {
            tables: self.tables,
            id,
        })
    }

    /// The deadline fences the acquisition. Once acquired, only the original claim can resume.
    #[cfg(feature = "object")]
    pub fn bind_bucket(&self, request: &Create, home: [u8; 16]) -> Result<ContainerClaim> {
        use crate::containers::{
            Kind, bucket_attempt,
            ownership::{BucketOwnerRecord, BucketOwnerState, bucket_owner_s3_key},
        };
        let token = request
            .creation_token
            .as_deref()
            .ok_or(Error::Unauthorized)?;
        let (generation, attempt) = bucket_attempt(&request.name, token)?;
        if request.kind != Kind::Bucket || home == [0; 16] {
            return Err(Error::Unauthorized);
        }
        let owners = self.bucket_owners()?;
        let sk = bucket_owner_s3_key(&request.name);
        let raw = owners.read("other", &sk)?.ok_or(Error::Unauthorized)?;
        let mut row: BucketOwnerRecord = serde_json::from_slice(&raw)
            .map_err(|_| Error::corruption("invalid bucket reservation"))?;
        if row.bucket != request.name
            || row.creation_token != request.creation_token
            || row.generation != generation
        {
            return Err(Error::Unauthorized);
        }
        if row.state == BucketOwnerState::Creating
            && (row.bucket_id.is_some()
                || row.attempt_id != Some(attempt)
                || row.lease_expires_at_ms.is_none())
        {
            return Err(Error::Unauthorized);
        }
        if let Some(decision) = row.claim {
            let (receipt, _) = self
                .receipt(&claim_key(&decision.scope))?
                .ok_or(Error::Unauthorized)?;
            let claim = receipt.claim;
            if receipt.released
                || claim.decision != decision
                || claim.home != Some(home)
                || claim.request != *request
                || claim.tenant != row.owner_namespace
                || claim.incarnation != row.tenant_incarnation
            {
                return Err(Error::Unauthorized);
            }
            self.verify_tenant(&claim)?;
            return Ok(claim);
        }
        let deadline = row.lease_expires_at_ms.ok_or(Error::Unauthorized)?;
        if row.state != BucketOwnerState::Creating || deadline <= model::time::now_ms() {
            return Err(Error::Unauthorized);
        }
        let (claim, mut actions) = self.plan(
            &row.owner_namespace,
            row.tenant_incarnation,
            request.clone(),
            Some(home),
        )?;
        if claim.generation.get() != generation {
            return Err(Error::Unauthorized);
        }
        row.claim = Some(claim.decision);
        actions.push(owners.put(
            &sk,
            Some(&raw),
            serde_json::to_vec(&row).map_err(Error::backend)?,
        ));
        let mut req = TransactWriteReq::untokenized(actions);
        req.client_request_token = Some(model::hex::encode(&claim.decision.transaction.0));
        self.tables.tables().transact_write_before(&req, deadline)?;
        Ok(claim)
    }

    fn verify_tenant(&self, c: &ContainerClaim) -> Result<()> {
        c.validate()?;
        if self.incarnation(&c.tenant)? != c.incarnation {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    fn counts(&self, ns: &str) -> Result<(NamespaceCounts, Vec<u8>)> {
        validate_namespace(ns)?;
        let raw = self
            .read(&format!("ns:{ns}"), "meta/counts")?
            .ok_or(Error::Unauthorized)?;
        let counts = serde_json::from_slice(&raw)
            .map_err(|_| Error::corruption("invalid namespace counts"))?;
        Ok((counts, raw))
    }
    pub fn count(&self, ns: &str) -> Result<u64> {
        Ok(self.counts(ns)?.0.resources)
    }
    fn change_count(&self, c: &ContainerClaim, acquire: bool) -> Result<Write> {
        let ns = &c.tenant;
        let (mut counts, raw) = self.counts(ns)?;
        if counts.incarnation.get() != c.incarnation {
            return Err(Error::Unauthorized);
        }
        counts.resources = if acquire {
            counts.resources.checked_add(1)
        } else {
            counts.resources.checked_sub(1)
        }
        .ok_or_else(|| Error::corruption("invalid claim count transition"))?;
        Ok(self.record(
            &format!("ns:{ns}"),
            "meta/counts",
            &format!("authz/v1/ns/{ns}/meta/counts"),
            Some(&raw),
            serde_json::to_vec(&counts).map_err(Error::backend)?,
        ))
    }
    fn receipt(&self, k: &str) -> Result<Option<(ClaimReceipt, Vec<u8>)>> {
        self.read("other", k)?
            .map(|raw| {
                let receipt: ClaimReceipt = serde_json::from_slice(&raw)
                    .map_err(|_| Error::corruption("invalid container claim"))?;
                receipt.claim.validate()?;
                if (receipt.cancelled && !receipt.released)
                    || k != claim_key(&receipt.claim.decision.scope)
                {
                    return Err(Error::corruption("claim key mismatch"));
                }
                Ok((receipt, raw))
            })
            .transpose()
    }
    /// The slot addresses the current decision. A released slot may be replaced
    /// only against its exact receipt. The transaction distinguishes all lifetimes.
    #[cfg(feature = "object")]
    pub fn reserve(
        &self,
        tenant: &str,
        incarnation: u64,
        policy_epoch: u64,
        request: Create,
    ) -> Result<ContainerClaim> {
        if request.creation_token.is_some() {
            return Err(Error::Unauthorized);
        }
        for _ in 0..8 {
            let (claim, mut changes) =
                self.prepare(tenant, incarnation, request.clone(), None, None)?;
            changes.push(self.epoch_guard(policy_epoch));
            match self.commit(changes) {
                Err(Error::Conflict(_)) if self.epoch()? == policy_epoch => continue,
                other => return other.map(|_| claim),
            }
        }
        Err(Error::conflict("concurrent container claims"))
    }
    /// Stack publication already guards the live policy epoch in its transaction.
    #[cfg(feature = "object")]
    pub fn plan(
        &self,
        tenant: &str,
        incarnation: u64,
        request: Create,
        home: Option<[u8; 16]>,
    ) -> Result<(ContainerClaim, Vec<Write>)> {
        self.prepare(tenant, incarnation, request, home, None)
    }

    pub fn reserve_root(
        &self,
        tenant: &str,
        incarnation: u64,
        request: Create,
        home: [u8; 16],
        dataset: u64,
    ) -> Result<ContainerClaim> {
        let epoch = self.epoch()?;
        let (claim, mut changes) =
            self.prepare(tenant, incarnation, request, Some(home), Some(dataset))?;
        changes.push(self.epoch_guard(epoch));
        self.commit(changes)?;
        Ok(claim)
    }

    fn next_generation(old: Option<&(ClaimReceipt, Vec<u8>)>) -> Result<std::num::NonZeroU64> {
        Ok(match old {
            Some((prior, _)) if prior.released && !prior.cancelled => {
                prior.claim.generation.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("resource generation exhausted".into())
                })?
            }
            Some((prior, _)) => prior.claim.generation,
            None => std::num::NonZeroU64::MIN,
        })
    }
    pub fn bucket_generation(&self, name: &str) -> Result<u64> {
        let old = self.receipt(&claim_key(&slot(crate::containers::Kind::Bucket, name)))?;
        Ok(Self::next_generation(old.as_ref())?.get())
    }
    fn prepare(
        &self,
        tenant: &str,
        incarnation: u64,
        request: Create,
        home: Option<[u8; 16]>,
        root_dataset: Option<u64>,
    ) -> Result<(ContainerClaim, Vec<Write>)> {
        let scope = slot(request.kind, &request.name);
        let k = claim_key(&scope);
        let old = self.receipt(&k)?;
        let generation = Self::next_generation(old.as_ref())?;
        let claim = ContainerClaim {
            generation,
            root_dataset,
            tenant: tenant.into(),
            incarnation,
            home,
            request,
            decision: DecisionId {
                scope,
                transaction: crate::table::TransactId::random()?,
                authority: None,
            },
        };
        self.verify_tenant(&claim)?;
        if let Some((receipt, raw)) = &old
            && !receipt.released
        {
            if (home.is_some() && (root_dataset.is_none() || home != receipt.claim.home))
                || receipt.claim.root_dataset != root_dataset
                || receipt.claim.request != claim.request
                || receipt.claim.tenant != tenant
                || receipt.claim.incarnation != incarnation
            {
                return Err(Error::conflict("different creation already pending"));
            }
            return Ok((
                receipt.claim.clone(),
                vec![Write::ConditionCheck {
                    table_id: self.id,
                    key: key("other", &k),
                    condition: revision_condition(ChunkId::from_bytes(raw)),
                }],
            ));
        }
        let receipt = ClaimReceipt {
            claim,
            released: false,
            cancelled: false,
        };
        let actions = vec![
            self.put(
                &k,
                old.as_ref().map(|(_, raw)| raw.as_slice()),
                serde_json::to_vec(&receipt).map_err(Error::backend)?,
            ),
            self.change_count(&receipt.claim, true)?,
        ];
        Ok((receipt.claim, actions))
    }
    pub fn bind(&self, request: &Create, home: [u8; 16]) -> Result<ContainerClaim> {
        let token = request
            .creation_token
            .as_deref()
            .ok_or(Error::Unauthorized)?;
        if token.len() != 96 || !token.bytes().all(|b| b.is_ascii_hexdigit()) || home == [0; 16] {
            return Err(Error::Unauthorized);
        }
        let k = format!("container-claim/{}", &token[..64]);
        let (mut receipt, raw) = self.receipt(&k)?.ok_or(Error::Unauthorized)?;
        let c = &mut receipt.claim;
        let mut expected = c.request.clone();
        expected.creation_token = Some(c.token());
        if c.root_dataset.is_some()
            || receipt.released
            || expected != *request
            || c.home.is_some_and(|h| h != home)
        {
            return Err(Error::Unauthorized);
        }
        self.verify_tenant(c)?;
        if c.home.is_none() {
            c.home = Some(home);
            self.commit(vec![self.put(
                &k,
                Some(&raw),
                serde_json::to_vec(&receipt).map_err(Error::backend)?,
            )])?;
        }
        Ok(receipt.claim)
    }
    pub fn release(&self, c: &ContainerClaim, proof: &dyn Settlement) -> Result<()> {
        let k = claim_key(&c.decision.scope);
        let (receipt, raw) = self.receipt(&k)?.ok_or(Error::Unauthorized)?;
        if receipt.claim != *c {
            // Only a released slot can have a successor. Never touch its count.
            if receipt.claim.decision != c.decision && proof.settled(c)? {
                return Ok(());
            }
            return Err(Error::conflict("container decision changed"));
        }
        if receipt.released {
            return Ok(());
        }
        if !proof.settled(c)? {
            return Err(Error::conflict("container settlement unproven"));
        }
        let actions = self.release_actions(c, receipt, raw, true)?;
        self.commit(actions)
    }

    /// Called by a catalog participant holding the exact guarded delete intent.
    pub fn plan_delete(&self, c: &ContainerClaim) -> Result<Vec<Write>> {
        let (receipt, raw) = self
            .receipt(&claim_key(&c.decision.scope))?
            .ok_or(Error::Unauthorized)?;
        if receipt.claim != *c || receipt.released || c.root_dataset.is_some() {
            return Err(Error::conflict("resource generation changed"));
        }
        self.release_actions(c, receipt, raw, false)
    }

    pub fn decide_delete(
        &self,
        c: &ContainerClaim,
        container: &crate::containers::Container,
        proof: &dyn Settlement,
    ) -> Result<()> {
        if !proof.deleting(c)? {
            return Err(Error::conflict("missing deletion fence"));
        }
        let (receipt, raw) = self
            .receipt(&claim_key(&c.decision.scope))?
            .ok_or(Error::Unauthorized)?;
        if receipt.claim.generation > c.generation
            || (receipt.claim == *c && receipt.released && !receipt.cancelled)
        {
            return Ok(());
        }
        if receipt.claim != *c || receipt.released || c.root_dataset.is_some() {
            return Err(Error::Unauthorized);
        }
        let mut actions = self.release_actions(c, receipt, raw, false)?;
        if c.request.kind == crate::containers::Kind::Bucket && c.request.creation_token.is_some() {
            actions.extend(self.bucket_removal(container, &c.tenant, Some(c))?);
        }
        self.commit(actions)
    }

    pub fn bucket_removal(
        &self,
        container: &crate::containers::Container,
        account: &str,
        claim: Option<&ContainerClaim>,
    ) -> Result<Vec<Write>> {
        use crate::containers::ownership::{
            BucketOwnerRecord, BucketOwnerState, bucket_owner_s3_key,
        };
        let owners = self.bucket_owners()?;
        let name = &container.name;
        let sk = bucket_owner_s3_key(name);
        let raw = owners.read("other", &sk)?.ok_or(Error::Unauthorized)?;
        let row: BucketOwnerRecord =
            serde_json::from_slice(&raw).map_err(|_| Error::corruption("invalid bucket owner"))?;
        let instance = container.bucket_instance_id();
        if row.bucket != *name
            || row.owner_namespace != account
            || row.creation_token != container.creation_token
            || row.tenant_incarnation != self.incarnation(account)?
            || claim.is_some_and(|c| Some(c.decision) != row.claim || c.request.name != *name)
            || match row.state {
                BucketOwnerState::Active => row.bucket_id.as_ref() != Some(&instance),
                BucketOwnerState::Creating => claim.is_none() || row.bucket_id.is_some(),
            }
        {
            return Err(Error::Unauthorized);
        }
        let deletion = |raw: Option<&[u8]>, pk: &str, sk: &str| {
            Record {
                previous: raw.map(|v| ChunkId::from_bytes(v).0),
                value: None,
            }
            .action(owners.id, pk, sk, sk, None)
        };
        let mut actions = vec![deletion(Some(&raw), "other", &sk)];
        let policy = owners.read("s3", name)?;
        if let Some(raw) = &policy {
            let current: ResourcePolicyRecord = serde_json::from_slice(raw)
                .map_err(|_| Error::corruption("invalid bucket policy"))?;
            if current.bucket != *name
                || current.bucket_id != instance
                || current.owner_generation != row.generation
                || current.revision == 0
            {
                return Err(Error::Unauthorized);
            }
            let prior = owners.counter("epoch")?.ok_or(Error::Unauthorized)?;
            let next = prior
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("resource epoch exhausted".into()))?;
            actions.push(
                Record {
                    previous: Some(ChunkId::from_bytes(&prior.to_be_bytes()).0),
                    value: Some(next.to_be_bytes().to_vec()),
                }
                .action(
                    owners.id,
                    "meta",
                    "epoch",
                    "authz-resource/v1/epoch",
                    Some(self.epoch()?.saturating_add(next)),
                ),
            );
        }
        actions.push(deletion(policy.as_deref(), "s3", name));
        Ok(actions)
    }

    fn release_actions(
        &self,
        c: &ContainerClaim,
        mut receipt: ClaimReceipt,
        raw: Vec<u8>,
        cancelled: bool,
    ) -> Result<Vec<Write>> {
        self.verify_tenant(c)?;
        let k = claim_key(&c.decision.scope);
        receipt.released = true;
        receipt.cancelled = cancelled;
        let mut actions = vec![
            self.put(
                &k,
                Some(&raw),
                serde_json::to_vec(&receipt).map_err(Error::backend)?,
            ),
            self.change_count(c, false)?,
        ];
        // A cancelled catalog insertion may leave a claimed Creating row. Only the
        // terminal proof above permits removing it, in the same release decision.
        if cancelled
            && c.request.kind == crate::containers::Kind::Bucket
            && c.request.creation_token.is_some()
        {
            use crate::containers::ownership::{
                BucketOwnerRecord, BucketOwnerState, bucket_owner_s3_key,
            };
            let owners = self.bucket_owners()?;
            let sk = bucket_owner_s3_key(&c.request.name);
            if let Some(raw) = owners.read("other", &sk)? {
                let row: BucketOwnerRecord = serde_json::from_slice(&raw)
                    .map_err(|_| Error::corruption("invalid bucket reservation"))?;
                if row.state == BucketOwnerState::Creating && row.claim == Some(c.decision) {
                    actions.push(Write::Delete {
                        table_id: owners.id,
                        key: key("other", &sk),
                        condition: Some(revision_condition(ChunkId::from_bytes(&raw))),
                    });
                }
            }
        }
        Ok(actions)
    }
}
fn claim_key(scope: &[u8; 32]) -> String {
    format!("container-claim/{}", model::hex::encode(scope))
}
impl Claims<'_> {
    pub fn verify_claim(&self, c: &ContainerClaim) -> Result<()> {
        self.verify_tenant(c)?;
        let (receipt, _) = self
            .receipt(&claim_key(&c.decision.scope))?
            .ok_or(Error::Unauthorized)?;
        if receipt.released || receipt.claim != *c {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
/// Atomic per-namespace O(1) entity counters (`authz/v1/ns/<ns>/meta/counts`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceCounts {
    pub incarnation: std::num::NonZeroU64,
    pub resources: u64,
    pub policies: u64,
    pub roles: u64,
}

impl Claims<'_> {
    fn counter(&self, key: &str) -> Result<Option<u64>> {
        self.read("meta", key)?
            .map(|v| {
                v.try_into()
                    .map(u64::from_be_bytes)
                    .map_err(|_| Error::corruption("bad authority counter"))
            })
            .transpose()
    }
    pub fn epoch(&self) -> Result<u64> {
        self.counter("epoch")?
            .ok_or_else(|| Error::corruption("missing policy epoch"))
    }
    pub fn incarnation(&self, ns: &str) -> Result<u64> {
        validate_namespace(ns)?;
        let raw = self.read("namespaces", ns)?.ok_or(Error::Unauthorized)?;
        let record: NamespaceRecord =
            serde_json::from_slice(&raw).map_err(|_| Error::corruption("invalid namespace"))?;
        if record.namespace != ns {
            return Err(Error::Unauthorized);
        }
        Ok(self.counts(ns)?.0.incarnation.get())
    }
    pub fn create_namespace(&self, record: &NamespaceRecord, max: u64) -> Result<u64> {
        let ns = &record.namespace;
        validate_namespace(ns)?;
        let epoch = self.counter("epoch")?;
        let count = self.counter("ns_count")?;
        if crate::authz::quota::reached(max, count.unwrap_or_default()) {
            return Err(Error::ResourceExhausted(
                "authz namespace quota exceeded".into(),
            ));
        }
        if epoch.is_none() && count.is_some() {
            return Err(Error::corruption("missing creation epoch"));
        }
        let next = epoch
            .unwrap_or_default()
            .checked_add(1)
            .and_then(std::num::NonZeroU64::new)
            .ok_or_else(|| Error::ResourceExhausted("authz epoch exhausted".into()))?;
        let n = count
            .unwrap_or_default()
            .checked_add(1)
            .ok_or_else(|| Error::corruption("namespace count overflow"))?;
        let mut changes = vec![
            self.record(
                "meta",
                "epoch",
                "authz/v1/epoch",
                epoch.map(u64::to_be_bytes).as_ref().map(|n| n.as_slice()),
                next.get().to_be_bytes().to_vec(),
            ),
            self.record(
                "namespaces",
                ns,
                &format!("authz/v1/ns/{ns}"),
                None,
                serde_json::to_vec(record).map_err(Error::backend)?,
            ),
            self.record(
                "meta",
                "ns_count",
                "authz/v1/meta/ns_count",
                count.map(u64::to_be_bytes).as_ref().map(|n| n.as_slice()),
                n.to_be_bytes().to_vec(),
            ),
            self.record(
                &format!("ns:{ns}"),
                "meta/counts",
                &format!("authz/v1/ns/{ns}/meta/counts"),
                None,
                serde_json::to_vec(&NamespaceCounts {
                    incarnation: next,
                    resources: 0,
                    policies: 0,
                    roles: 0,
                })
                .map_err(Error::backend)?,
            ),
        ];
        for change in &mut changes[..2] {
            if let Write::Put { item, .. } = change {
                item.insert("epoch_bucket".into(), Value::S("all".into()));
                item.insert("epoch".into(), Value::N(next.to_string()));
            }
        }
        self.commit(changes)?;
        Ok(next.get())
    }
}
