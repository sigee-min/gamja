//! Admission for a mounted set of storage participants.
use super::{QuotaEnforcer, QuotaRule, QuotaScope, RateLimitDecision, quota::QuotaReservation};
use crate::MicroStoreRouter;
use contracts::storage::{KvBatchOp, KvCommitStatus, encode_tkv1_ops};
use contracts::{containers::Kind, ownership::ContainerClaim, storage::Replacement};
use model::{DatasetId, Error, Result, time::now_ms};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};
use volume::kv::Retained;

const POLICY: &[u8] = b"\x82cat/storage-policy";

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    revision: u64,
    rules: Vec<(QuotaScope, QuotaRule)>,
}

pub(crate) const BRANCH_OWNER: &[u8] = b"\x82branch_owner/";
pub(crate) const SNAPSHOT_OWNER: &[u8] = b"\x82worm_owner/";

#[derive(serde::Serialize, serde::Deserialize)]
struct ReferenceOwner {
    dataset: u64,
    bytes: u64,
    claim: ContainerClaim,
}

fn owners(raw: &[u8]) -> Result<Vec<ReferenceOwner>> {
    let owners: Vec<ReferenceOwner> =
        serde_json::from_slice(raw).map_err(|_| Error::corruption("invalid retained reference"))?;
    for owner in &owners {
        owner.claim.validate()?;
    }
    Ok(owners)
}

pub struct Lifetime {
    pub claim: Arc<ContainerClaim>,
    pub lease: Box<dyn Send + Sync>,
}

pub trait Ownership: Send + Sync {
    fn contribution_owner(&self, dataset: DatasetId) -> Result<Arc<ContainerClaim>>;
    /// The claim already in memory. Admission asks from inside catalog work
    /// too, so this must neither lock nor read a Store.
    fn cached_owner(&self, _: DatasetId) -> Option<Arc<ContainerClaim>> {
        None
    }
    fn acquire(&self, dataset: DatasetId) -> Result<Lifetime>;
}

struct State {
    enforcer: Arc<QuotaEnforcer>,
    active: AtomicUsize,
    uncertain: AtomicBool,
    warnings: AtomicU64,
    rejected: AtomicU64,
}

const SEALED: usize = usize::MAX;

pub struct Publication {
    state: Arc<State>,
    catalog: Weak<dyn Ownership>,
    router: Weak<MicroStoreRouter>,
}

struct Admission(Arc<State>);
impl Drop for Admission {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Release);
    }
}

struct Hold {
    admission: Admission,
    _lifetime: Lifetime,
    reservation: QuotaReservation,
}

impl volume::CommitGuard for Hold {
    fn disarm(&mut self) {
        let state = &self.admission.0;
        match self.reservation.commit() {
            Some(warnings) => {
                state.warnings.fetch_add(warnings, Ordering::Relaxed);
            }
            None => state.uncertain.store(true, Ordering::Release),
        }
    }
    fn indeterminate(&mut self) {
        self.reservation.unresolved();
        self.admission.0.uncertain.store(true, Ordering::Release);
    }
}

fn scopes(claim: &ContainerClaim, dataset: DatasetId) -> BTreeSet<QuotaScope> {
    let name = &claim.request.name;
    let tag = format!("dataset-{}", dataset.0);
    let resource = match claim.request.kind {
        Kind::Bucket => QuotaScope::Bucket,
        Kind::Share => QuotaScope::Volume,
    };
    [
        QuotaScope::Tenant(claim.tenant.clone()),
        QuotaScope::Tenant("*".into()),
        resource(name.clone()),
        resource(tag),
    ]
    .into_iter()
    .collect()
}

impl Publication {
    pub fn mount(router: &Arc<MicroStoreRouter>, catalog: Arc<dyn Ownership>) -> Result<Arc<Self>> {
        let this = Arc::new(Self {
            state: Arc::new(State {
                enforcer: Arc::new(QuotaEnforcer::new()),
                active: AtomicUsize::new(0),
                uncertain: AtomicBool::new(false),
                warnings: AtomicU64::new(0),
                rejected: AtomicU64::new(0),
            }),
            router: Arc::downgrade(router),
            catalog: Arc::downgrade(&catalog),
        });
        for shard in &*router.shards() {
            shard.pool().store.attach_publication_policy(this.clone())?;
            let catalog = Arc::downgrade(&catalog);
            shard.runtime().charge_by_tenant(Arc::new(move |dataset| {
                let claim = catalog.upgrade()?.cached_owner(dataset)?;
                let digest = blake3::hash(claim.tenant.as_bytes());
                Some(u64::from_be_bytes(*digest.as_bytes().first_chunk()?))
            }));
        }
        if router.primary_shard().snapshot()?.get(POLICY)?.is_some() {
            this.reload_durable_counters()?;
        }
        Ok(this)
    }

    pub fn enforcer(&self) -> &Arc<QuotaEnforcer> {
        &self.state.enforcer
    }
    pub fn soft_warnings_total(&self) -> u64 {
        self.state.warnings.load(Ordering::Acquire)
    }
    pub fn hard_rejections_total(&self) -> u64 {
        self.state.rejected.load(Ordering::Acquire)
    }

    pub fn activate(&self, rules: &[(QuotaScope, QuotaRule)]) -> Result<()> {
        self.install(Some(rules))
    }

    pub fn reload_durable_counters(&self) -> Result<()> {
        self.install(None)
    }

    fn install(&self, requested: Option<&[(QuotaScope, QuotaRule)]>) -> Result<()> {
        let state = &self.state;
        state
            .active
            .compare_exchange(0, SEALED, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::conflict("storage decisions in progress"))?;
        let result = (|| {
            let router = self.router.upgrade().ok_or(Error::Unauthorized)?;
            let primary = router.primary_shard();
            let prior = primary.snapshot()?.get(POLICY)?;
            let persisted: Policy = match &prior {
                Some(raw) => serde_json::from_slice(raw.as_slice())
                    .map_err(|_| Error::corruption("invalid storage policy"))?,
                None => Policy::default(),
            };
            let rules = requested.unwrap_or(&persisted.rules);
            for (_, rule) in rules {
                rule.validate()?;
            }
            let catalog = self.catalog.upgrade().ok_or(Error::Unauthorized)?;
            let mut totals: BTreeMap<_, u64> = rules.iter().map(|(s, _)| (s.clone(), 0)).collect();
            if totals.len() != rules.len() {
                return Err(Error::conflict("duplicate quota rule"));
            }
            let mut add = |claim: &ContainerClaim, dataset, bytes| -> Result<()> {
                for scope in scopes(claim, dataset) {
                    if let Some(total) = totals.get_mut(&scope) {
                        *total = total
                            .checked_add(bytes)
                            .ok_or_else(|| Error::corruption("quota total overflow"))?;
                    }
                }
                Ok(())
            };
            for shard in &*router.shards() {
                let snap = shard.pool().store.snapshot()?;
                for prefix in [BRANCH_OWNER, SNAPSHOT_OWNER] {
                    crate::scan_prefix_paged(&snap, prefix).visit(|_, value| {
                        for owner in owners(value)? {
                            add(&owner.claim, DatasetId(owner.dataset), owner.bytes)?;
                        }
                        Ok(())
                    })?;
                }
                shard.check_healthy()?;
                for (dataset, bytes) in shard.durable_dataset_bytes_all()? {
                    if bytes == 0 {
                        continue;
                    }
                    if router.shard_for_dataset_healthy(dataset)?.pool().id() != shard.pool().id() {
                        return Err(Error::conflict("usage belongs to another participant"));
                    }
                    let owner = catalog.contribution_owner(dataset)?;
                    add(&owner, dataset, bytes)?;
                }
            }
            if rules != persisted.rules {
                let revision = persisted
                    .revision
                    .checked_add(1)
                    .ok_or_else(|| Error::corruption("policy revision overflow"))?;
                let bytes = serde_json::to_vec(&Policy {
                    revision,
                    rules: rules.to_vec(),
                })
                .map_err(|_| Error::corruption("invalid policy"))?;
                let guard = prior
                    .as_ref()
                    .map_or(KvBatchOp::AssertAbsent(POLICY), |raw| {
                        KvBatchOp::AssertEq(POLICY, raw.as_slice())
                    });
                let batch = encode_tkv1_ops([guard, KvBatchOp::Put(POLICY, &bytes)], bytes.len())?;
                let port = primary.kv_durability();
                port.before_write(DatasetId::SYSTEM.0)?;
                if port.commit_conditional_kv_ops(DatasetId::SYSTEM.0, &batch)?
                    != KvCommitStatus::Committed
                {
                    return Err(Error::conflict("storage policy superseded"));
                }
                state.uncertain.store(true, Ordering::Release);
            }
            state.enforcer.sync_rules(rules, now_ms())?;
            for (scope, bytes) in totals {
                state.enforcer.set_usage(&scope, bytes, 0);
            }
            state.uncertain.store(false, Ordering::Release);
            Ok(())
        })();
        if matches!(result, Err(Error::OutcomeUnknown(_))) {
            state.uncertain.store(true, Ordering::Release);
        }
        state.active.store(0, Ordering::Release);
        result
    }
}

impl volume::kv::PublicationPolicy for Publication {
    fn retain(&self, store: [u8; 16], datasets: &[(DatasetId, u64)]) -> Result<Retained> {
        let mut entries = Vec::new();
        let mut holds = Vec::new();
        for &(dataset, bytes) in datasets {
            let owner = self.acquire(store, dataset)?;
            entries.push(ReferenceOwner {
                dataset: dataset.0,
                bytes,
                claim: (*owner.claim).clone(),
            });
            holds.push(self.hold(Replacement::new(dataset, 0, 0, bytes)?, owner)?);
        }
        let record = serde_json::to_vec(&entries)
            .map_err(|_| Error::corruption("invalid reference owner"))?;
        Ok(Retained { record, holds })
    }

    fn release(&self, store: &volume::Store, key: &[u8]) -> Result<Option<Retained>> {
        if ![BRANCH_OWNER, SNAPSHOT_OWNER]
            .iter()
            .any(|prefix| key.starts_with(prefix))
        {
            return Err(Error::Unauthorized);
        }
        let Some(record) = store.get(key)? else {
            return Ok(None);
        };
        let mut holds = Vec::new();
        for entry in owners(record.as_slice())? {
            let owner = Lifetime {
                claim: Arc::new(entry.claim),
                lease: Box::new(()),
            };
            holds.push(self.hold(
                Replacement::new(DatasetId(entry.dataset), 0, entry.bytes, 0)?,
                owner,
            )?);
        }
        Ok(Some(Retained {
            record: record.as_slice().to_vec(),
            holds,
        }))
    }

    fn enroll(
        &self,
        store: [u8; 16],
        image: Replacement,
    ) -> Result<Option<Box<dyn volume::CommitGuard>>> {
        self.hold(image, self.acquire(store, image.dataset)?)
            .map(Some)
    }
}
impl Publication {
    fn acquire(&self, store: [u8; 16], dataset: DatasetId) -> Result<Lifetime> {
        let router = self.router.upgrade().ok_or(Error::Unauthorized)?;
        if router.shard_for_dataset_healthy(dataset)?.pool().id() != store {
            return Err(Error::conflict("dataset placement changed"));
        }
        self.catalog
            .upgrade()
            .ok_or(Error::Unauthorized)?
            .acquire(dataset)
    }

    fn hold(&self, image: Replacement, owner: Lifetime) -> Result<Box<dyn volume::CommitGuard>> {
        let state = &self.state;
        state
            .active
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                n.checked_add(1).filter(|&n| n < SEALED)
            })
            .map_err(|_| Error::conflict("quota policy changing"))?;
        let admission = Admission(Arc::clone(state));
        if state.uncertain.load(Ordering::Acquire) {
            return Err(Error::outcome_unknown("unresolved storage decision"));
        }
        let scopes: Vec<_> = if state.enforcer.has_rules() {
            scopes(&owner.claim, image.dataset)
                .into_iter()
                .filter(|s| state.enforcer.has_scope(s))
                .collect()
        } else {
            Vec::new()
        };
        let reservation = state
            .enforcer
            .reserve(&scopes, image.delta())
            .ok_or_else(|| {
                state.rejected.fetch_add(1, Ordering::Relaxed);
                Error::ResourceExhausted("tenant quota hard_bytes exceeded".into())
            })?;
        if !scopes.is_empty() && image.next != 0 {
            let rates = state
                .enforcer
                .check_rate_limits(&scopes, 1, image.next, now_ms())?;
            if !matches!(rates, (RateLimitDecision::Allow, RateLimitDecision::Allow)) {
                state.rejected.fetch_add(1, Ordering::Relaxed);
                return Err(Error::ResourceExhausted(
                    "tenant quota rate limit exceeded".into(),
                ));
            }
        }
        Ok(Box::new(Hold {
            admission,
            _lifetime: owner,
            reservation,
        }))
    }
}

pub(crate) fn branch_size(raw: &[u8], dataset: DatasetId) -> Result<u64> {
    let entries = owners(raw)?;
    let [owner] = entries.as_slice() else {
        return Err(Error::corruption("invalid branch owner count"));
    };
    if owner.dataset != dataset.0 {
        return Err(Error::Unauthorized);
    }
    Ok(owner.bytes)
}

pub(crate) fn edit_branch(
    store: &volume::Store,
    raw: &[u8],
    image: Replacement,
) -> Result<Retained> {
    let mut entries = owners(raw)?;
    let [owner] = entries.as_mut_slice() else {
        return Err(Error::corruption("invalid branch owner count"));
    };
    if owner.dataset != image.dataset.0 {
        return Err(Error::Unauthorized);
    }
    owner.bytes = owner
        .bytes
        .checked_add_signed(image.delta())
        .ok_or_else(|| Error::corruption("branch size outside u64"))?;
    let record =
        serde_json::to_vec(&entries).map_err(|_| Error::corruption("invalid branch owner"))?;
    let hold = store
        .enroll_replacement(image)?
        .ok_or(Error::Unauthorized)?;
    Ok(Retained {
        record,
        holds: vec![hold],
    })
}
