mod policy;
mod reconcile;

pub(crate) use policy::{COUNTER_STRIPES, stripe_pk};
pub(crate) use reconcile::Recounts;

use crate::{
    AuthSessionLimits, Authority,
    table_store::{
        AuthRecordMutation, AuthTable, CounterStripeState, CounterStripeUpdate,
        INITIAL_POLICY_GENERATION, RecordCondition,
    },
};
use model::{ChunkId, Error, Result};
use policy::{
    active_stripes, all_stripe_pks, durable_policy, is_valid_for_policy, load_kind_stripes,
    load_readonly_policy, plan_drain_exit, reconcile_limits, stripe_cap, stripe_for_key,
    sum_stripes,
};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const PREFIX: &str = "auth/v1/";
pub(crate) const MASTER: &str = "auth/v1/master";
// The STS role-key transition adds a bounded wire identity and stable
// principal ID to existing records. Reserve metadata headroom so a record at
// the old 60 KiB limit can be upgraded without dropping a live credential.
pub(crate) const MAX_RECORD: usize = 61 * 1024;
const MAX_COUNTER_RETRIES: usize = 16;
const REPORTED_REFS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Session,
    Credential,
    DavCredential,
    Flow,
    StaticKey,
}

impl Kind {
    pub(crate) const ALL: [Self; 5] = [
        Self::Session,
        Self::Credential,
        Self::DavCredential,
        Self::Flow,
        Self::StaticKey,
    ];

    fn prefix(self) -> String {
        format!("{PREFIX}{}/", self.stripe_tag())
    }

    pub(crate) fn ttl_prefix(self) -> Option<&'static str> {
        match self {
            Self::StaticKey => None,
            _ => Some(self.stripe_tag()),
        }
    }

    pub(crate) fn stripe_tag(self) -> &'static str {
        match self {
            Kind::Session => "session",
            Kind::Flow => "flow",
            Kind::Credential => "credential",
            Kind::DavCredential => "davcredential",
            Kind::StaticKey => "static",
        }
    }

    pub(crate) const fn index(self) -> usize {
        match self {
            Kind::Session => 0,
            Kind::Credential => 1,
            Kind::DavCredential => 2,
            Kind::Flow => 3,
            Kind::StaticKey => 4,
        }
    }

    pub(crate) fn limit(self, limits: &AuthSessionLimits) -> u64 {
        match self {
            // A flow row marks a completed sign-in, and each sign-in opens one session.
            Kind::Session | Kind::Flow => limits.max_sessions,
            Kind::Credential | Kind::DavCredential => limits.max_credentials,
            Kind::StaticKey => limits.max_static_keys,
        }
    }
}

/// Credential-authority boot: atomically create the master secret and all striped counter rows
/// on first start, or verify the current layout and reconcile quota limits across restarts/failovers.
pub(crate) async fn initialize(
    store: AuthTable,
    limits: AuthSessionLimits,
) -> Result<([u8; 32], u64)> {
    tokio::task::spawn_blocking(move || {
        let all_pks: Vec<String> = Kind::ALL.into_iter().flat_map(all_stripe_pks).collect();
        if store.load(MASTER)?.is_none() {
            if !store.list(PREFIX, None, 1)?.keys.is_empty() && store.load(MASTER)?.is_none() {
                return Err(Error::Corruption(
                    "authority master key missing from existing state".into(),
                ));
            }
            if !store.load_counter_stripes(&all_pks)?.is_empty() && store.load(MASTER)?.is_none() {
                return Err(Error::Corruption(
                    "authority counter stripes present without master key".into(),
                ));
            }
            let mut key = [0; 32];
            getrandom::fill(&mut key).map_err(Error::backend)?;
            let mut record = model::binary::Magic::AuthMasterKey.as_bytes().to_vec();
            record.extend_from_slice(&key);
            let mut init_stripes = Vec::with_capacity(Kind::ALL.len() * COUNTER_STRIPES);
            for kind in Kind::ALL {
                let limit = kind.limit(&limits);
                for stripe in 0..COUNTER_STRIPES {
                    init_stripes.push(CounterStripeUpdate::Init {
                        pk: stripe_pk(kind, stripe),
                        limit,
                        generation: limits.policy_epoch,
                    });
                }
            }
            let changes = [AuthRecordMutation::put(
                MASTER,
                RecordCondition::Missing,
                record,
            )];
            match store.apply_with_counters(&init_stripes, &changes) {
                Ok(()) => return Ok((key, limits.policy_epoch)),
                Err(Error::Conflict(_)) => {}
                Err(error) => return Err(error),
            }
        }
        let master = read_master(&store)?
            .ok_or_else(|| Error::Corruption("authority master key unavailable".into()))?;
        let policy_gen = reconcile_limits(&store, &limits)?;
        Ok((master, policy_gen))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authority initialization worker failed".into()))?
}

#[derive(Debug)]
pub(crate) enum LoadReadonlyError {
    NotInitialized,
    Other(Error),
}

impl From<Error> for LoadReadonlyError {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

/// Stateless-verifier boot: load the master secret and durable quota policy without ever writing
/// `_gamja.auth.sessions`. Wait for the credential authority to initialize the auth state.
pub(crate) async fn load_readonly(
    store: AuthTable,
    limits: AuthSessionLimits,
) -> std::result::Result<([u8; 32], u64, AuthSessionLimits), LoadReadonlyError> {
    tokio::task::spawn_blocking(move || {
        let master = read_master(&store)?.ok_or(LoadReadonlyError::NotInitialized)?;
        let (policy_gen, effective_limits) = load_readonly_policy(&store, limits)?;
        Ok((master, policy_gen, effective_limits))
    })
    .await
    .map_err(|_| Error::ResourceExhausted("authority load worker failed".into()))?
}

fn read_master(store: &AuthTable) -> Result<Option<[u8; 32]>> {
    let Some(record) = store.load(MASTER)? else {
        return Ok(None);
    };
    if record.len() != 40 || &record[..8] != model::binary::Magic::AuthMasterKey.as_bytes() {
        return Err(Error::Corruption("unknown authority key format".into()));
    }
    model::binary::read_bytes(&record[8..]).map(Some)
}

pub(crate) fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(Error::backend)?;
    if bytes.len() > MAX_RECORD {
        return Err(Error::InvalidArgument(
            "authority record exceeds 61 KiB".into(),
        ));
    }
    Ok(bytes)
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_RECORD {
        return Err(Error::Corruption("oversized authority record".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid authority record".into()))
}

/// The opaque reference of a record in operator logs.
pub(crate) fn opaque(key: &str) -> String {
    model::hex::encode(&ChunkId::from_bytes(key.as_bytes()).0[..8])
}

/// The rows one bounded traversal could not decode. Such a row is never returned, changed or
/// deleted, and it counts against the bound of the traversal. A store error is never counted here.
#[derive(Default)]
pub(crate) struct Unresolved {
    pub(crate) count: usize,
    refs: Vec<String>,
}

impl Unresolved {
    fn add(&mut self, key: &str) {
        self.count += 1;
        if self.refs.len() < REPORTED_REFS {
            self.refs.push(opaque(key));
        }
    }

    /// One summary for a whole traversal that is not complete.
    pub(crate) fn report(&self, kind: Kind, bounded: bool) {
        let message = format!(
            "incomplete traversal: class={} unresolved={} bounded={bounded} refs={}",
            kind.stripe_tag(),
            self.count,
            self.refs.join(",")
        );
        model::log::warn("auth", &message, &[]);
    }
}

impl Authority {
    pub(crate) async fn json<T: DeserializeOwned>(
        &self,
        key: String,
    ) -> Result<Option<(T, Vec<u8>)>> {
        self.load(key, MAX_RECORD)
            .await?
            .map(|raw| decode(&raw).map(|value| (value, raw)))
            .transpose()
    }

    pub(crate) async fn apply(&self, changes: Vec<AuthRecordMutation>) -> Result<()> {
        self.apply_with_counters(Vec::new(), changes).await
    }

    async fn apply_with_counters(
        &self,
        counters: Vec<CounterStripeUpdate>,
        changes: Vec<AuthRecordMutation>,
    ) -> Result<()> {
        let store = self.records.clone();
        self.run_state_blocking("authority state worker failed", move || {
            store.apply_with_counters(&counters, &changes)
        })
        .await
    }

    async fn load_stripes(&self, kind: Kind) -> Result<[CounterStripeState; COUNTER_STRIPES]> {
        let store = self.records.clone();
        self.run_state_blocking("authority state worker failed", move || {
            load_kind_stripes(&store, kind)
        })
        .await
    }

    pub(crate) fn policy_generation(&self) -> u64 {
        self.policy_gen
    }

    async fn reconcile_drain_exit_once(
        &self,
        kind: Kind,
        stripes: [CounterStripeState; COUNTER_STRIPES],
        limit: u64,
        generation: u64,
    ) -> Result<()> {
        let updates = plan_drain_exit(kind, &stripes, limit, generation)?;
        if updates.is_empty() {
            return Ok(());
        }
        self.apply_with_counters(updates, Vec::new()).await
    }

    async fn try_create_on_stripe(
        &self,
        counter: CounterStripeUpdate,
        key: &str,
        bytes: &[u8],
    ) -> Result<bool> {
        match self
            .apply_with_counters(
                vec![counter],
                vec![AuthRecordMutation::put(
                    key.to_owned(),
                    RecordCondition::Missing,
                    bytes.to_vec(),
                )],
            )
            .await
        {
            Ok(()) => Ok(true),
            Err(Error::Conflict(_)) => {
                if self.load(key.to_owned(), MAX_RECORD).await?.is_some() {
                    return Err(Error::Conflict("authority record already exists".into()));
                }
                Ok(false)
            }
            Err(error @ Error::OutcomeUnknown(_)) => {
                if self.load(key.to_owned(), MAX_RECORD).await?.as_deref() == Some(bytes) {
                    return Ok(true);
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn create_counted<T: Serialize>(
        &self,
        kind: Kind,
        key: String,
        value: &T,
        limit: u64,
    ) -> Result<()> {
        let bytes = encode(value)?;
        let active = active_stripes(limit);
        if active == 0 {
            return Err(Error::ResourceExhausted(
                "authority record limit reached".into(),
            ));
        }
        let expected_gen = self.policy_generation();
        if expected_gen < INITIAL_POLICY_GENERATION {
            return Err(Error::Conflict(
                "stale authority quota policy generation; restart required".into(),
            ));
        }

        let preferred = stripe_for_key(kind, &key, active);
        let mut maintained = false;

        let increment = |stripe: usize| CounterStripeUpdate::Increment {
            pk: stripe_pk(kind, stripe),
            max_pre: stripe_cap(limit, active, stripe) - 1,
            limit,
            generation: expected_gen,
        };

        // Fast path: 0-read single-stripe conditional update within static fair-share bounds.
        if self
            .try_create_on_stripe(increment(preferred), &key, &bytes)
            .await?
        {
            return Ok(());
        }

        // Slow/contention/drain-exit path: read all stripes for `kind` in one consistent BatchGet.
        for attempt in 0..MAX_COUNTER_RETRIES {
            let stripes = self.load_stripes(kind).await?;
            let Some(policy) = durable_policy(&stripes)? else {
                if stripes.iter().any(|s| s.generation > expected_gen) {
                    return Err(Error::Conflict(
                        "stale authority quota policy generation; restart required".into(),
                    ));
                }
                tokio::task::yield_now().await;
                continue;
            };
            if policy.limit != limit || policy.generation != expected_gen {
                return Err(Error::Conflict(
                    "stale authority quota policy generation; restart required".into(),
                ));
            }
            let total = sum_stripes(&stripes)?;
            if total >= limit {
                if !maintained && kind.ttl_prefix().is_some() {
                    maintained = true;
                    if self.prune_expired_for_kind(kind).await? > 0 || self.recount(kind).await? {
                        continue;
                    }
                }
                return Err(Error::ResourceExhausted(
                    "authority record limit reached".into(),
                ));
            }
            if !is_valid_for_policy(&stripes, limit, expected_gen, total) {
                match self
                    .reconcile_drain_exit_once(kind, stripes, limit, expected_gen)
                    .await
                {
                    Ok(()) | Err(Error::Conflict(_)) => continue,
                    Err(error) => return Err(error),
                }
            }
            let Some(chosen) = (0..active)
                .map(|offset| (preferred + 1 + attempt + offset) % active)
                .find(|&s| stripes[s].count < stripe_cap(limit, active, s))
            else {
                return Err(Error::ResourceExhausted(
                    "authority record limit reached".into(),
                ));
            };
            if self
                .try_create_on_stripe(increment(chosen), &key, &bytes)
                .await?
            {
                return Ok(());
            }
        }
        Err(Error::ResourceExhausted(
            "authority counter contention".into(),
        ))
    }

    async fn try_delete_on_stripe(
        &self,
        kind: Kind,
        stripe: usize,
        key: &str,
        raw: &[u8],
        rev: ChunkId,
        epoch: bool,
    ) -> Result<Option<u64>> {
        let mut changes = vec![AuthRecordMutation::delete(
            key,
            RecordCondition::Revision(rev),
        )];
        // Read again for every attempt, so a stale epoch is recomputed and never written.
        let mut next = 0;
        if epoch {
            let (bump, value) = self.load_epoch_mutation().await?;
            changes.push(bump);
            next = value;
        }
        let decrement = CounterStripeUpdate::Decrement {
            pk: stripe_pk(kind, stripe),
        };
        match self.apply_with_counters(vec![decrement], changes).await {
            Ok(()) => Ok(Some(next)),
            Err(Error::Conflict(_)) => match self.load(key.into(), MAX_RECORD).await? {
                None => Err(Error::Conflict("authority record already consumed".into())),
                Some(current) if current.as_slice() != raw => {
                    Err(Error::Conflict("authority record modified".into()))
                }
                Some(_) => Ok(None),
            },
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn delete_counted(&self, kind: Kind, key: &str, raw: &[u8]) -> Result<()> {
        self.delete_counted_with(kind, key, raw, false)
            .await
            .map(|_| ())
    }

    /// Delete exactly the revision `raw` and lower its counter; with `epoch`, step the revocation
    /// epoch in the same transaction and return it.
    pub(crate) async fn delete_counted_with(
        &self,
        kind: Kind,
        key: &str,
        raw: &[u8],
        epoch: bool,
    ) -> Result<u64> {
        let active = active_stripes(kind.limit(&self.config.limits));
        let preferred = stripe_for_key(kind, key, active);
        let rev = ChunkId::from_bytes(raw);

        // Fast path: 0-read single-stripe decrement paired atomically with the record delete.
        if let Some(next) = self
            .try_delete_on_stripe(kind, preferred, key, raw, rev, epoch)
            .await?
        {
            return Ok(next);
        }

        // Slow path: find any non-zero stripe across all stripes (draining out-of-range stripes first).
        for attempt in 0..MAX_COUNTER_RETRIES {
            let stripes = self.load_stripes(kind).await?;
            let chosen = (active..COUNTER_STRIPES)
                .find(|&s| stripes[s].count > 0)
                .or_else(|| {
                    (0..active)
                        .map(|offset| (preferred + 1 + attempt + offset) % active)
                        .find(|&s| stripes[s].count > 0)
                });
            let Some(chosen) = chosen else {
                if self.load(key.into(), MAX_RECORD).await?.is_none() {
                    return Err(Error::Conflict("authority record already consumed".into()));
                }
                return Err(Error::Corruption("authority count underflow".into()));
            };
            if let Some(next) = self
                .try_delete_on_stripe(kind, chosen, key, raw, rev, epoch)
                .await?
            {
                return Ok(next);
            }
        }
        Err(Error::ResourceExhausted(
            "authority delete contention".into(),
        ))
    }

    #[cfg(feature = "scim-admin")]
    pub(crate) async fn list(
        &self,
        prefix: &str,
        after: Option<String>,
        limit: usize,
    ) -> Result<crate::table_store::AuthKeyPage> {
        let store = self.records.clone();
        let prefix = prefix.to_owned();
        self.run_state_blocking("authority list worker failed", move || {
            store.list(&prefix, after.as_deref(), limit)
        })
        .await
    }

    /// One page of `kind`, each row read and decoded on its own. Returns the decoded rows with
    /// their key and stored bytes, and the cursor behind every row of the page.
    pub(crate) async fn read_rows<T: DeserializeOwned + Send + 'static>(
        &self,
        kind: Kind,
        after: Option<String>,
        limit: usize,
        unresolved: &mut Unresolved,
    ) -> Result<(Vec<(String, T, Vec<u8>)>, Option<String>)> {
        let store = self.records.clone();
        let (rows, next, unread) = self
            .run_state_blocking("authority list worker failed", move || {
                let page = store.list(&kind.prefix(), after.as_deref(), limit)?;
                let (mut rows, mut unread) = (Vec::new(), Vec::new());
                for key in page.keys {
                    let Some(raw) = store.load(&key)? else {
                        continue;
                    };
                    match decode::<T>(&raw) {
                        Ok(value) => rows.push((key, value, raw)),
                        Err(_) => unread.push(key),
                    }
                }
                Ok((rows, page.next_cursor, unread))
            })
            .await?;
        unread.iter().for_each(|key| unresolved.add(key));
        Ok((rows, next))
    }

    /// [`Self::read_rows`] for a caller that changes nothing: the page is read at once, and row by
    /// row only when it holds a row that does not decode.
    pub(crate) async fn read_values<T: DeserializeOwned + Send + 'static>(
        &self,
        kind: Kind,
        after: Option<String>,
        limit: usize,
        unresolved: &mut Unresolved,
    ) -> Result<(Vec<T>, Option<String>)> {
        let store = self.records.clone();
        let from = after.clone();
        let page = self
            .run_state_blocking("authority list worker failed", move || {
                store.list_records(&kind.prefix(), from.as_deref(), limit, decode::<T>)
            })
            .await;
        match page {
            Err(Error::Corruption(_)) => {
                let (rows, next) = self.read_rows(kind, after, limit, unresolved).await?;
                Ok((rows.into_iter().map(|(_, value, _)| value).collect(), next))
            }
            page => page,
        }
    }
}
