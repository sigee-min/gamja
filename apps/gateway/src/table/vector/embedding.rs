//! The blocking search worker borrows the live HTTP authorization context through
//! a request-local channel. Dropping the HTTP future cancels the Agent RPC.
use crate::table::error::DynamoError;
use contracts::auto_rag::rpc::{EmbedQuery, IndexVersion, QueryInput};
use gateway_kit::http::{BodyBudgetGuard, BodyByteBudget};
use lru::LruCache;
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

type Digest = [u8; 32];
type Entry = (Box<[f32]>, BodyBudgetGuard);

pub(crate) struct EmbeddingCache {
    entries: Mutex<LruCache<Digest, Entry>>,
    budget: Arc<BodyByteBudget>,
    headroom: usize,
}

impl EmbeddingCache {
    pub(crate) fn new(budget: Arc<BodyByteBudget>, headroom: usize) -> Self {
        Self {
            entries: Mutex::new(LruCache::unbounded()),
            budget,
            headroom,
        }
    }

    pub(crate) fn get(&self, key: &Digest) -> Option<Vec<f32>> {
        self.entries.lock().get(key).map(|(v, _)| v.to_vec())
    }

    pub(super) fn insert(&self, key: Digest, vector: Vec<f32>) {
        // Charge the node, links and hash bucket as well as the exact boxed payload.
        let bytes =
            size_of::<(Digest, Entry)>() + 6 * size_of::<usize>() + size_of_val(vector.as_slice());
        let mut entries = self.entries.lock();
        if entries.contains(&key) || bytes > self.budget.limit().saturating_sub(self.headroom) {
            return;
        }
        while entries.len() >= 10_000 || self.budget.available() < bytes + self.headroom {
            if entries.pop_lru().is_none() {
                return;
            }
        }
        if let Some(lease) = self.budget.try_reserve(bytes) {
            entries.put(key, (vector.into_boxed_slice(), lease));
        }
    }
}

pub(crate) struct Embedded {
    pub version: IndexVersion,
    pub scope: Digest,
    pub vector: Vec<f32>,
    pub cached: bool,
}

pub(crate) fn scope(q: &EmbedQuery) -> Result<Digest, DynamoError> {
    let v = &q.expected;
    let bytes = serde_json::to_vec(&(
        &q.account,
        &q.region,
        &q.branch,
        &v.table,
        v.table_id,
        v.incarnation,
        &v.index,
        v.dimension,
        &v.binding,
    ))
    .map_err(|_| DynamoError::validation("invalid embedding binding"))?;
    Ok(model::crypto::sha256(&bytes))
}

pub(crate) fn key(scope: Digest, version: u64, text: &str) -> Digest {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(scope)
        .chain_update(version.to_be_bytes())
        .chain_update(text)
        .finalize()
        .into()
}

pub(crate) struct Job {
    pub index: String,
    pub input: QueryInput,
    pub deadline_ms: u64,
    pub reply: oneshot::Sender<Result<Embedded, DynamoError>>,
}

pub(crate) type Sender = mpsc::Sender<Job>;

pub(super) fn call(
    sender: &Sender,
    index: &str,
    input: QueryInput,
    deadline_ms: u64,
) -> Result<Embedded, DynamoError> {
    let cancelled = || DynamoError::access_denied("embedding request cancelled");
    let (reply, response) = oneshot::channel();
    sender
        .blocking_send(Job {
            index: index.into(),
            input,
            deadline_ms,
            reply,
        })
        .map_err(|_| cancelled())?;
    response.blocking_recv().map_err(|_| cancelled())?
}
