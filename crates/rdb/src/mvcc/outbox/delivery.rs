//! Single rdb outbox delivery authority (#899).
//!
//! [`OutboxDelivery::claim_and_dispatch`] is the only path that dispatches a persisted outbox
//! entry. The `COMMIT` fast path and the periodic drain both call it. Before dispatch an entry
//! moves `pending -> claimed{owner, lease_until}` through a compare-and-set that runs under the
//! per-store [`store_commit_lock`] and commits through the same shard-scoped transactional KV
//! (`TKV1`) as the entry. Only the claimer dispatches; on success it deletes the entry and its
//! claim in one commit (`delivered`). A failed dispatch deletes only the claim (back to
//! `pending`); an expired lease lets the next drain re-claim the entry.
//!
//! Delivery is at-least-once: a crash after `send_message` and before `delivered` redelivers the
//! entry once its lease expires. Every dispatch carries the stable entry id both as the
//! [`OUTBOX_ENTRY_ID_ATTRIBUTE`] message attribute and, unless the SQL caller supplied one, as the
//! `MessageDeduplicationId`, so consumers apply each entry idempotently by entry id.

use super::{RDB_OUTBOX_PREFIX, decode_outbox_record};
use crate::storage::{branch_io::store_commit_lock, commit_rdb_kv_ops_durable};
use contracts::{
    rdb::{RdbError, RdbOutboxMessage, RdbResult},
    sqs::{SendMessageReq, SqsMessageAttributeValue, SqsPort, parse_queue_arn},
    storage::KvDurabilityPort,
};
use model::{Error, Result, time::Clock};
use std::{
    collections::BTreeMap,
    ops::ControlFlow,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::{KvOp, SCAN_PAGE, Store};

/// Reserved shard KV prefix for durable outbox delivery claims, keyed by the entry key suffix.
const RDB_OUTBOX_CLAIM_PREFIX: &[u8] = b"\x83rdb_oc/";
/// Default claim lease: a claimer that has not marked its entry `delivered` within this window is
/// presumed dead and the drain re-claims the entry.
const DEFAULT_OUTBOX_LEASE_MS: u64 = 30_000;
/// SQS message attribute carrying the stable outbox entry id (consumer dedupe key).
const OUTBOX_ENTRY_ID_ATTRIBUTE: &str = "GamjaOutboxEntryId";

const CLAIM_VALUE_BYTES: usize = 16;
const DRAIN_BATCH: usize = 256;

/// Stable, globally unique id of the outbox entry stored at `entry_key` (hex of its
/// `commit_seq || tx_id || index` suffix).
fn outbox_entry_id(entry_key: &[u8]) -> Result<String> {
    entry_key
        .strip_prefix(RDB_OUTBOX_PREFIX)
        .filter(|suffix| !suffix.is_empty())
        .map(model::hex::encode)
        .ok_or_else(|| Error::corruption("rdb outbox entry key outside the outbox keyspace"))
}

fn claim_key(entry_key: &[u8]) -> Result<Vec<u8>> {
    let suffix = entry_key
        .strip_prefix(RDB_OUTBOX_PREFIX)
        .ok_or_else(|| Error::corruption("rdb outbox entry key outside the outbox keyspace"))?;
    let mut key = Vec::with_capacity(RDB_OUTBOX_CLAIM_PREFIX.len() + suffix.len());
    key.extend_from_slice(RDB_OUTBOX_CLAIM_PREFIX);
    key.extend_from_slice(suffix);
    Ok(key)
}

fn encode_claim(owner: u64, lease_until_ms: u64) -> [u8; CLAIM_VALUE_BYTES] {
    let mut out = [0u8; CLAIM_VALUE_BYTES];
    out[..8].copy_from_slice(&owner.to_be_bytes());
    out[8..].copy_from_slice(&lease_until_ms.to_be_bytes());
    out
}

fn decode_claim(raw: &[u8]) -> Result<(u64, u64)> {
    let bytes: [u8; CLAIM_VALUE_BYTES] = raw
        .try_into()
        .map_err(|_| Error::corruption("corrupt rdb outbox claim length"))?;
    let mut owner = [0u8; 8];
    let mut lease = [0u8; 8];
    owner.copy_from_slice(&bytes[..8]);
    lease.copy_from_slice(&bytes[8..]);
    Ok((u64::from_be_bytes(owner), u64::from_be_bytes(lease)))
}

/// What the claimer does with its claim after the dispatch attempt.
#[derive(Clone, Copy)]
enum Settle {
    /// Dispatch confirmed: delete entry + claim.
    Delivered,
    /// Permanently undeliverable destination (`22P02`): delete entry + claim without delivery.
    Purged,
    /// Transient dispatch failure: delete only the claim so the entry is `pending` again.
    Release,
}

/// The single rdb outbox delivery authority.
pub struct OutboxDelivery {
    sqs: Arc<dyn SqsPort>,
    clock: Arc<dyn Clock>,
    lease_ms: u64,
    owner_seed: u64,
    next_owner: AtomicU64,
}

impl OutboxDelivery {
    pub(crate) fn new(sqs: Arc<dyn SqsPort>, clock: Arc<dyn Clock>) -> Self {
        Self::with_lease(sqs, clock, DEFAULT_OUTBOX_LEASE_MS)
    }

    pub(crate) fn with_lease(sqs: Arc<dyn SqsPort>, clock: Arc<dyn Clock>, lease_ms: u64) -> Self {
        static INSTANCES: AtomicU64 = AtomicU64::new(0);
        let instance = INSTANCES.fetch_add(1, Ordering::Relaxed);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&std::process::id().to_be_bytes());
        hasher.update(&clock.now_ms().to_be_bytes());
        hasher.update(&instance.to_be_bytes());
        let digest = hasher.finalize();
        let mut seed = [0u8; 8];
        seed.copy_from_slice(&digest.as_bytes()[..8]);
        Self {
            sqs,
            clock,
            lease_ms: lease_ms.max(1),
            owner_seed: u64::from_be_bytes(seed),
            next_owner: AtomicU64::new(0),
        }
    }

    /// Claim every still-pending entry in `entry_keys` in one CAS commit, dispatch the claimed
    /// ones, then settle them all in one commit. Entries that are already delivered or hold a live
    /// claim are skipped. Returns the number of entries this call dispatched and marked
    /// `delivered`.
    pub(crate) async fn claim_and_dispatch(
        &self,
        store: &Store,
        durability: &dyn KvDurabilityPort,
        entry_keys: &[Vec<u8>],
    ) -> RdbResult<usize> {
        let owner = self
            .owner_seed
            .wrapping_add(self.next_owner.fetch_add(1, Ordering::Relaxed));
        let claimed = self
            .try_claim(store, durability, entry_keys, owner)
            .map_err(RdbError::from_model_error)?;
        if claimed.is_empty() {
            return Ok(0);
        }
        let mut outcomes = Vec::with_capacity(claimed.len());
        for (entry_key, msg) in claimed {
            let entry_id = outbox_entry_id(&entry_key).map_err(RdbError::from_model_error)?;
            let settle = match self.send(&msg, Some(&entry_id)).await {
                Ok(_) => Settle::Delivered,
                // Destinations rejected by the canonical ARN validator are permanently
                // undeliverable: purge them so they cannot block the outbox.
                Err(err) if err.sqlstate() == "22P02" => Settle::Purged,
                Err(_) => Settle::Release,
            };
            outcomes.push((entry_key, settle));
        }
        self.settle(store, durability, owner, &outcomes)
            .map_err(RdbError::from_model_error)
    }

    /// Re-claim and dispatch every pending or lease-expired entry in `store`, scanning the outbox
    /// in bounded batches of `DRAIN_BATCH` keys.
    pub(crate) async fn drain_store(
        &self,
        store: &Store,
        durability: &dyn KvDurabilityPort,
    ) -> RdbResult<usize> {
        let mut total = 0usize;
        let mut after: Option<Vec<u8>> = None;
        loop {
            let batch =
                outbox_key_batch(store, after.as_deref()).map_err(RdbError::from_model_error)?;
            let Some(last) = batch.last() else {
                break;
            };
            after = Some(last.clone());
            total += self.claim_and_dispatch(store, durability, &batch).await?;
            if batch.len() < DRAIN_BATCH {
                break;
            }
        }
        Ok(total)
    }

    /// Send a non-transactional (autocommit) `aws_sqs.send_message(...)`. It never touches a
    /// persisted outbox entry, so it carries no entry id and needs no claim.
    pub(crate) async fn send_autocommit(&self, msg: &RdbOutboxMessage) -> RdbResult<String> {
        self.send(msg, None).await
    }

    /// `pending -> claimed{owner, lease_until}` CAS over `entry_keys`, committed as one batch.
    /// Returns the entries this owner won.
    fn try_claim(
        &self,
        store: &Store,
        durability: &dyn KvDurabilityPort,
        entry_keys: &[Vec<u8>],
        owner: u64,
    ) -> Result<Vec<(Vec<u8>, RdbOutboxMessage)>> {
        let lock = store_commit_lock(store);
        let _guard = lock.lock();
        let snap = store.snapshot()?;
        let now = self.clock.now_ms();
        let claim = encode_claim(owner, now.saturating_add(self.lease_ms));
        let mut won = Vec::new();
        let mut claim_keys = Vec::new();
        for entry_key in entry_keys {
            let Some(msg) = snap.get_with(entry_key, decode_outbox_record)? else {
                continue;
            };
            let claim_key = claim_key(entry_key)?;
            if let Some((_, lease_until)) = snap.get_with(&claim_key, decode_claim)?
                && lease_until > now
            {
                continue;
            }
            claim_keys.push(claim_key);
            won.push((entry_key.clone(), msg));
        }
        let ops: Vec<KvOp<'_>> = claim_keys
            .iter()
            .map(|key| KvOp::Put(key.as_slice(), claim.as_slice()))
            .collect();
        commit_rdb_kv_ops_durable(store, durability, 0, &ops)?;
        Ok(won)
    }

    /// `claimed{owner} -> delivered | pending` CAS, committed as one batch. Entries whose claim
    /// `owner` lost to another claimer are left to that claimer. Returns the number of entries
    /// marked `delivered` after a confirmed dispatch.
    fn settle(
        &self,
        store: &Store,
        durability: &dyn KvDurabilityPort,
        owner: u64,
        outcomes: &[(Vec<u8>, Settle)],
    ) -> Result<usize> {
        let lock = store_commit_lock(store);
        let _guard = lock.lock();
        let snap = store.snapshot()?;
        let mut claim_keys = Vec::with_capacity(outcomes.len());
        let mut owned = Vec::with_capacity(outcomes.len());
        for (entry_key, settle) in outcomes {
            let claim_key = claim_key(entry_key)?;
            if matches!(snap.get_with(&claim_key, decode_claim)?, Some((holder, _)) if holder == owner)
            {
                claim_keys.push(claim_key);
                owned.push((entry_key, *settle));
            }
        }
        let mut ops = Vec::with_capacity(owned.len() * 2);
        let mut delivered = 0usize;
        for ((entry_key, settle), claim_key) in owned.iter().zip(&claim_keys) {
            if !matches!(settle, Settle::Release) {
                ops.push(KvOp::Delete(entry_key.as_slice()));
            }
            ops.push(KvOp::Delete(claim_key.as_slice()));
            delivered += usize::from(matches!(settle, Settle::Delivered));
        }
        commit_rdb_kv_ops_durable(store, durability, 0, &ops)?;
        Ok(delivered)
    }

    async fn send(&self, msg: &RdbOutboxMessage, entry_id: Option<&str>) -> RdbResult<String> {
        let queue_url = resolve_queue_url(self.sqs.as_ref(), &msg.queue_url_or_arn).await?;
        let mut message_attributes = BTreeMap::new();
        if let Some(id) = entry_id {
            message_attributes.insert(
                OUTBOX_ENTRY_ID_ATTRIBUTE.to_owned(),
                SqsMessageAttributeValue {
                    data_type: "String".into(),
                    string_value: Some(id.to_owned()),
                    ..SqsMessageAttributeValue::default()
                },
            );
        }
        let resp = self
            .sqs
            .send_message(&SendMessageReq {
                queue_url,
                message_body: msg.body.clone(),
                delay_seconds: None,
                message_attributes,
                message_system_attributes: BTreeMap::new(),
                message_deduplication_id: msg
                    .message_deduplication_id
                    .clone()
                    .or_else(|| entry_id.map(str::to_owned)),
                message_group_id: msg.message_group_id.clone(),
            })
            .await
            .map_err(|e| RdbError::internal(format!("aws_sqs.send_message failed: {e}")))?;
        Ok(resp.message_id)
    }
}

/// Up to `DRAIN_BATCH` outbox entry keys strictly after `after`, in commit order.
fn outbox_key_batch(store: &Store, after: Option<&[u8]>) -> Result<Vec<Vec<u8>>> {
    let snap = store.snapshot()?;
    let mut keys = Vec::new();
    snap.scan_prefix_iter(RDB_OUTBOX_PREFIX, SCAN_PAGE)
        .visit_until(|key, _| {
            if after.is_some_and(|a| key <= a) {
                return Ok(ControlFlow::Continue(()));
            }
            keys.push(key.to_vec());
            Ok(if keys.len() >= DRAIN_BATCH {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            })
        })?;
    Ok(keys)
}

async fn resolve_queue_url(sqs: &dyn SqsPort, queue_url_or_arn: &str) -> RdbResult<String> {
    if !queue_url_or_arn.starts_with("arn:") {
        return Ok(queue_url_or_arn.to_owned());
    }
    let (_region, ns, name) = parse_queue_arn(queue_url_or_arn)
        .map_err(|e| RdbError::invalid_text_rep(format!("invalid SQS queue ARN: {e}")))?;
    let resp = sqs
        .get_queue_url(&contracts::sqs::GetQueueUrlReq {
            namespace: ns,
            queue_name: name,
            queue_owner_aws_account_id: None,
        })
        .await
        .map_err(|e| RdbError::undefined_object(format!("aws_sqs queue not found: {e}")))?;
    Ok(resp.queue_url)
}
