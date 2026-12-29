//! Per-generation send admission, ordered with message writes by the cell KV writer.

use super::{CellDurableStore, KvOp, SqsError, SqsResult};

/// A send must still own this exact incarnation at durable commit. A new
/// activation cannot revive a capability issued before retirement.
#[derive(Clone, Copy)]
pub struct LiveGeneration {
    pub(in crate::cell) qhash: [u8; 8],
    token: [u8; 16],
}

const LIVE_PREFIX: &[u8] = b"SQS1\0l\0";

fn live_key(qhash: &[u8; 8]) -> [u8; LIVE_PREFIX.len() + 8] {
    let mut key = [0; LIVE_PREFIX.len() + 8];
    key[..LIVE_PREFIX.len()].copy_from_slice(LIVE_PREFIX);
    key[LIVE_PREFIX.len()..].copy_from_slice(qhash);
    key
}

// Shared shard metadata, never a queue tombstone. Bound the namespace to 256
// stripes per store regardless of queue churn. Use a different hash byte from
// the routing stripe so that queues on the same shard spread across epochs.
fn epoch_key(qhash: &[u8; 8]) -> Vec<u8> {
    [
        contracts::storage::SQS_KEY_PREFIX,
        b"activation/",
        &[qhash[1]],
    ]
    .concat()
}

fn fresh_token() -> SqsResult<[u8; 16]> {
    Ok(contracts::request_id::Ulid::try_new()
        .map_err(|e| SqsError::internal(e.to_string()))?
        .to_u128()
        .to_be_bytes())
}

impl CellDurableStore {
    fn read_token(&self, key: &[u8]) -> SqsResult<Option<[u8; 16]>> {
        self.store
            .snapshot()
            .and_then(|snap| {
                snap.get_with(key, |raw| {
                    raw.try_into()
                        .map_err(|_| model::Error::corruption("invalid SQS generation token"))
                })
            })
            .map_err(SqsError::from_model_error)
    }

    /// Standalone cells have no catalog to revalidate on an epoch conflict.
    pub fn open_generation(&self, qhash: [u8; 8]) -> SqsResult<LiveGeneration> {
        self.try_open_generation(qhash, || Ok(()))?
            .ok_or_else(SqsError::non_existent_queue)
    }

    /// Sample the stripe *before* validating the catalog. Retirement either
    /// deletes our winning token or changes the epoch under our CAS. A loser
    /// without a winning token must repeat both reads, even for a stripe collision.
    pub(crate) fn try_open_generation(
        &self,
        qhash: [u8; 8],
        validate: impl FnOnce() -> SqsResult<()>,
    ) -> SqsResult<Option<LiveGeneration>> {
        self.drain_embedded(&qhash)
            .map_err(SqsError::from_model_error)?;
        let key = live_key(&qhash);
        if let Some(token) = self.read_token(&key)? {
            return Ok(Some(LiveGeneration { qhash, token }));
        }
        let epoch = epoch_key(&qhash);
        let observed = self.read_token(&epoch)?;
        validate()?;
        let candidate = fresh_token()?;
        let token = if self.commit_guarded_kv_ops(
            u64::from_be_bytes(qhash),
            (&key, None),
            &[(&epoch, observed.as_ref().map(<[u8; 16]>::as_slice))],
            &[KvOp::Put(&key, &candidate)],
        )? {
            Some(candidate)
        } else {
            self.read_token(&key)?
        };
        Ok(token.map(|token| LiveGeneration { qhash, token }))
    }

    /// Rotate even when the queue never opened. An absent live key alone
    /// cannot distinguish first activation from completed retirement.
    pub(crate) fn retire_generation(&self, qhash: &[u8; 8]) -> SqsResult<()> {
        self.commit_durable_kv_ops(
            u64::from_be_bytes(*qhash),
            &[
                KvOp::Delete(&live_key(qhash)),
                KvOp::Put(&epoch_key(qhash), &fresh_token()?),
            ],
        )
    }

    /// Prepend the same live predicate to Standard, transfer and FIFO batches.
    /// Only a competing dedup or group-head update warrants another attempt.
    pub(super) fn commit_send(
        &self,
        live: &LiveGeneration,
        group: super::Group,
        guards: &[(&[u8], Option<&[u8]>)],
        ops: &[KvOp<'_>],
    ) -> SqsResult<bool> {
        let key = live_key(&live.qhash);
        let committed = self.apply_guarded(
            u64::from_be_bytes(live.qhash),
            (&key, Some(&live.token)),
            guards,
            ops,
            group,
        )?;
        if committed {
            self.finish_commit(u64::from_be_bytes(live.qhash))?;
        }
        if !committed && (guards.is_empty() || self.read_token(&key)? != Some(live.token)) {
            return Err(SqsError::non_existent_queue());
        }
        Ok(committed)
    }
}
