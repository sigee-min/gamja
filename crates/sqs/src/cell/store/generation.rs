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

impl CellDurableStore {
    fn live_token(&self, key: &[u8]) -> SqsResult<Option<[u8; 16]>> {
        self.store
            .snapshot()
            .and_then(|snap| {
                snap.get_with(key, |raw| {
                    raw.try_into()
                        .map_err(|_| model::Error::corruption("invalid SQS live generation"))
                })
            })
            .map_err(SqsError::from_model_error)
    }

    /// Activate after catalog validation and route admission, outside engine locks.
    /// Concurrent openers share the winner's token. Sends never mint tokens.
    pub fn open_generation(&self, qhash: [u8; 8]) -> SqsResult<LiveGeneration> {
        let key = live_key(&qhash);
        let token = if let Some(token) = self.live_token(&key)? {
            token
        } else {
            let candidate = contracts::request_id::Ulid::try_new()
                .map_err(|e| SqsError::internal(e.to_string()))?
                .to_u128()
                .to_be_bytes();
            if self.commit_guarded_kv_ops(
                u64::from_be_bytes(qhash),
                (&key, None),
                &[],
                &[KvOp::Put(&key, &candidate)],
            )? {
                candidate
            } else {
                self.live_token(&key)?
                    .ok_or_else(SqsError::non_existent_queue)?
            }
        };
        Ok(LiveGeneration { qhash, token })
    }

    /// The catalog tombstone already exists. All admitted cold opens have
    /// drained, so revocation precedes cleanup without holding a route lock.
    pub(crate) fn retire_generation(&self, qhash: &[u8; 8]) -> SqsResult<()> {
        self.commit_durable_kv_ops(
            u64::from_be_bytes(*qhash),
            &[KvOp::Delete(&live_key(qhash))],
        )
    }

    /// Prepend the same live predicate to Standard, transfer and FIFO batches.
    /// Only a competing dedup or group-head update warrants another attempt.
    pub(super) fn commit_send(
        &self,
        live: &LiveGeneration,
        guards: &[(&[u8], Option<&[u8]>)],
        ops: &[KvOp<'_>],
    ) -> SqsResult<bool> {
        let key = live_key(&live.qhash);
        let committed = self.commit_guarded_kv_ops(
            u64::from_be_bytes(live.qhash),
            (&key, Some(&live.token)),
            guards,
            ops,
        )?;
        if !committed && (guards.is_empty() || self.live_token(&key)? != Some(live.token)) {
            return Err(SqsError::non_existent_queue());
        }
        Ok(committed)
    }
}
