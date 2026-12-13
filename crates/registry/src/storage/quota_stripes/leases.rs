//! A lease is shared by a bounded stripe of uploads. No process owns a
//! spendable balance. Every spend replaces the epoch in the intent transaction.
//! The private object address survives the intent -> part move unchanged.
use super::*;
use crate::{
    storage::{self, uploads::remove},
    upload::Intent,
    wire,
};
use contracts::table::TransactWriteAction as Action;
use model::ChunkId;

pub(super) const COUNT: usize = 32;
const BATCH: u64 = 4 * 1024 * 1024;
const _: () = assert!(COUNT + QUOTA_STRIPES <= contracts::table::MAX_BATCH_GET_ITEMS);
const _: () = assert!(QUOTA_STRIPES + 8 <= contracts::table::MAX_TRANSACT_WRITE_ITEMS);

#[derive(Serialize, Deserialize, PartialEq)]
pub(super) struct Lease {
    epoch: String,
    stripe: usize,
    pub(super) free: u64,
}

pub(super) fn address(i: usize) -> String {
    format!("lease#{i:02}/balance")
}
pub(crate) fn bucket(id: &str) -> usize {
    usize::from(ChunkId::from_bytes(id.as_bytes()).0[0]) % COUNT
}
fn charge_key(id: &str, key: &str) -> String {
    format!("charge#{:02}/{key}", bucket(id))
}

#[derive(Serialize, Deserialize)]
struct Charge {
    binding: Binding,
    object: String,
    stripes: Vec<(usize, u64)>,
}

pub(crate) fn tracked(state: &State, id: &str, key: &str) -> Result<bool> {
    Ok(load_upload_kv::<Charge>(state, &charge_key(id, key))?.is_some())
}

fn adjust(tid: TableId, i: usize, (update, condition): (UpdateExpr, ConditionExpr)) -> Action {
    Action::Update {
        table_id: tid,
        key: quota_stripe_key(i),
        update,
        condition: Some(condition),
    }
}

// One conditional transaction spans the complete plan, even for a body
// spanning all 64 stripes. There is no partially applied grant to roll back.
fn plan(
    state: &State,
    id: &str,
    bytes: u64,
    attempt: usize,
    actions: &mut Vec<Action>,
) -> Result<Vec<(usize, u64)>> {
    let max = state.config.max_spool_bytes;
    let tid = state.tables.uploads()?;
    let active = active_byte_stripes(max);
    let index = bucket(id);
    let key = address(index);
    let current = load_upload_kv::<Lease>(state, &key)?;
    let (mut lease, old) = match current {
        Some((lease, rev)) => (lease, Some(rev)),
        None => (
            Lease {
                epoch: String::new(),
                stripe: 0,
                free: 0,
            },
            None,
        ),
    };
    if lease.stripe >= QUOTA_STRIPES {
        return Err(Error::unknown());
    }
    let mut stripes = Vec::new();
    let spent = lease.free.min(bytes);
    if spent > 0 {
        stripes.push((lease.stripe, spent));
        lease.free -= spent;
    }
    let mut need = bytes - spent;
    if need > 0 {
        let start = BYTE_STRIPE_CURSOR.fetch_add(1, Ordering::Relaxed) % active;
        let cap = stripe_cap(max, active, start);
        let grant = need.max(BATCH.min(max / COUNT as u64).min(cap));
        if attempt == 0 && grant <= cap {
            actions.push(adjust(tid, start, byte_add_update(grant, cap - grant)));
            stripes.push((start, need));
            lease.stripe = start;
            lease.free = grant - need;
        } else {
            let view = snapshot(&state.tables, tid)?;
            for offset in 0..active {
                let i = (start + offset) % active;
                let cap = stripe_cap(max, active, i);
                let take = need.min(cap.saturating_sub(view.stripes[i].1));
                if take == 0 {
                    continue;
                }
                actions.push(adjust(tid, i, byte_add_update(take, cap - take)));
                stripes.push((i, take));
                need -= take;
                if need == 0 {
                    break;
                }
            }
            if need > 0 {
                return Err(Error::busy());
            }
        }
    }
    if spent > 0 || lease.free > 0 {
        lease.epoch = wire::id()?;
        actions.push(put(state, &key, &lease, old)?);
    }
    Ok(stripes)
}

pub(crate) fn charge(state: &State, intent: &Intent, bind: bool, base: Vec<Action>) -> Result<()> {
    let id = &intent.binding.id;
    let key = charge_key(id, &intent.key);
    let mut value = Charge {
        binding: intent.binding.clone(),
        object: intent.key.clone(),
        stripes: Vec::new(),
    };
    let old = if bind {
        Some(ChunkId::from_bytes(&storage::encoded(&value)?))
    } else {
        None
    };
    for attempt in 0..MAX_QUOTA_CAS_RETRIES {
        let mut actions = base.clone();
        if intent.bytes != 0 {
            match plan(state, id, intent.bytes, attempt, &mut actions) {
                Ok(plan) => value.stripes = plan,
                Err(e) if e.status == 429 && attempt <= 1 => {
                    recover(state, COUNT)?;
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        actions.push(put(state, &key, &value, old)?);
        #[cfg(test)]
        {
            state.tables.quota_writes.fetch_add(
                actions
                    .iter()
                    .filter(|a| matches!(a, Action::Update { .. }))
                    .count(),
                Ordering::Relaxed,
            );
            let hook = state.tables.before_charge.lock().take();
            if let Some(hook) = hook {
                hook();
            }
        }
        let outcome = state.tables.transact_upload(actions);
        #[cfg(test)]
        if matches!(&outcome, Err(model::Error::Conflict(_))) {
            state.tables.quota_conflicts.fetch_add(1, Ordering::Relaxed);
        }
        match outcome {
            Ok(()) => return Ok(()),
            Err(model::Error::Conflict(_))
                if intent.bytes > 0 && attempt + 1 < MAX_QUOTA_CAS_RETRIES =>
            {
                #[cfg(test)]
                state.tables.quota_retries.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::busy())
}

// Consume a unique obligation and persist its exact credit receipt alongside
// the guarded stripe decrements. Only a committed receipt can be pruned.
// The consumed source revision cannot be replayed even after pruning.
fn credit(
    state: &State,
    key: &str,
    rev: ChunkId,
    splits: &[(usize, u64)],
    mut actions: Vec<Action>,
) -> Result<()> {
    let tid = state.tables.uploads()?;
    let mut totals = [0u64; QUOTA_STRIPES];
    for &(i, n) in splits {
        let total = totals.get_mut(i).ok_or_else(Error::unknown)?;
        *total = total.checked_add(n).ok_or_else(Error::unknown)?;
    }
    actions.push(remove(state, key, rev)?);
    let receipt = format!("credit/{}", model::hex::encode(&rev.0));
    // Only confirmed receipts may expire independently. This bounds their
    // lifetime even when producers outrun the periodic pruning page.
    let mut receipt = put(state, &receipt, &(key, splits), None)?;
    if let Action::Put { item, .. } = &mut receipt {
        let expiry = storage::now().saturating_add(state.config.upload_ttl.as_secs().max(1));
        item.insert("ttl_secs".into(), AttributeValue::N(expiry.to_string()));
    }
    actions.push(receipt);
    for (i, n) in totals.into_iter().enumerate() {
        if n > 0 {
            actions.push(adjust(tid, i, byte_sub_update(n)));
        }
    }
    state.tables.transact_upload(actions)?;
    #[cfg(test)]
    if let Some(hook) = state.tables.after_credit.lock().take() {
        hook();
        return Err(model::Error::OutcomeUnknown("lost credit".into()).into());
    }
    Ok(())
}

pub(crate) fn settle(
    state: &State,
    binding: &Binding,
    object: &str,
    bytes: u64,
    actions: Vec<Action>,
) -> Result<()> {
    let key = charge_key(&binding.id, object);
    let (charge, rev) = load_upload_kv::<Charge>(state, &key)?.ok_or_else(Error::unknown)?;
    if &charge.binding != binding
        || charge.object != object
        || charge
            .stripes
            .iter()
            .try_fold(0u64, |sum, (_, n)| sum.checked_add(*n))
            != Some(bytes)
    {
        return Err(Error::unknown());
    }
    credit(state, &key, rev, &charge.stripes, actions)
}

fn reclaim(state: &State, key: &str, lease: Lease, rev: ChunkId) -> Result<()> {
    match credit(state, key, rev, &[(lease.stripe, lease.free)], vec![]) {
        Err(e) if e.status == 409 => Ok(()), // A concurrent spend or takeover won the epoch.
        result => result,
    }
}

pub(crate) fn drain(state: &State, id: &str) -> Result<()> {
    let key = address(bucket(id));
    if let Some((lease, rev)) = load_upload_kv::<Lease>(state, &key)? {
        reclaim(state, &key, lease, rev)?;
    }
    Ok(())
}

pub(crate) fn recover(state: &State, limit: usize) -> Result<()> {
    if limit == 0 {
        return Ok(());
    }
    let tid = state.tables.uploads()?;
    // One bounded read covers every lease, regardless of upload count.
    for (key, lease, rev) in snapshot(&state.tables, tid)?.leases {
        reclaim(state, &key, lease, rev)?;
    }
    let receipts = storage::cleanup_page(
        state,
        storage::CleanupQueue::Credit,
        limit.min(contracts::table::MAX_TRANSACT_WRITE_ITEMS),
    )?;
    if !receipts.is_empty() {
        state.tables.transact_upload(
            receipts
                .into_iter()
                .map(|key| Action::Delete {
                    table_id: tid,
                    key: upload_key(&key),
                    condition: None,
                })
                .collect(),
        )?;
    }
    Ok(())
}
