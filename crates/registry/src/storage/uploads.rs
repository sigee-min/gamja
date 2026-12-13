use super::{
    encoded, extract_val, map_table_err,
    quota_stripes::{self, transact_with_upload_slot_dec, transact_with_upload_slot_inc},
    repos::guard,
    rev_cond,
};
use crate::{
    server::State,
    upload::{self, Intent, Part, Upload},
    wire::{Error, Result},
};
use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_QUERY_LIMIT, QueryReq, ReturnValues, TableKey, TransactWriteAction, TransactWriteReq,
};
use model::ChunkId;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;

pub(super) fn put(
    state: &State,
    key: &str,
    value: &impl Serialize,
    previous: Option<ChunkId>,
) -> Result<TransactWriteAction> {
    Ok(TransactWriteAction::Put {
        table_id: state.tables.uploads()?,
        item: upload_item(key, &encoded(value)?)?,
        condition: Some(previous.map_or_else(absent_cond, rev_cond)),
    })
}
pub(super) fn remove(state: &State, key: &str, rev: ChunkId) -> Result<TransactWriteAction> {
    Ok(TransactWriteAction::Delete {
        table_id: state.tables.uploads()?,
        key: upload_key(key),
        condition: Some(rev_cond(rev)),
    })
}
const MAX_UPLOAD_ROW_BYTES: usize = 60 * 1024;

impl super::RegistryTables {
    // Even a read-only repository incarnation check takes an exclusive 2PC
    // prepare lock. Retry only a rejected prepare, keeping every revision and
    // quota condition intact. An unknown commit outcome must never be replayed.
    pub(super) fn transact_upload(&self, items: Vec<TransactWriteAction>) -> model::Result<()> {
        let req = TransactWriteReq::untokenized(items);
        super::retry_table_contention(|| self.client.tables().transact_write(&req)).map(drop)
    }
}

#[inline]
fn split_kind_key(key: &str) -> (&str, &str) {
    key.split_once('/').unwrap_or((key, ""))
}

pub(super) fn upload_key(key: &str) -> TableKey {
    let (kind, item) = split_kind_key(key);
    TableKey {
        pk: KeyScalar::String(kind.to_owned()),
        sk: Some(KeyScalar::String(item.to_owned())),
    }
}

// Only the registry expiry queue can retire these records. Independent
// table TTL eviction would lose the evidence needed to recover private
// objects and release their reservations after an interrupted write.
pub(super) fn upload_item(key: &str, bytes: &[u8]) -> Result<Item> {
    if key.len() + bytes.len() > MAX_UPLOAD_ROW_BYTES {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "registry upload record too large",
        ));
    }
    let (kind, item_key) = split_kind_key(key);
    let rev = ChunkId::from_bytes(bytes);
    Ok(BTreeMap::from([
        ("record_kind".to_owned(), AttributeValue::S(kind.to_owned())),
        (
            "item_key".to_owned(),
            AttributeValue::S(item_key.to_owned()),
        ),
        ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
        ("rev".to_owned(), AttributeValue::B(rev.0.to_vec())),
    ]))
}

pub(super) fn absent_cond() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(record_kind)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(crate) fn load_upload_kv<T: DeserializeOwned>(
    state: &State,
    key: &str,
) -> Result<Option<(T, ChunkId)>> {
    load_row(&state.tables, key)
}

pub(super) fn load_row<T: DeserializeOwned>(
    tables: &super::RegistryTables,
    key: &str,
) -> Result<Option<(T, ChunkId)>> {
    let tid = tables.uploads().map_err(map_table_err)?;
    let req = GetItemReq {
        table_id: tid,
        key: upload_key(key),
        consistent_read: true,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    let resp = super::retry_table_contention(|| tables.client.tables().get_item(&req))
        .map_err(map_table_err)?;
    resp.item.as_ref().map(extract_val::<T>).transpose()
}

fn upload_guard(state: &State, key: &str, upload: &Upload) -> Result<TransactWriteAction> {
    let owner = &upload.binding;
    owner.verify(state)?;
    if key != upload::key(&owner.id) {
        return Err(Error::unknown());
    }
    guard(state, &owner.repo, &owner.incarnation)
}

pub(crate) fn put_intent(
    state: &State,
    key: &str,
    intent: &Intent,
    expires: u64,
) -> Result<ChunkId> {
    save_intent(state, key, intent, expires, None)
}

/// Record the actual reservation once streamed length is known. The original
/// zero-byte intent remains authoritative until the guarded update commits.
pub(crate) fn bind_reservation(
    state: &State,
    key: &str,
    intent: &Intent,
    expires: u64,
    rev: ChunkId,
) -> Result<ChunkId> {
    let original = Intent {
        claimed: false,
        bytes: 0,
        ..intent.clone()
    };
    if ChunkId::from_bytes(&encoded(&original)?) != rev {
        return Err(Error::unknown());
    }
    save_intent(state, key, intent, expires, Some(rev))
}

fn save_intent(
    state: &State,
    key: &str,
    intent: &Intent,
    expires: u64,
    original: Option<ChunkId>,
) -> Result<ChunkId> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(intent)?;
    let rev = ChunkId::from_bytes(&bytes);
    intent.verify_location(key, expires)?;
    let upload_k = upload::key(&intent.binding.id);
    let (upload, upload_rev) =
        load_upload_kv::<Upload>(state, &upload_k)?.ok_or_else(Error::unknown)?;
    upload.binding.owns(&intent.binding, &intent.key)?;
    if intent.claimed || upload.phase != "active" || upload.expires != expires {
        return Err(Error::unknown());
    }
    quota_stripes::charge(
        state,
        intent,
        original.is_some(),
        vec![
            upload_guard(state, &upload_k, &upload)?,
            TransactWriteAction::ConditionCheck {
                table_id: tid,
                key: upload_key(&upload_k),
                condition: rev_cond(upload_rev),
            },
            TransactWriteAction::Put {
                table_id: tid,
                item: upload_item(key, &bytes)?,
                condition: Some(original.map_or_else(absent_cond, rev_cond)),
            },
        ],
    )?;
    Ok(rev)
}

/// Win the reservation revision against registration before touching bytes.
/// Claimed rows have no TTL and remain retryable across unknown outcomes.
pub(crate) fn claim_intent(
    state: &State,
    key: &str,
    intent: &Intent,
    rev: ChunkId,
) -> Result<ChunkId> {
    intent.verify_location(key, Intent::expiry(key)?)?;
    if ChunkId::from_bytes(&encoded(intent)?) != rev {
        return Err(Error::unknown());
    }
    if intent.claimed {
        return Ok(rev);
    }
    let claimed = Intent {
        claimed: true,
        ..intent.clone()
    };
    let bytes = encoded(&claimed)?;
    state
        .tables
        .transact_upload(vec![TransactWriteAction::Put {
            table_id: state.tables.uploads().map_err(map_table_err)?,
            item: upload_item(key, &bytes)?,
            condition: Some(rev_cond(rev)),
        }])
        .map_err(map_table_err)?;
    Ok(ChunkId::from_bytes(&bytes))
}

pub(crate) fn delete_intent(state: &State, key: &str, rev: ChunkId) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: upload_key(key),
            condition: Some(rev_cond(rev)),
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn put_upload_kv_rev(
    state: &State,
    key: &str,
    old_rev: ChunkId,
    value: &Upload,
) -> Result<ChunkId> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(value)?;
    let rev = ChunkId::from_bytes(&bytes);
    state
        .tables
        .transact_upload(vec![
            upload_guard(state, key, value)?,
            TransactWriteAction::Put {
                table_id: tid,
                item: upload_item(key, &bytes)?,
                condition: Some(rev_cond(old_rev)),
            },
        ])
        .map_err(map_table_err)?;
    Ok(rev)
}

pub(crate) struct AppendPartCommit<'a> {
    pub upload_k: &'a str,
    pub upload_rev: ChunkId,
    pub next: &'a Upload,
    pub part_k: &'a str,
    pub part: &'a Part,
    pub intent_k: &'a str,
    pub intent_rev: ChunkId,
}

pub(crate) fn commit_append_part(state: &State, commit: &AppendPartCommit<'_>) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let part = commit.part;
    commit.next.binding.owns(&part.binding, &part.key)?;
    let intent = Intent {
        claimed: false,
        key: part.key.clone(),
        bytes: part.bytes,
        binding: part.binding.clone(),
    };
    // The transactional delete must consume the exact reservation for this part.
    intent.verify_location(commit.intent_k, commit.next.expires)?;
    let index = commit
        .next
        .parts
        .checked_sub(1)
        .ok_or_else(Error::unknown)?;
    if commit.part_k != upload::part_key(&part.binding.id, index)
        || ChunkId::from_bytes(&encoded(&intent)?) != commit.intent_rev
    {
        return Err(Error::unknown());
    }
    let part_bytes = encoded(part)?;
    let next_bytes = encoded(commit.next)?;
    let actions = vec![
        upload_guard(state, commit.upload_k, commit.next)?,
        TransactWriteAction::Put {
            table_id: tid,
            item: upload_item(commit.upload_k, &next_bytes)?,
            condition: Some(rev_cond(commit.upload_rev)),
        },
        TransactWriteAction::Put {
            table_id: tid,
            item: upload_item(commit.part_k, &part_bytes)?,
            condition: Some(absent_cond()),
        },
        TransactWriteAction::Delete {
            table_id: tid,
            key: upload_key(commit.intent_k),
            condition: Some(rev_cond(commit.intent_rev)),
        },
    ];
    state
        .tables
        .transact_upload(actions)
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn create_upload_tx(
    state: &State,
    upload_k: &str,
    value: &Upload,
    max_uploads: u64,
) -> Result<()> {
    let uploads_id = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(value)?;
    let actions = vec![
        TransactWriteAction::Put {
            table_id: uploads_id,
            item: upload_item(upload_k, &bytes)?,
            condition: Some(absent_cond()),
        },
        upload_guard(state, upload_k, value)?,
    ];
    transact_with_upload_slot_inc(state, value, max_uploads, actions)
}

pub(crate) fn terminal_upload_tx(
    state: &State,
    upload_k: &str,
    old_rev: ChunkId,
    value: &Upload,
) -> Result<()> {
    decide_upload(state, upload_k, old_rev, value, Vec::new())
}

pub(super) fn decide_upload(
    state: &State,
    upload_k: &str,
    old_rev: ChunkId,
    value: &Upload,
    mut extra: Vec<TransactWriteAction>,
) -> Result<()> {
    let uploads_id = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(value)?;
    let mut actions = vec![TransactWriteAction::Put {
        table_id: uploads_id,
        item: upload_item(upload_k, &bytes)?,
        condition: Some(rev_cond(old_rev)),
    }];
    // An expired upload can outlive its repository. Its immutable binding,
    // slot and upload revision authorize private cancellation only.
    value.binding.verify(state)?;
    if upload_k != upload::key(&value.binding.id) {
        return Err(Error::unknown());
    }
    match value.phase.as_str() {
        "complete" => actions.push(upload_guard(state, upload_k, value)?),
        "canceled" if extra.is_empty() => {}
        _ => return Err(Error::unknown()),
    }
    let gc_key = format!("gc/{}", value.binding.id);
    if value.cleanup < value.parts {
        actions.push(TransactWriteAction::Put {
            table_id: uploads_id,
            item: upload_item(&gc_key, &[1])?,
            condition: None,
        });
    } else {
        actions.push(TransactWriteAction::Delete {
            table_id: uploads_id,
            key: upload_key(&gc_key),
            condition: None,
        });
    }
    actions.append(&mut extra);
    transact_with_upload_slot_dec(state, value, actions)
}

pub(crate) fn cleanup_part_tx(
    state: &State,
    upload_k: &str,
    old_rev: ChunkId,
    next: &Upload,
    part_k: &str,
    part_rev: ChunkId,
    part: &Part,
) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    let bytes = encoded(next)?;
    let mut actions = vec![
        TransactWriteAction::Put {
            table_id: tid,
            item: upload_item(upload_k, &bytes)?,
            condition: Some(rev_cond(old_rev)),
        },
        TransactWriteAction::Delete {
            table_id: tid,
            key: upload_key(part_k),
            condition: Some(rev_cond(part_rev)),
        },
    ];
    if next.cleanup == next.parts {
        actions.push(TransactWriteAction::Delete {
            table_id: tid,
            key: upload_key(&format!("gc/{}", next.binding.id)),
            condition: None,
        });
    }
    quota_stripes::settle(state, &part.binding, &part.key, part.bytes, actions)
}

pub(crate) fn settle_intent(state: &State, key: &str, intent: &Intent, rev: ChunkId) -> Result<()> {
    quota_stripes::settle(
        state,
        &intent.binding,
        &intent.key,
        intent.bytes,
        vec![remove(state, key, rev)?],
    )
}

pub(crate) fn clear_gc_marker(state: &State, key: &str) -> Result<()> {
    let tid = state.tables.uploads().map_err(map_table_err)?;
    state
        .tables
        .client
        .tables()
        .delete_item(&DeleteItemReq {
            table_id: tid,
            key: upload_key(key),
            condition: None,
            return_values: ReturnValues::None,
        })
        .map_err(map_table_err)?;
    Ok(())
}

pub(crate) fn remove_upload_expired(state: &State, upload_k: &str, expiry_k: &str) -> Result<()> {
    let Some((value, rev)) = load_upload_kv::<Upload>(state, upload_k)? else {
        return Ok(());
    };
    if upload_k != upload::key(&value.binding.id)
        || !matches!(value.phase.as_str(), "complete" | "canceled")
        || expiry_k != quota_stripes::expiry(&value)
        || value.cleanup != value.parts
    {
        return Err(Error::unknown());
    }
    value.binding.verify(state)?;
    state.tables.transact_upload(vec![
        remove(state, upload_k, rev)?,
        TransactWriteAction::Delete {
            table_id: state.tables.uploads()?,
            key: upload_key(expiry_k),
            condition: None,
        },
    ])?;
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum CleanupQueue {
    Intent,
    Gc,
    Expiry,
    Blob,
    Credit,
}

/// A deleted boundary is still a valid lower bound. Advance before processing
/// so quarantined rows and transient failures cannot monopolize the worker.
pub(crate) fn cleanup_page(
    state: &State,
    queue: CleanupQueue,
    limit: usize,
) -> Result<Vec<String>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let kind = match queue {
        CleanupQueue::Intent => "intent",
        CleanupQueue::Gc => "gc",
        CleanupQueue::Expiry => "expiry",
        CleanupQueue::Blob => "blob-gc",
        CleanupQueue::Credit => "credit",
    };
    let cursor = &state.tables.upload_after[queue as usize];
    let after = cursor.lock().clone();
    let mut vals = BTreeMap::from([(":k".to_owned(), AttributeValue::S(kind.to_owned()))]);
    let expression = if let Some(sk) = after {
        vals.insert(":a".into(), AttributeValue::S(sk));
        "record_kind = :k AND item_key > :a"
    } else {
        "record_kind = :k"
    };
    let resp = state
        .tables
        .client
        .tables()
        .query(&QueryReq {
            table_id: state.tables.uploads().map_err(map_table_err)?,
            index_name: None,
            key_condition: KeyCondition {
                expression: expression.into(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: vals,
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })
        .map_err(map_table_err)?;
    *cursor.lock() = match resp.last_evaluated_key {
        Some(TableKey {
            sk: Some(KeyScalar::String(sk)),
            ..
        }) => Some(sk),
        Some(_) => return Err(Error::unknown()),
        None => None,
    };
    resp.items
        .into_iter()
        .map(|item| match item.get("item_key") {
            Some(AttributeValue::S(sk)) => Ok(format!("{kind}/{sk}")),
            _ => Err(Error::unknown()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{server::test_state, wire};
    use std::sync::Arc;

    #[test]
    fn same_upload_nonce_mismatch_cannot_register_or_reclaim_a_part() {
        for prefix in ["", "00000000-"] {
            let mut state = test_state();
            state.objects = Arc::new(contracts::test_support::MemObjects::new());
            let state = Arc::new(state);
            let repo = "test/nonce";
            let mut next = upload::create(&state, repo, "writer").unwrap();
            let id = &next.binding.id;
            let (_, rev) = upload::get(&state, repo, id, "writer").unwrap();
            let a = wire::id().unwrap();
            let b = wire::id().unwrap();
            let wrong = format!("intent/{:020}/{id}/{a}", next.expires);
            let expired = format!("intent/{:020}/{id}/{a}", 0);
            let valid = format!("intent/{:020}/{id}/{b}", next.expires);
            let intent = Intent {
                claimed: false,
                key: format!("upload-data/{id}/{prefix}{b}"),
                bytes: 3,
                binding: next.binding.clone(),
            };
            assert!(put_intent(&state, &wrong, &intent, next.expires).is_err());

            let ir = put_intent(&state, &valid, &intent, next.expires).unwrap();
            let ds = state.config.dataset;
            state
                .objects
                .put_object_bytes(
                    ds,
                    &intent.key,
                    b"abc",
                    model::ObjectCondition::Missing,
                    &[],
                )
                .unwrap();

            // Seed matching payload revisions under A, including a due queue
            // entry so cleanup runs while the actual upload remains live.
            for entry in [&wrong, &expired] {
                state
                    .tables
                    .transact_upload(vec![TransactWriteAction::Put {
                        table_id: state.tables.uploads().unwrap(),
                        item: upload_item(entry, &encoded(&intent).unwrap()).unwrap(),
                        condition: Some(absent_cond()),
                    }])
                    .unwrap();
            }
            next.parts = 1;
            next.bytes = intent.bytes;
            let pk = upload::part_key(id, 0);
            let part = Part {
                binding: next.binding.clone(),
                key: intent.key.clone(),
                bytes: intent.bytes,
                sha256: wire::sha(b"abc"),
                object_version: "01".repeat(32),
            };
            let register = |entry: &str| {
                commit_append_part(
                    &state,
                    &AppendPartCommit {
                        upload_k: &upload::key(id),
                        upload_rev: rev,
                        next: &next,
                        part_k: &pk,
                        part: &part,
                        intent_k: entry,
                        intent_rev: ir,
                    },
                )
            };
            assert!(register(&wrong).is_err());
            register(&valid).unwrap();
            assert!(upload::cleanup_intent(&state, &wrong, &intent, ir).is_err());
            upload::cleanup(&state, 8).unwrap();
            for entry in [&wrong, &expired] {
                let (row, revision) = load_upload_kv::<Intent>(&state, entry).unwrap().unwrap();
                assert!(!row.claimed);
                assert_eq!(revision, ir);
            }
            let (registered, _) = load_upload_kv::<Part>(&state, &pk).unwrap().unwrap();
            assert_eq!(registered.key, intent.key);
            assert_eq!(
                state.objects.head_object(ds, &registered.key).unwrap().size,
                3
            );
            assert_eq!(state.durable_spool_counters().unwrap(), (1, 3));
        }
    }
}
