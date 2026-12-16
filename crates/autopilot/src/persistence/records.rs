//! Changed records are immutable. Every transaction advances a journal CAS,
//! so an interrupted writer cannot publish after a successor reclaims its rows.
use super::*;
use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction as Action};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeSet,
    sync::{Arc, Weak},
};

/// Immutable Arc identities let repeated decisions reuse encoded descriptors
/// without visiting dossier bodies. A cache miss only costs a streaming hash.
#[derive(Default)]
pub(super) struct Cache {
    pub cards: BTreeMap<usize, (Weak<HumanApprovalCard>, Record)>,
    pub prescriptions: BTreeMap<usize, (Weak<DecisionPrescription>, Record)>,
}
pub(super) enum Source<'a, T> {
    Owned(&'a T),
    Shared(&'a Arc<T>),
}
impl<'a, T: Serialize> Source<'a, T> {
    fn describe(self, cache: &mut BTreeMap<usize, (Weak<T>, Record)>) -> Save<(&'a T, Record)> {
        let value = match self {
            Self::Owned(value) => return Ok((value, Record::measure(value)?)),
            Self::Shared(value) => value,
        };
        let key = Arc::as_ptr(value) as usize;
        if let Some((identity, record)) = cache.get(&key)
            && identity.ptr_eq(&Arc::downgrade(value))
        {
            return Ok((value, record.clone()));
        }
        let record = Record::measure(value.as_ref())?;
        cache.insert(key, (Arc::downgrade(value), record.clone()));
        Ok((value, record))
    }
}

mod admission;

type Save<T> = std::result::Result<T, String>;
pub(crate) const CAPACITY: &str = "autopilot card capacity exhausted";
const JOURNAL: &str = "engine-staging";
// Reserve room for keys, digests and fencing attributes in every transaction row.
const CHUNK: usize = contracts::table::MAX_ITEM_BYTES - 16 * 1024;
const BATCH: usize = 3 * 1024 * 1024;
const CARD_BYTES: usize = 64 * 1024 * 1024;
const MAX_RECORD: usize = contracts::table::MAX_PLATFORM_ITEM_BYTES;
const RESERVE: usize = 1024 * 1024;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Record {
    hash: [u8; 32],
    bytes: usize,
}

impl Record {
    fn measure(value: &impl Serialize) -> Save<Self> {
        let mut hash = blake3::Hasher::new();
        serde_json::to_writer(&mut hash, value).map_err(|e| e.to_string())?;
        Ok(Self {
            hash: *hash.finalize().as_bytes(),
            bytes: hash.count() as usize,
        })
    }

    fn key(&self, index: usize) -> String {
        chunk_key(self.hash, index)
    }
}

fn chunk_key(hash: [u8; 32], index: usize) -> String {
    format!("record/{}/{index}", blake3::Hash::from_bytes(hash))
}

#[derive(Serialize, Deserialize, Default)]
struct Checkpoint {
    version: u8,
    #[serde(deserialize_with = "Option::deserialize")]
    approval_window: Option<crate::decision::review::ApprovalWindow>,
    #[serde(deserialize_with = "Option::deserialize")]
    outbox: Option<crate::engine::outbox::Event>,
    generation: u64,
    next_card_seq: u64,
    audit_checkpoint: AuditCheckpoint,
    audit_head: Option<String>,
    #[serde(skip)]
    cards: Vec<Record>,
    #[serde(skip)]
    prescriptions: Vec<Record>,
    #[serde(skip)]
    audit: Vec<Record>,
    #[serde(skip)]
    asks: Vec<Record>,
}

impl Checkpoint {
    fn records(&self) -> impl Iterator<Item = &Record> {
        self.cards
            .iter()
            .chain(&self.prescriptions)
            .chain(&self.audit)
            .chain(&self.asks)
    }
}

// A descriptor costs exactly 36 bytes regardless of hash entropy or the
// compression backend. Only the small checkpoint header uses JSON.
const DESCRIPTOR: usize = 32 + 4;

trait Manifest: Sized {
    fn write(&self, out: &mut Vec<u8>) -> Save<()>;
    fn read(bytes: &[u8]) -> Save<Self>;
}

fn encode(value: &impl Manifest) -> Save<Vec<u8>> {
    let mut bytes = Vec::new();
    value.write(&mut bytes)?;
    if bytes.len() > CHUNK {
        return Err("autopilot manifest exceeds transaction item limit".into());
    }
    Ok(bytes)
}

fn manifest<T: Manifest>(bytes: &[u8]) -> Save<T> {
    if bytes.len() > CHUNK {
        return Err("oversized autopilot manifest".into());
    }
    T::read(bytes)
}

fn append(out: &mut Vec<u8>, hash: &[u8; 32], number: usize) -> Save<()> {
    if out.len() + DESCRIPTOR > CHUNK {
        return Err("autopilot manifest exceeds transaction item limit".into());
    }
    out.extend_from_slice(hash);
    out.extend_from_slice(
        &u32::try_from(number)
            .map_err(|_| "descriptor overflow")?
            .to_be_bytes(),
    );
    Ok(())
}

fn descriptor(input: &mut model::binary::ByteCursor<'_>) -> Save<([u8; 32], usize)> {
    let hash = input.read_bytes().map_err(|e| e.to_string())?;
    let number = input.read_u32_be().map_err(|e| e.to_string())?;
    Ok((hash, number as usize))
}

impl Manifest for Checkpoint {
    fn write(&self, out: &mut Vec<u8>) -> Save<()> {
        for list in [&self.cards, &self.prescriptions, &self.audit, &self.asks] {
            out.extend_from_slice(
                &u32::try_from(list.len())
                    .map_err(|_| "too many records")?
                    .to_be_bytes(),
            );
            for r in list {
                append(out, &r.hash, r.bytes)?;
            }
        }
        serde_json::to_writer(out, self).map_err(|e| e.to_string())
    }

    fn read(bytes: &[u8]) -> Save<Self> {
        let mut input = model::binary::ByteCursor::new(bytes);
        let mut list = || -> Save<Vec<Record>> {
            let count = input.read_u32_be().map_err(|e| e.to_string())? as usize;
            if count > input.remaining().len() / DESCRIPTOR {
                return Err("truncated autopilot manifest".into());
            }
            (0..count)
                .map(|_| {
                    let (hash, bytes) = descriptor(&mut input)?;
                    Ok(Record { hash, bytes })
                })
                .collect()
        };
        Ok(Self {
            cards: list()?,
            prescriptions: list()?,
            audit: list()?,
            asks: list()?,
            ..decode(input.remaining())?
        })
    }
}

impl Manifest for Vec<String> {
    fn write(&self, out: &mut Vec<u8>) -> Save<()> {
        if self.is_empty() {
            out.extend_from_slice(b"[]");
        }
        for key in self {
            let (hash, index) = key
                .strip_prefix("record/")
                .and_then(|s| s.split_once('/'))
                .ok_or("invalid retired record")?;
            let hash = blake3::Hash::from_hex(hash).map_err(|e| e.to_string())?;
            append(
                out,
                hash.as_bytes(),
                index.parse().map_err(|_| "invalid chunk index")?,
            )?;
        }
        Ok(())
    }

    fn read(bytes: &[u8]) -> Save<Self> {
        if bytes == b"[]" {
            return Ok(Vec::new());
        }
        if bytes.is_empty() || !bytes.len().is_multiple_of(DESCRIPTOR) {
            return Err("invalid cleanup journal".into());
        }
        let mut input = model::binary::ByteCursor::new(bytes);
        let mut keys = Vec::with_capacity(bytes.len() / DESCRIPTOR);
        while !input.is_empty() {
            let (hash, index) = descriptor(&mut input)?;
            keys.push(chunk_key(hash, index));
        }
        Ok(keys)
    }
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Save<T> {
    serde_json::from_slice(bytes).map_err(|e| format!("corrupt autopilot engine state: {e}"))
}

fn payload(row: &Item) -> Save<&[u8]> {
    match row.get("payload") {
        Some(AttributeValue::B(b)) => Ok(b),
        _ => Err("missing autopilot payload".into()),
    }
}

pub(super) fn cas(expected: u64) -> ConditionExpr {
    if expected == 0 {
        ConditionExpr {
            expression: "attribute_not_exists(state_key)".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::new(),
        }
    } else {
        ConditionExpr {
            expression: "revision = :revision".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([(
                ":revision".into(),
                AttributeValue::N(expected.to_string()),
            )]),
        }
    }
}

impl PlatformTableAutopilotStore {
    fn checked_payload(row: &Item) -> Save<&[u8]> {
        let bytes = payload(row)?;
        if row.get("digest") != Some(&AttributeValue::S(blake3::hash(bytes).to_hex().to_string())) {
            return Err("invalid autopilot checkpoint digest".into());
        }
        Ok(bytes)
    }
    fn read_checkpoint(row: &Item, revision: u64) -> Save<Checkpoint> {
        let cp: Checkpoint = manifest(Self::checked_payload(row)?)?;
        if cp.version != 1 || cp.generation != revision {
            return Err("invalid autopilot checkpoint".into());
        }
        Ok(cp)
    }

    #[cfg(test)]
    pub(super) fn committed_keys(row: &Item) -> Save<BTreeSet<String>> {
        let checkpoint = Self::read_checkpoint(row, Self::revision(row)?)?;
        Ok(checkpoint
            .records()
            .flat_map(|r| (0..r.bytes.div_ceil(CHUNK)).map(move |i| r.key(i)))
            .collect())
    }

    fn load_record<T: DeserializeOwned>(&self, r: &Record) -> Save<T> {
        if r.bytes > MAX_RECORD + RESERVE {
            return Err("oversized autopilot record".into());
        }
        let mut bytes = Vec::with_capacity(r.bytes);
        for i in 0..r.bytes.div_ceil(CHUNK) {
            let row = self
                .read_state(&r.key(i))?
                .ok_or("missing committed autopilot record")?;
            let chunk = payload(&row)?;
            if chunk.len() != CHUNK.min(r.bytes - bytes.len()) {
                return Err("incomplete autopilot record".into());
            }
            bytes.extend_from_slice(chunk);
        }
        if blake3::hash(&bytes).as_bytes() != &r.hash {
            return Err("corrupt autopilot record".into());
        }
        decode(&bytes)
    }

    pub(super) fn restore_records(&self, row: &Item, revision: u64) -> Save<PersistedEngineState> {
        let cp = Self::read_checkpoint(row, revision)?;
        let state = PersistedEngineState {
            asks: cp
                .asks
                .iter()
                .map(|r| self.load_record(r))
                .collect::<Save<_>>()?,
            approval_window: cp.approval_window,
            outbox: cp.outbox,
            next_card_seq: cp.next_card_seq,
            audit_checkpoint: cp.audit_checkpoint,
            cards: cp
                .cards
                .iter()
                .map(|r| self.load_record(r))
                .collect::<Save<_>>()?,
            prescriptions: cp
                .prescriptions
                .iter()
                .map(|r| self.load_record(r))
                .collect::<Save<_>>()?,
            audit_entries: cp
                .audit
                .iter()
                .map(|r| self.load_record(r))
                .collect::<Save<_>>()?,
        };
        if state.audit_entries.last().map(|a| &a.entry_hash) != cp.audit_head.as_ref() {
            return Err("autopilot audit head mismatch".into());
        }
        Ok(state)
    }

    pub(super) fn write_reservation(
        &self,
        fence: &CommitFence,
        event: &crate::engine::outbox::Event,
    ) -> Save<u64> {
        if fence.holder_id != self.holder_id || self.usable_epoch() != Some(fence.epoch.get()) {
            return Err("stale effect owner".into());
        }
        let row = self.read_state(ENGINE_STATE_KEY)?;
        if row.as_ref().map(Self::revision).transpose()?.unwrap_or(0) != fence.revision {
            return Err("stale effect reservation".into());
        }
        let mut cp = match row {
            Some(row) => Self::read_checkpoint(&row, fence.revision)?,
            None => Checkpoint {
                version: 1,
                approval_window: Some(Default::default()),
                next_card_seq: 1,
                ..Default::default()
            },
        };
        cp.outbox = Some(event.clone());
        cp.generation = fence.revision.checked_add(1).ok_or("revision exhausted")?;
        let bytes = encode(&cp)?;
        let item = BTreeMap::from([
            (
                STATE_PK_ATTR.into(),
                AttributeValue::S(ENGINE_STATE_KEY.into()),
            ),
            (
                "revision".into(),
                AttributeValue::N(cp.generation.to_string()),
            ),
            (
                "fence_epoch".into(),
                AttributeValue::N(fence.epoch.to_string()),
            ),
            (
                "digest".into(),
                AttributeValue::S(blake3::hash(&bytes).to_hex().to_string()),
            ),
            ("payload".into(), AttributeValue::B(bytes)),
        ]);
        self.fenced_put(fence, item, cas(fence.revision))
            .map_err(|e| e.to_string())?;
        Ok(cp.generation)
    }

    pub(super) fn publish_records<'a>(
        &self,
        fence: &CommitFence,
        (next_card_seq, audit_checkpoint, outbox, asks, approval_window): (
            u64,
            AuditCheckpoint,
            Option<crate::engine::outbox::Event>,
            &std::collections::VecDeque<crate::engine::AskReceipt>,
            Option<crate::decision::review::ApprovalWindow>,
        ),
        cards: impl Iterator<Item = Source<'a, HumanApprovalCard>>,
        prescriptions: impl Iterator<Item = Source<'a, DecisionPrescription>>,
        audit: impl DoubleEndedIterator<Item = &'a AuditEntry> + Clone,
    ) -> Save<(u64, usize)> {
        if self.usable_epoch() != Some(fence.epoch.get()) || self.holder_id != fence.holder_id {
            return Err("autopilot commit fenced".into());
        }
        let generation = fence.revision.checked_add(1).ok_or("revision exhausted")?;
        // Read the journal first. Any concurrent stage, cleanup or publication
        // changes its revision and invalidates every proposed write below.
        let (serial, garbage) = match self.read_state(JOURNAL)? {
            Some(row) => (
                Self::revision(&row)?,
                manifest(Self::checked_payload(&row)?)?,
            ),
            None => (0, Vec::new()),
        };
        let row = self.read_state(ENGINE_STATE_KEY)?;
        if row.as_ref().map(Self::revision).transpose()?.unwrap_or(0) != fence.revision {
            return Err("stale engine state".into());
        }
        let prior = match row.as_ref() {
            Some(row) => Self::read_checkpoint(row, fence.revision)?,
            None => Checkpoint::default(),
        };
        let mut cache = std::mem::take(&mut *self.cache.lock());
        cache.cards.retain(|_, (id, _)| id.strong_count() != 0);
        cache
            .prescriptions
            .retain(|_, (id, _)| id.strong_count() != 0);
        let previous_sequence = prior.next_card_seq;
        let mut writer = Writer {
            store: self,
            fence,
            serial,
            garbage,
            actions: Vec::new(),
            bytes: 0,
            retired: prior.records().collect(),
            staged: Vec::new(),
            seen: BTreeSet::new(),
        };
        writer.reclaim()?;
        let mut cp = Checkpoint {
            version: 1,
            generation,
            approval_window,
            outbox,
            next_card_seq,
            audit_checkpoint,
            audit_head: audit.clone().next_back().map(|a| a.entry_hash.clone()),
            ..Default::default()
        };
        let mut cards = cards
            .map(|card| card.describe(&mut cache.cards))
            .collect::<Save<Vec<_>>>()?;
        if next_card_seq > previous_sequence {
            admission::retain(&mut cards, previous_sequence)?;
        }
        for (card, record) in cards {
            cp.cards.push(writer.stage(card, record)?);
        }
        for rx in prescriptions {
            let (value, record) = rx.describe(&mut cache.prescriptions)?;
            cp.prescriptions.push(writer.stage(value, record)?);
        }
        for receipt in asks {
            cp.asks.push(writer.record(receipt)?);
        }
        for entry in audit.clone() {
            cp.audit.push(writer.record(entry)?);
        }
        writer.publish(&cp)?;
        *self.cache.lock() = cache;
        self.sync_audit_entries(audit);
        Ok((generation, cp.cards.len()))
    }
}

struct Writer<'a> {
    store: &'a PlatformTableAutopilotStore,
    fence: &'a CommitFence,
    serial: u64,
    garbage: Vec<String>,
    actions: Vec<Action>,
    bytes: usize,
    retired: BTreeSet<&'a Record>,
    staged: Vec<String>,
    seen: BTreeSet<Record>,
}

impl Writer<'_> {
    fn put(&self, key: String, bytes: Vec<u8>, revision: Option<u64>) -> Save<Action> {
        let mut item = BTreeMap::from([
            (STATE_PK_ATTR.into(), AttributeValue::S(key)),
            ("payload".into(), AttributeValue::B(bytes)),
        ]);
        if let Some(prev) = revision {
            let next = prev.checked_add(1).ok_or("engine revision exhausted")?;
            item.insert("revision".into(), AttributeValue::N(next.to_string()));
            item.insert(
                "fence_epoch".into(),
                AttributeValue::N(self.fence.epoch.to_string()),
            );
            item.insert(
                "updated_at_ms".into(),
                AttributeValue::N(now_ms().to_string()),
            );
            item.insert(
                "digest".into(),
                AttributeValue::S(blake3::hash(payload(&item)?).to_hex().to_string()),
            );
        }
        Ok(Action::Put {
            table_id: self.store.state_table,
            item,
            condition: revision.map(cas),
        })
    }

    fn flush(&mut self, root: Option<Action>) -> Save<()> {
        let journal = self.put(JOURNAL.into(), encode(&self.garbage)?, Some(self.serial))?;
        self.actions.push(journal);
        self.actions.extend(root);
        self.store
            .fenced_actions(self.fence, std::mem::take(&mut self.actions))
            .map_err(|e| e.to_string())?;
        self.serial += 1;
        self.bytes = 0;
        Ok(())
    }

    fn reclaim(&mut self) -> Save<()> {
        while !self.garbage.is_empty() {
            for _ in 0..(MAX_TRANSACT_WRITE_ITEMS - 2).min(self.garbage.len()) {
                let key = self.garbage.pop().ok_or("missing retired record")?;
                self.actions.push(Action::Delete {
                    table_id: self.store.state_table,
                    key: TableKey {
                        pk: KeyScalar::String(key),
                        sk: None,
                    },
                    condition: None,
                });
            }
            self.flush(None)?;
        }
        Ok(())
    }

    fn record(&mut self, value: &impl Serialize) -> Save<Record> {
        self.stage(value, Record::measure(value)?)
    }

    fn stage(&mut self, value: &impl Serialize, r: Record) -> Save<Record> {
        if r.bytes > MAX_RECORD + RESERVE {
            return Err("autopilot record too large".into());
        }
        if self.seen.insert(r.clone()) && !self.retired.remove(&r) {
            let mut bytes = Vec::with_capacity(r.bytes);
            serde_json::to_writer(&mut bytes, value).map_err(|e| e.to_string())?;
            for (i, chunk) in bytes.chunks(CHUNK).enumerate() {
                if self.bytes + chunk.len() > BATCH
                    || self.actions.len() >= MAX_TRANSACT_WRITE_ITEMS - 3
                {
                    std::mem::swap(&mut self.staged, &mut self.garbage);
                    self.flush(None)?;
                    std::mem::swap(&mut self.staged, &mut self.garbage);
                }
                let key = r.key(i);
                self.actions
                    .push(self.put(key.clone(), chunk.to_vec(), None)?);
                self.staged.push(key);
                self.bytes += chunk.len();
            }
        }
        Ok(r)
    }

    fn publish(&mut self, cp: &Checkpoint) -> Save<()> {
        let root = self.put(
            ENGINE_STATE_KEY.into(),
            encode(cp)?,
            Some(self.fence.revision),
        )?;
        for record in &self.retired {
            for i in 0..record.bytes.div_ceil(CHUNK) {
                self.garbage.push(record.key(i));
            }
        }
        self.flush(Some(root))?;
        // Cleanup can be resumed from the journal even after a lost reply.
        let _ = self.reclaim();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn checkpoint_requires_nullable_fields() {
        let value = serde_json::to_value(Checkpoint::default()).unwrap();
        let restored: Checkpoint = serde_json::from_value(value.clone()).unwrap();
        assert!(restored.approval_window.is_none() && restored.outbox.is_none());
        for key in ["approval_window", "outbox"] {
            let mut incomplete = value.clone();
            assert_eq!(
                incomplete.as_object_mut().unwrap().remove(key),
                Some(serde_json::Value::Null)
            );
            assert!(serde_json::from_value::<Checkpoint>(incomplete).is_err());
        }
    }

    fn validate_row(key: &str, bytes: &[u8]) {
        let mut row = Item::from([
            (STATE_PK_ATTR.into(), AttributeValue::S(key.into())),
            ("payload".into(), AttributeValue::B(bytes.to_vec())),
            (
                "digest".into(),
                AttributeValue::S(blake3::hash(bytes).to_hex().to_string()),
            ),
        ]);
        for name in ["revision", "fence_epoch", "updated_at_ms"] {
            row.insert(name.into(), AttributeValue::N(u64::MAX.to_string()));
        }
        contracts::table::validate_item_with_limit(&row, contracts::table::MAX_ITEM_BYTES).unwrap();
    }

    #[test]
    fn full_manifest_and_cleanup_fit_transaction_rows() {
        let mut cp = Checkpoint {
            version: 1,
            ..Default::default()
        };
        for i in 0..7000u64 {
            cp.cards.push(Record {
                hash: *blake3::hash(&i.to_be_bytes()).as_bytes(),
                bytes: 1024 + (i as usize % 256),
            });
        }
        let packed = encode(&cp).unwrap();
        assert!(packed.len() <= CHUNK);
        assert!(packed.len() <= 7000 * DESCRIPTOR + 1024);
        assert!(manifest::<Checkpoint>(&packed[..packed.len() - 1]).is_err());
        validate_row(ENGINE_STATE_KEY, &packed);
        let restored: Checkpoint = manifest(&packed).unwrap();
        assert!(restored.cards == cp.cards);
        let retired: Vec<_> = cp.records().map(|r| r.key(0)).collect();
        let packed = encode(&retired).unwrap();
        assert!(packed.len() <= CHUNK);
        validate_row(JOURNAL, &packed);
        assert_eq!(packed.len(), 7000 * DESCRIPTOR);
        assert!(manifest::<Vec<String>>(&packed[..packed.len() - 1]).is_err());
        assert_eq!(manifest::<Vec<String>>(&packed).unwrap(), retired);
        let mut too_many = retired;
        too_many.resize(CHUNK / DESCRIPTOR + 1, cp.cards[0].key(1));
        assert!(encode(&too_many).is_err());
        cp.cards.resize(CHUNK / DESCRIPTOR + 1, cp.cards[0].clone());
        assert!(encode(&cp).is_err());
    }
}
