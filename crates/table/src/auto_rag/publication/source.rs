//! Source ordering is independent of policy and physical table generations.
//! Reserve the source with the publication intent. Until resolution, no other
//! target can advance this object. The target CAS fences delayed writers.
use super::*;
use contracts::auto_rag::{AutoRagEventKind, AutoRagObjectEvent};
use model::{DatasetId, ObjectInfo, ObjectVersion};

pub trait SourceAuthority: Send + Sync {
    fn dataset(&self, bucket: &str) -> Result<DatasetId>;
    fn head(&self, dataset: DatasetId, key: &str) -> Result<Option<ObjectInfo>>;
    fn read(&self, info: &ObjectInfo) -> Result<(Vec<u8>, String, Option<String>)>;
}

#[derive(Clone, Debug, PartialEq)]
pub(in crate::auto_rag) struct Stamp {
    dataset: DatasetId,
    revision: u64,
    version: Option<ObjectVersion>,
}

fn state(object: &[u8; 32]) -> Vec<u8> {
    [AUTO_RAG_PUBLICATION_PREFIX, b"source/", object].concat()
}
pub(in crate::auto_rag) fn reservation(object: &[u8; 32]) -> Vec<u8> {
    [AUTO_RAG_PUBLICATION_PREFIX, b"reading/", object].concat()
}

pub(in crate::auto_rag) const SOURCE_CHANGED: &str = "Auto-RAG source changed";

impl Stamp {
    pub(super) fn encode(&self) -> [u8; 49] {
        let mut out = [0; 49];
        out[..8].copy_from_slice(&self.dataset.0.to_be_bytes());
        out[8..16].copy_from_slice(&self.revision.to_be_bytes());
        if let Some(version) = self.version {
            out[16] = 1;
            out[17..].copy_from_slice(&version.0);
        }
        out
    }

    pub(super) fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = model::binary::ByteCursor::new(bytes);
        let dataset = DatasetId(r.read_u64_be()?);
        let revision = r.read_u64_be()?;
        let tag = r.read_u8()?;
        let bytes = r.read_bytes()?;
        r.finish()?;
        let version = match tag {
            0 if bytes == [0; 32] => None,
            1 => Some(ObjectVersion(bytes)),
            _ => return Err(Error::corruption("invalid Auto-RAG source version")),
        };
        Ok(Self {
            dataset,
            revision,
            version,
        })
    }

    fn head(
        &self,
        source: &dyn SourceAuthority,
        bucket: &str,
        key: &str,
    ) -> Result<Option<ObjectInfo>> {
        if self.dataset.0 == 0 || source.dataset(bucket)? != self.dataset {
            return Err(Error::conflict("Auto-RAG bucket binding changed"));
        }
        let info = source.head(self.dataset, key)?;
        if source.dataset(bucket)? != self.dataset
            || info
                .as_ref()
                .is_some_and(|obj| obj.dataset_id != self.dataset || obj.key != key)
        {
            return Err(Error::conflict("Auto-RAG source identity mismatch"));
        }
        Ok(info)
    }

    pub(super) fn verify(
        &self,
        source: &dyn SourceAuthority,
        bucket: &str,
        key: &str,
    ) -> Result<()> {
        if self.head(source, bucket, key)?.map(|o| o.version) != self.version {
            return Err(Error::conflict(SOURCE_CHANGED));
        }
        Ok(())
    }
}

impl AutoRagWorker {
    pub fn with_source(mut self, source: Arc<dyn SourceAuthority>) -> Self {
        self.source = Some(source);
        self
    }

    pub fn with_dataset(mut self, dataset: Option<DatasetId>) -> Self {
        self.dataset = dataset;
        self
    }

    pub fn bind_bucket(mut self, bucket: &str) -> Result<Self> {
        if let Some(source) = &self.source {
            self.dataset = Some(source.dataset(bucket)?);
        }
        Ok(self)
    }

    pub fn has_source(&self) -> bool {
        self.source.is_some()
    }

    fn prior_source(&self, event: &AutoRagObjectEvent) -> Result<Option<Stamp>> {
        self.engine.bridge.read_fence(TableId(0), None)?;
        self.engine.store().snapshot()?.get_with(
            &state(&object_id(&event.bucket, &event.object_key)),
            Stamp::decode,
        )
    }

    pub(in crate::auto_rag) fn source_revision(&self, event: &AutoRagObjectEvent) -> Result<u64> {
        Ok(self.prior_source(event)?.map_or(0, |s| s.revision))
    }

    pub(in crate::auto_rag) fn hydrate(
        &self,
        event: &AutoRagObjectEvent,
        max: u64,
        seen: &mut Observation,
    ) -> Result<Option<AutoRagObjectEvent>> {
        let Some(source) = &self.source else {
            return Ok(None);
        };
        let prior = self.prior_source(event)?;
        let dataset = self
            .dataset
            .ok_or_else(|| Error::conflict("unbound Auto-RAG source"))?;
        if prior.as_ref().is_some_and(|s| s.dataset != dataset) {
            return Err(Error::conflict("Auto-RAG bucket rebound"));
        }
        let revision = prior
            .map_or(0, |s| s.revision)
            .checked_add(1)
            .ok_or_else(|| Error::corruption("source revision exhausted"))?;
        let mut stamp = Stamp {
            dataset,
            revision,
            version: None,
        };
        let mut current = AutoRagObjectEvent {
            event_id: event.event_id.clone(),
            bucket: event.bucket.clone(),
            object_key: event.object_key.clone(),
            timestamp_ms: event.timestamp_ms,
            kind: AutoRagEventKind::Delete,
            payload: None,
            source_chunks: None,
            etag: None,
            content_type: None,
        };
        if let Some(info) = stamp.head(source.as_ref(), &event.bucket, &event.object_key)? {
            if info.size > max {
                return Err(Error::InvalidArgument(
                    "Auto-RAG object exceeds policy byte limit".into(),
                ));
            }
            let (bytes, etag, content_type) = source.read(&info)?;
            if bytes.len() as u64 != info.size {
                return Err(Error::conflict("Auto-RAG incomplete object read"));
            }
            stamp.version = Some(info.version);
            current.kind = AutoRagEventKind::Put;
            current.payload = Some(bytes);
            current.etag = Some(etag);
            current.content_type = content_type;
        }
        seen.source = Some((stamp, source.clone()));
        Ok(Some(current))
    }
}

impl Intent {
    pub(super) fn reserve_source(&self, tx: &mut TableWriteTx) -> Result<()> {
        let key = state(&self.object());
        let busy = reservation(&self.object());
        let Some(stamp) = &self.source else {
            if tx.contains_key(&key)? || tx.contains_key(&busy)? {
                return Err(Error::conflict("Auto-RAG source authority required"));
            }
            return Ok(());
        };
        let prior = tx.with_value(&key, Stamp::decode)?;
        if prior.map_or(0, |s| s.revision).checked_add(1) != Some(stamp.revision)
            || tx.contains_key(&busy)?
        {
            return Err(Error::conflict("Auto-RAG source revision changed"));
        }
        tx.guard_key(&key, None)?;
        tx.guard_key(&busy, None)?;
        tx.put_auto_rag_kv(&busy, self.next.0.to_vec())
    }

    pub(super) fn release_source(&self, tx: &mut TableWriteTx) -> Result<()> {
        if self.source.is_some() {
            let busy = reservation(&self.object());
            if !tx.value_equals(&busy, &self.next.0)? {
                return Err(Error::conflict("Auto-RAG source reservation changed"));
            }
            tx.guard_key(&busy, None)?;
            tx.delete_auto_rag_kv(&busy)?;
        }
        Ok(())
    }

    pub(super) fn apply_source(&self, tx: &mut TableWriteTx) -> Result<()> {
        if let Some(stamp) = &self.source {
            tx.put_auto_rag_kv(&state(&self.object()), stamp.encode().to_vec())?;
        }
        Ok(())
    }
}

impl AutoRagWorker {
    // After target commit the metadata must describe the actual chunks even
    // when HEAD moved. Keep replay/repair work, or persist a fresh trigger
    // before releasing a normal intent. Recovery uses the same decision.
    pub(in crate::auto_rag) fn finish_publication(&self, intent: &Intent) -> Result<bool> {
        let Some(stamp) = &intent.source else {
            // A legacy intent can finish its metadata, but cannot prove
            // convergence to a catalog source it never observed.
            let ack = !self.has_source() || intent.completion == Completion::Normal;
            intent.finish_checked(&self.engine, ack)?;
            return Ok(ack);
        };
        let source = self
            .source
            .as_deref()
            .ok_or_else(|| Error::conflict("Auto-RAG authority unavailable"))?;
        let check = stamp.verify(source, &intent.bucket, &intent.key);
        if let Err(error) = &check
            && intent.completion == Completion::Normal
        {
            let policy = self.get_policy(&intent.policy)?.ok_or(Error::NotFound)?;
            let trigger = AutoRagObjectEvent {
                event_id: model::hex::encode(&intent.next.0),
                kind: if stamp.version.is_some() {
                    AutoRagEventKind::Put
                } else {
                    AutoRagEventKind::Delete
                },
                bucket: intent.bucket.clone(),
                object_key: intent.key.clone(),
                timestamp_ms: intent.timestamp,
                payload: None,
                source_chunks: None,
                etag: None,
                content_type: None,
            };
            self.clone()
                .with_dataset(Some(stamp.dataset))
                .record_policy_error_locked(&policy, &trigger, error)?;
        }
        intent.finish_checked(&self.engine, check.is_ok())?;
        Ok(check.is_ok())
    }
}
