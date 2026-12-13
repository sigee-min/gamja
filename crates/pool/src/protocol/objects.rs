use super::SYSTEM_DATASET;
use contracts::{ObjectCloning, ObjectPublication, ObjectService};
use model::*;
use std::{
    io::{Read, Write},
    sync::Arc,
};

pub struct UserObjects(pub Arc<dyn ObjectService>);
fn user(dataset: DatasetId) -> Result<()> {
    if dataset == SYSTEM_DATASET {
        Err(Error::InvalidArgument(
            "dataset is reserved for protocol state".into(),
        ))
    } else {
        Ok(())
    }
}
impl ObjectService for UserObjects {
    fn durable_cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        self.0.durable_cloning().and_then(|_| self.cloning())
    }

    fn merge_object(&self, request: contracts::branch_merge::ObjectMerge<'_>) -> Result<()> {
        user(request.dataset)?;
        self.0.merge_object(request)
    }

    contracts::delegate_object_service!(self => self.0;
        cloning_as_self,
        publication_as_self,
    );
    contracts::delegate_object_service!(
        self, dataset => guard user(dataset) => self.0;
        open_read,
        verified_frames_as_self,
        head_object,
        put_object,
        prepare_put,
        put_object_bytes,
        put_verified_buffered,
        get_range,
        delete_object,
        list_objects,
        rename_object,
    );
}
impl ObjectCloning for UserObjects {
    contracts::delegate_object_cloning!(self => self.0; domain_id, max_bytes);
    contracts::delegate_object_cloning!(
        self, dataset => guard user(dataset) => self.0, "clone receiver unavailable".into();
        clone_object,
        compose_objects,
    );
}
impl ObjectPublication for UserObjects {
    contracts::delegate_object_publication!(
        self, dataset => guard user(dataset) => self.0, "publication receiver unavailable".into();
        all,
    );
}

pub struct ScopedObjects {
    inner: Arc<dyn ObjectService>,
    prefix: String,
    tenant: bool,
    write_policy: fn(&str) -> Result<()>,
}
impl ScopedObjects {
    fn publication_request(&self, r: &PublicationRequest) -> Result<PublicationRequest> {
        self.dataset(r.dataset_id)?;
        let mut request = r.clone();
        let mut key = self.prefix.as_bytes().to_vec();
        key.extend(request.request_id.0);
        request.request_id = ChunkId::from_bytes(&key);
        request.key = self.key(&r.key)?;
        Ok(request)
    }
    pub fn new(inner: Arc<dyn ObjectService>, scope: &str) -> Result<Self> {
        if scope.is_empty()
            || scope.len() > 64
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(Error::InvalidArgument("invalid protocol scope".into()));
        }
        Ok(Self {
            inner,
            prefix: format!("{scope}/"),
            tenant: false,
            write_policy: |_| Ok(()),
        })
    }
    pub fn tenant(inner: Arc<dyn ObjectService>, scope: &str) -> Result<Self> {
        let mut value = Self::new(inner, scope)?;
        value.tenant = true;
        Ok(value)
    }
    pub(crate) fn with_write_policy(mut self, policy: fn(&str) -> Result<()>) -> Self {
        self.write_policy = policy;
        self
    }
    fn destination(&self, key: &str) -> Result<String> {
        (self.write_policy)(key)?;
        self.key(key)
    }
    fn key(&self, key: &str) -> Result<String> {
        if !is_valid_object_key_len(key.len())
            || !key
                .len()
                .checked_add(self.prefix.len())
                .is_some_and(is_valid_object_key_len)
        {
            return Err(Error::InvalidArgument("invalid protocol object key".into()));
        }
        Ok(format!("{}{key}", self.prefix))
    }
    fn descriptor(&self, mut object: ObjectInfo) -> Result<ObjectInfo> {
        if !object.key.starts_with(&self.prefix) {
            return Err(Error::Corruption("protocol object escaped its role".into()));
        }
        object.key.drain(..self.prefix.len());
        Ok(object)
    }
    fn scoped_source(&self, source: &ObjectInfo, metadata: &[u8]) -> Result<ObjectInfo> {
        self.dataset(source.dataset_id)?;
        Ok(ObjectInfo {
            dataset_id: source.dataset_id,
            key: self.key(&source.key)?,
            generation: source.generation,
            size: source.size,
            version: source.version,
            content_hash: source.content_hash,
            reference: source.reference.clone(),
            application_metadata: metadata.to_vec(),
            modified_unix_seconds: source.modified_unix_seconds,
            mutation: source.mutation,
        })
    }
    /// Validate the full identity of a descriptor returned for `scoped_key` before exposing it.
    fn published(&self, d: DatasetId, scoped_key: &str, object: ObjectInfo) -> Result<ObjectInfo> {
        if object.dataset_id != d || object.key != scoped_key {
            return Err(Error::Corruption(
                "protocol PUT returned another object".into(),
            ));
        }
        self.descriptor(object)
    }
    fn dataset(&self, d: DatasetId) -> Result<()> {
        if (self.tenant && d == SYSTEM_DATASET) || (!self.tenant && d != SYSTEM_DATASET) {
            return Err(Error::NotFound);
        }
        Ok(())
    }
}
impl ObjectService for ScopedObjects {
    fn durable_cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
        self.inner.durable_cloning().and_then(|_| self.cloning())
    }

    contracts::delegate_object_service!(self => self.inner;
        cloning_as_self,
        publication_as_self,
    );

    fn open_read(&self, d: DatasetId, k: &str) -> Option<Result<contracts::shard::ReadReply>> {
        if let Err(error) = self.dataset(d) {
            return Some(Err(error));
        }
        let key = match self.key(k) {
            Ok(key) => key,
            Err(error) => return Some(Err(error)),
        };
        self.inner.open_read(d, &key).map(|result| {
            result.and_then(|mut reply| {
                if !reply.object.key.starts_with(&self.prefix) {
                    return Err(Error::Corruption("protocol object escaped its role".into()));
                }
                // Keep the charged key allocation and metadata ownership; strip only our ASCII prefix.
                reply.object.key.drain(..self.prefix.len());
                Ok(reply)
            })
        })
    }
    fn verified_frames(
        &self,
        object: &ObjectInfo,
    ) -> Option<&dyn contracts::frames::VerifiedFrameSource> {
        self.dataset(object.dataset_id).ok()?;
        let mut translated = object.clone();
        translated.key = self.key(&object.key).ok()?;
        self.inner
            .verified_frames(&translated)
            .map(|_| self as &dyn contracts::frames::VerifiedFrameSource)
    }
    fn head_object(&self, d: DatasetId, k: &str) -> Result<ObjectInfo> {
        self.dataset(d)?;
        self.descriptor(self.inner.head_object(d, &self.key(k)?)?)
    }
    fn put_object(
        &self,
        d: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        self.dataset(d)?;
        let key = self.destination(k)?;
        self.inner
            .put_object(d, &key, r, c, m)?
            .map_info(|info| self.published(d, &key, info))
    }
    fn prepare_put(
        self: Arc<Self>,
        d: DatasetId,
        k: &str,
        bytes: usize,
    ) -> Result<Option<contracts::puts::PutPreparation>> {
        self.dataset(d)?;
        let scoped_key = self.destination(k)?;
        match Arc::clone(&self.inner).prepare_put(d, &scoped_key, bytes)? {
            Some(contracts::puts::PutPreparation::Buffered(plan)) => {
                Ok(Some(contracts::puts::PutPreparation::Buffered(
                    plan.viewed(self, d, &scoped_key, k.to_owned(), bytes)?,
                )))
            }
            Some(contracts::puts::PutPreparation::Ingest(body)) => Ok(Some(
                contracts::puts::PutPreparation::Ingest(Box::new(ScopedPreparingPut {
                    scope: self,
                    dataset: d,
                    key: scoped_key,
                    body,
                })),
            )),
            None => Ok(None),
        }
    }
    fn put_object_bytes(
        &self,
        d: DatasetId,
        k: &str,
        input: &[u8],
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        self.dataset(d)?;
        let key = self.destination(k)?;
        self.inner
            .put_object_bytes(d, &key, input, c, m)?
            .map_info(|info| self.published(d, &key, info))
    }
    fn put_verified_buffered(
        &self,
        d: DatasetId,
        k: &str,
        input: contracts::puts::VerifiedBufferedPut,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<model::PutOutcome> {
        self.dataset(d)?;
        let key = self.destination(k)?;
        self.inner
            .put_verified_buffered(d, &key, input, c, m)?
            .map_info(|info| self.published(d, &key, info))
    }
    fn get_range(&self, o: &ObjectInfo, p: u64, n: u64, w: &mut dyn Write) -> Result<()> {
        let object = self.scoped_source(o, &o.application_metadata)?;
        self.inner.get_range(&object, p, n, w)
    }
    fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> Result<()> {
        self.dataset(d)?;
        self.inner.delete_object(d, &self.key(k)?, c)
    }
    fn list_objects(&self, d: DatasetId, p: &str, a: Option<&str>, n: usize) -> Result<ObjectPage> {
        self.dataset(d)?;
        if !p
            .len()
            .checked_add(self.prefix.len())
            .is_some_and(is_valid_object_key_len)
        {
            return Err(Error::InvalidArgument("invalid protocol prefix".into()));
        }
        let prefix = format!("{}{p}", self.prefix);
        let after = a.map(|a| self.key(a)).transpose()?;
        let page = self.inner.list_objects(d, &prefix, after.as_deref(), n)?;
        let objects = page
            .objects
            .into_iter()
            .map(|o| self.descriptor(o))
            .collect::<Result<_>>()?;
        let next_cursor = page
            .next_cursor
            .map(|cursor| {
                cursor
                    .strip_prefix(&self.prefix)
                    .map(str::to_owned)
                    .ok_or_else(|| Error::Corruption("protocol cursor escaped its role".into()))
            })
            .transpose()?;
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
    fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> Result<()> {
        self.dataset(d)?;
        self.inner
            .rename_object(d, &self.key(s)?, &self.destination(t)?)
    }
}
impl ObjectCloning for ScopedObjects {
    contracts::delegate_object_cloning!(self => self.inner; domain_id, max_bytes);

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        // Native clone compares the entire source descriptor against the current object.
        let source = self.scoped_source(source, &source.application_metadata)?;
        let object = self
            .inner
            .cloning()
            .ok_or(Error::InvalidArgument("clone receiver unavailable".into()))?
            .clone_object(
                domain,
                &source,
                &self.destination(target)?,
                condition,
                metadata,
            )?;
        self.descriptor(object)
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let first = sources.first().ok_or_else(|| {
            Error::InvalidArgument("native compose requires at least one source".into())
        })?;
        self.dataset(first.dataset_id)?;
        let mut scoped_sources = Vec::with_capacity(sources.len());
        for source in sources {
            // Native compose uses immutable receipts, not namespace descriptor metadata.
            // Keep the scoped key validation and routing/identity fields; target metadata
            // is supplied separately.
            scoped_sources.push(self.scoped_source(source, &[])?);
        }
        let object = self
            .inner
            .cloning()
            .ok_or(Error::InvalidArgument("clone receiver unavailable".into()))?
            .compose_objects(
                domain,
                &scoped_sources,
                &self.destination(target)?,
                condition,
                metadata,
            )?;
        self.descriptor(object)
    }
}
impl ObjectPublication for ScopedObjects {
    fn lookup_publication(&self, r: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let request = self.publication_request(r)?;
        self.inner
            .publication()
            .ok_or(Error::InvalidArgument(
                "publication receiver unavailable".into(),
            ))?
            .lookup_publication(&request)?
            .map(|o| self.descriptor(o))
            .transpose()
    }
    fn put_object_once(
        &self,
        r: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        (self.write_policy)(&r.key)?;
        let request = self.publication_request(r)?;
        self.inner
            .publication()
            .ok_or(Error::InvalidArgument(
                "publication receiver unavailable".into(),
            ))?
            .put_object_once(&request, input)?
            .map_info(|info| self.descriptor(info))
    }
    fn put_composed_once(
        &self,
        r: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        (self.write_policy)(&r.key)?;
        let request = self.publication_request(r)?;
        for source in sources {
            if source.dataset_id != r.dataset_id {
                return Err(Error::InvalidArgument(
                    "composed publication sources must match request dataset".into(),
                ));
            }
        }
        self.descriptor(
            self.inner
                .publication()
                .ok_or(Error::InvalidArgument(
                    "publication receiver unavailable".into(),
                ))?
                .put_composed_once(&request, domain, sources)?,
        )
    }
}

impl contracts::frames::VerifiedFrameSource for UserObjects {
    contracts::delegate_verified_frame_source!(
        self, dataset => guard user(dataset) => self.0, "verified receiver unavailable".into()
    );
}
impl contracts::frames::VerifiedFrameSource for ScopedObjects {
    fn get_range_frames(
        &self,
        o: &ObjectInfo,
        p: u64,
        n: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        let object = self.scoped_source(o, &o.application_metadata)?;
        self.inner
            .verified_frames(&object)
            .ok_or(Error::InvalidArgument(
                "verified receiver unavailable".into(),
            ))?
            .get_range_frames(&object, p, n, sink)
    }
}

/// The buffered publisher has already proven the exact scoped identity; strip only the prefix.
impl contracts::puts::BufferedPutView for ScopedObjects {
    fn descriptor(&self, object: ObjectInfo) -> Result<ObjectInfo> {
        self.descriptor(object)
    }
}

struct ScopedPreparingPut {
    scope: Arc<ScopedObjects>,
    dataset: DatasetId,
    key: String,
    body: Box<dyn contracts::puts::PreparingPut>,
}

impl contracts::puts::PreparingPut for ScopedPreparingPut {
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> contracts::puts::PutFuture<'a, ()> {
        self.body.ingest(bytes, control)
    }

    fn publish<'a>(
        self: Box<Self>,
        put: contracts::puts::VerifiedPut,
        worker: &'a dyn contracts::puts::PutWorker,
    ) -> contracts::puts::PutFuture<'a, model::PutOutcome> {
        let Self {
            scope,
            dataset,
            key,
            body,
        } = *self;
        Box::pin(async move {
            let object = body.publish(put, worker).await?;
            object.map_info(|info| scope.published(dataset, &key, info))
        })
    }
}
