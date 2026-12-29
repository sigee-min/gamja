//! [`ObjectService`] decorator translating per-request [`BranchSelector`] scopes into
//! `\x1ebr\x1e` branch key envelopes with zero hot-path overhead on `main/latest`.

use contracts::{
    ObjectPublication, ObjectService,
    branch::{BRANCH_ENVELOPE_PREFIX, BranchSelector},
    puts::{PutPreparation, VerifiedBufferedPut},
    shard::ReadReply,
};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    sync::Arc,
};

fn active_selector() -> Option<Arc<BranchSelector>> {
    s3::current_request_scope::<BranchSelector>().filter(|sel| !sel.is_main_latest())
}

fn reject_if_as_of(selector: &BranchSelector) -> Result<()> {
    if selector.as_of_ms.is_some() {
        return Err(Error::InvalidArgument(
            "cannot mutate historical x-gamja-as-of branch view".into(),
        ));
    }
    Ok(())
}

/// Transparent [`ObjectService`] decorator routing active branch scopes through `\x1ebr\x1e`
/// key envelopes while leaving `main/latest` requests on a zero-allocation fast path.
pub(crate) struct BranchingObjectService {
    inner: Arc<dyn ObjectService>,
}

impl BranchingObjectService {
    pub(crate) fn new(inner: Arc<dyn ObjectService>) -> Self {
        Self { inner }
    }

    fn put_with_branch(
        &self,
        key: &str,
        run: impl FnOnce(&str) -> Result<model::PutOutcome>,
    ) -> Result<model::PutOutcome> {
        let Some(sel) = active_selector() else {
            return run(key);
        };
        reject_if_as_of(&sel)?;
        let env_key = sel.encode_envelope(key)?;
        run(&env_key)?.map_info(|mut info| {
            info.key = key.to_owned();
            Ok(info)
        })
    }
}

impl ObjectService for BranchingObjectService {
    contracts::delegate_object_service!(
        self => when active_selector().is_none() => self.inner;
        shard,
        cloning,
        verified_frames,
    );
    contracts::delegate_object_service!(self => self.inner; publication_as_self);

    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<Result<ReadReply>> {
        let Some(sel) = active_selector() else {
            return self.inner.open_read(dataset, key);
        };
        let env_key = match sel.encode_envelope(key) {
            Ok(k) => k,
            Err(err) => return Some(Err(err)),
        };
        self.inner.open_read(dataset, &env_key).map(|res| {
            res.map(|mut reply| {
                reply.object.key = key.to_owned();
                reply
            })
        })
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let Some(sel) = active_selector() else {
            return self.inner.head_object(dataset, key);
        };
        let env_key = sel.encode_envelope(key)?;
        let mut info = self.inner.head_object(dataset, &env_key)?;
        info.key = key.to_owned();
        Ok(info)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_with_branch(key, |k| {
            self.inner
                .put_object(dataset, k, input, condition, metadata)
        })
    }

    fn prepare_put(
        self: Arc<Self>,
        dataset: DatasetId,
        key: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        let Some(sel) = active_selector() else {
            return Arc::clone(&self.inner).prepare_put(dataset, key, bytes);
        };
        reject_if_as_of(&sel)?;
        let _ = sel.encode_envelope(key)?;
        Ok(None)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_with_branch(key, |k| {
            self.inner
                .put_object_bytes(dataset, k, input, condition, metadata)
        })
    }

    fn put_verified_buffered(
        &self,
        dataset: DatasetId,
        key: &str,
        input: VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.put_with_branch(key, |k| {
            self.inner
                .put_verified_buffered(dataset, k, input, condition, metadata)
        })
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let Some(sel) = active_selector() else {
            return self.inner.get_range(object, offset, length, output);
        };
        if object.key.starts_with(BRANCH_ENVELOPE_PREFIX) {
            return self.inner.get_range(object, offset, length, output);
        }
        let mut encoded = object.clone();
        encoded.key = sel.encode_envelope(&object.key)?;
        self.inner.get_range(&encoded, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let Some(sel) = active_selector() else {
            return self.inner.delete_object(dataset, key, condition);
        };
        reject_if_as_of(&sel)?;
        let env_key = sel.encode_envelope(key)?;
        self.inner.delete_object(dataset, &env_key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let Some(sel) = active_selector() else {
            return self.inner.list_objects(dataset, prefix, after, limit);
        };
        let env_prefix = sel.encode_envelope(prefix)?;
        let env_after = after
            .map(|cursor| sel.encode_envelope(cursor))
            .transpose()?;
        let mut page =
            self.inner
                .list_objects(dataset, &env_prefix, env_after.as_deref(), limit)?;
        for obj in &mut page.objects {
            obj.key = sel.strip_envelope_prefix(&obj.key).to_owned();
        }
        if let Some(cursor) = page.next_cursor.as_mut() {
            *cursor = sel.strip_envelope_prefix(cursor).to_owned();
        }
        Ok(page)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let Some(sel) = active_selector() else {
            return self.inner.rename_object(dataset, source, destination);
        };
        reject_if_as_of(&sel)?;
        let env_src = sel.encode_envelope(source)?;
        let env_dst = sel.encode_envelope(destination)?;
        self.inner.rename_object(dataset, &env_src, &env_dst)
    }
}

impl ObjectPublication for BranchingObjectService {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let pub_svc = self.inner.publication().ok_or(Error::InvalidArgument(
            "publication service unavailable".into(),
        ))?;
        let Some(sel) = active_selector() else {
            return pub_svc.lookup_publication(request);
        };
        let mut encoded = request.clone();
        encoded.key = sel.encode_envelope(&request.key)?;
        let mut found = pub_svc.lookup_publication(&encoded)?;
        if let Some(info) = found.as_mut() {
            info.key = request.key.clone();
        }
        Ok(found)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        let pub_svc = self.inner.publication().ok_or(Error::InvalidArgument(
            "publication service unavailable".into(),
        ))?;
        let Some(sel) = active_selector() else {
            return pub_svc.put_object_once(request, input);
        };
        reject_if_as_of(&sel)?;
        let mut encoded = request.clone();
        encoded.key = sel.encode_envelope(&request.key)?;
        pub_svc
            .put_object_once(&encoded, input)?
            .map_info(|mut info| {
                info.key = request.key.clone();
                Ok(info)
            })
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        let pub_svc = self.inner.publication().ok_or(Error::InvalidArgument(
            "publication service unavailable".into(),
        ))?;
        let Some(sel) = active_selector() else {
            return pub_svc.put_composed_once(request, domain, sources);
        };
        reject_if_as_of(&sel)?;
        let mut encoded = request.clone();
        encoded.key = sel.encode_envelope(&request.key)?;
        let mut info = pub_svc.put_composed_once(&encoded, domain, sources)?;
        info.key = request.key.clone();
        Ok(info)
    }
}
