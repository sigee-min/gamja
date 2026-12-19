//! Thread-safe in-memory [`ObjectService`] and [`ObjectPublication`] fake for tests.
#![allow(clippy::disallowed_types)]

use contracts::{ObjectCloning, ObjectPublication, ObjectService};
use model::{
    ChunkId, DatasetId, Error, FileReference, ObjectCondition, ObjectInfo, ObjectPage,
    PublicationRequest, Result,
};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{Mutex, MutexGuard},
};

const DEFAULT_MTIME_UNIX_SECS: u64 = 1_700_000_000;

#[derive(Clone)]
struct StoredObject {
    info: ObjectInfo,
    data: Vec<u8>,
}

#[derive(Default)]
struct State {
    main: BTreeMap<(u64, String), StoredObject>,
    publications: BTreeMap<(u64, [u8; 32]), (ChunkId, ObjectInfo)>,
    next_generation: u64,
}

/// In-memory [`ObjectService`] + [`ObjectPublication`] fake suitable for gateway, console,
/// registry, and unit tests.
pub struct MemObjects {
    state: Mutex<State>,
    export_id: [u8; 16],
    strict_delete: bool,
    cloning: bool,
}

impl Default for MemObjects {
    fn default() -> Self {
        Self::new()
    }
}

impl MemObjects {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State::default()),
            export_id: [1; 16],
            strict_delete: false,
            cloning: false,
        }
    }

    pub fn with_export_id(mut self, export_id: [u8; 16]) -> Self {
        self.export_id = export_id;
        self
    }

    /// Return [`Error::NotFound`] when deleting a key that does not exist under [`ObjectCondition::Any`].
    pub fn with_strict_delete(mut self, strict: bool) -> Self {
        self.strict_delete = strict;
        self
    }

    /// Expose [`ObjectCloning`] (`clone_object` and `compose_objects`) bound to `export_id`.
    pub fn with_cloning(mut self, enabled: bool) -> Self {
        self.cloning = enabled;
        self
    }

    /// Convenience helper to seed or overwrite an object directly from a byte slice.
    pub fn put_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        data: impl AsRef<[u8]>,
    ) -> Result<ObjectInfo> {
        self.put_object_bytes(dataset, key, data.as_ref(), ObjectCondition::Any, &[])
            .map(model::PutOutcome::into_info)
    }

    /// Convenience helper to read raw payload bytes of a stored object.
    pub fn get_bytes(&self, dataset: DatasetId, key: &str) -> Option<Vec<u8>> {
        self.lock()
            .main
            .get(&(dataset.0, key.to_owned()))
            .map(|entry| entry.data.clone())
    }

    /// Number of live objects stored.
    pub fn len(&self) -> usize {
        self.lock().main.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().main.is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn check_condition(current: Option<&ObjectInfo>, condition: ObjectCondition) -> Result<()> {
        match condition {
            ObjectCondition::Any => Ok(()),
            ObjectCondition::Missing => {
                if current.is_some() {
                    Err(Error::Conflict("object already exists".into()))
                } else {
                    Ok(())
                }
            }
            ObjectCondition::Version(expected) => match current {
                Some(info) if info.version == expected => Ok(()),
                Some(_) => Err(Error::Conflict("object version changed".into())),
                None => Err(Error::NotFound),
            },
        }
    }

    fn build_info(
        &self,
        state: &mut State,
        dataset: DatasetId,
        key: String,
        bytes: &[u8],
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        state.next_generation = state.next_generation.saturating_add(1);
        let generation = state.next_generation;
        let file_ref = FileReference {
            export_id: self.export_id,
            inode: generation,
            generation,
            change: generation,
        };
        ObjectInfo::from_file(
            dataset,
            key,
            file_ref,
            bytes.len() as u64,
            Some(ChunkId::from_bytes(bytes)),
            application_metadata.to_vec(),
            Some(DEFAULT_MTIME_UNIX_SECS),
        )
    }
}

fn paginate_objects(iter: impl Iterator<Item = ObjectInfo>, limit: usize) -> ObjectPage {
    let mut objects: Vec<ObjectInfo> = iter.take(limit.saturating_add(1)).collect();
    let next_cursor = if objects.len() > limit {
        objects.truncate(limit);
        objects.last().map(|o| o.key.clone())
    } else {
        None
    };
    ObjectPage {
        objects,
        next_cursor,
    }
}

impl ObjectService for MemObjects {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.cloning.then_some(self as &dyn ObjectCloning)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let state = self.lock();
        state
            .main
            .get(&(dataset.0, key.to_owned()))
            .map(|stored| stored.info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        self.put_object_bytes(dataset, key, &buf, condition, application_metadata)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut state = self.lock();
        let current = state
            .main
            .get(&(dataset.0, key.to_owned()))
            .map(|s| s.info.clone());
        Self::check_condition(current.as_ref(), condition)?;
        let info = self.build_info(
            &mut state,
            dataset,
            key.to_owned(),
            input,
            application_metadata,
        )?;
        let stored = StoredObject {
            info: info.clone(),
            data: input.to_vec(),
        };
        state.main.insert((dataset.0, key.to_owned()), stored);
        Ok(model::PutOutcome::Committed {
            info,
            stored_bytes: input.len() as u64,
        })
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let state = self.lock();
        let stored = state
            .main
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("read range overflow".into()))?;
        let start = usize::try_from(offset)
            .map_err(|_| Error::InvalidArgument("read offset out of bounds".into()))?;
        let end = usize::try_from(end)
            .map_err(|_| Error::InvalidArgument("read length out of bounds".into()))?;
        if end > stored.data.len() {
            return Err(Error::InvalidArgument("read exceeds object size".into()));
        }
        output.write_all(&stored.data[start..end])?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut state = self.lock();
        let current = state
            .main
            .get(&(dataset.0, key.to_owned()))
            .map(|s| s.info.clone());
        match condition {
            ObjectCondition::Any => {
                if current.is_none() && self.strict_delete {
                    return Err(Error::NotFound);
                }
            }
            ObjectCondition::Missing => {
                if current.is_some() {
                    return Err(Error::Conflict("object already exists".into()));
                }
                return Ok(());
            }
            ObjectCondition::Version(expected) => match current.as_ref() {
                Some(info) if info.version == expected => {}
                Some(_) => return Err(Error::Conflict("object version changed".into())),
                None => return Err(Error::NotFound),
            },
        }
        state.main.remove(&(dataset.0, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let state = self.lock();
        let iter = state
            .main
            .iter()
            .filter(|((ds, key), _)| {
                *ds == dataset.0
                    && key.starts_with(prefix)
                    && after.is_none_or(|a| key.as_str() > a)
            })
            .map(|(_, stored)| stored.info.clone());
        Ok(paginate_objects(iter, limit))
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut state = self.lock();
        let mut stored = state
            .main
            .remove(&(dataset.0, source.to_owned()))
            .ok_or(Error::NotFound)?;
        stored.info.key = destination.to_owned();
        state
            .main
            .insert((dataset.0, destination.to_owned()), stored);
        Ok(())
    }
}

impl ObjectCloning for MemObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.export_id
    }

    fn max_bytes(&self) -> u64 {
        u64::MAX
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if domain != self.export_id {
            return Err(Error::InvalidArgument("unknown cloning domain".into()));
        }
        let data = self
            .get_bytes(source.dataset_id, &source.key)
            .ok_or(Error::NotFound)?;
        self.put_object_bytes(source.dataset_id, target, &data, condition, metadata)
            .map(model::PutOutcome::into_info)
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        if domain != self.export_id {
            return Err(Error::InvalidArgument("unknown cloning domain".into()));
        }
        let first = sources
            .first()
            .ok_or_else(|| Error::InvalidArgument("compose requires at least one source".into()))?;
        let mut combined = Vec::new();
        {
            let state = self.lock();
            for source in sources {
                if source.dataset_id != first.dataset_id {
                    return Err(Error::InvalidArgument(
                        "compose sources must share one dataset".into(),
                    ));
                }
                let stored = state
                    .main
                    .get(&(source.dataset_id.0, source.key.clone()))
                    .ok_or(Error::NotFound)?;
                combined.extend_from_slice(&stored.data);
            }
        }
        self.put_object_bytes(first.dataset_id, target, &combined, condition, metadata)
            .map(model::PutOutcome::into_info)
    }
}

impl ObjectPublication for MemObjects {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let state = self.lock();
        let Some((sig, info)) = state
            .publications
            .get(&(request.dataset_id.0, request.request_id.0))
        else {
            return Ok(None);
        };
        if *sig != request.signature {
            return Err(Error::Conflict("publication signature mismatch".into()));
        }
        Ok(Some(info.clone()))
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        if let Some(existing) = self.lookup_publication(request)? {
            return Ok(model::PutOutcome::Replayed { info: existing });
        }
        let info = self.put_object(
            request.dataset_id,
            &request.key,
            input,
            request.condition,
            &request.application_metadata,
        )?;
        self.lock().publications.insert(
            (request.dataset_id.0, request.request_id.0),
            (request.signature, info.info().clone()),
        );
        Ok(info)
    }
}
