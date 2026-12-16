//! Thread-safe in-memory [`ObjectService`] and [`ObjectPublication`] fake for tests.
#![allow(clippy::disallowed_types)]

use crate::{ObjectCloning, ObjectPublication, ObjectService, branch::BRANCH_ENVELOPE_PREFIX};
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

#[derive(Clone)]
enum BranchEntry {
    Live(Box<StoredObject>),
    Deleted,
}

#[derive(Default)]
struct State {
    main: BTreeMap<(u64, String), StoredObject>,
    branch: BTreeMap<(u64, String, String), BranchEntry>,
    publications: BTreeMap<(u64, [u8; 32]), (ChunkId, ObjectInfo)>,
    next_generation: u64,
}

/// In-memory [`ObjectService`] + [`ObjectPublication`] fake suitable for gateway, console,
/// registry, and unit tests.
///
/// By default keys are stored verbatim (`branch_envelopes = false`) and deleting a missing key
/// under [`ObjectCondition::Any`] succeeds idempotently (`strict_delete = false`), matching
/// production `FileObjects` semantics. Enable `.with_branch_envelopes(true)` for `\x1ebr\x1e`
/// branch-overlay isolation with `main` read fallback, or `.with_strict_delete(true)` when tests
/// expect [`Error::NotFound`] on missing deletes.
pub struct MemObjects {
    state: Mutex<State>,
    export_id: [u8; 16],
    modified_unix_seconds: Option<u64>,
    branch_envelopes: bool,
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
            modified_unix_seconds: Some(DEFAULT_MTIME_UNIX_SECS),
            branch_envelopes: false,
            strict_delete: false,
            cloning: false,
        }
    }

    pub fn with_export_id(mut self, export_id: [u8; 16]) -> Self {
        self.export_id = export_id;
        self
    }

    pub fn with_modified_unix_seconds(mut self, ts: Option<u64>) -> Self {
        self.modified_unix_seconds = ts;
        self
    }

    /// Enable `\x1ebr\x1e<branch>\x1e<as_of>\x1e<key>` overlay isolation with `main` fallback.
    pub fn with_branch_envelopes(mut self, enabled: bool) -> Self {
        self.branch_envelopes = enabled;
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

    /// Seed or overwrite an object with an explicit `modified_unix_seconds` timestamp.
    pub fn put_bytes_with_mtime(
        &self,
        dataset: DatasetId,
        key: &str,
        data: impl AsRef<[u8]>,
        modified_unix_seconds: Option<u64>,
    ) -> Result<ObjectInfo> {
        let mut info = self.put_bytes(dataset, key, data)?;
        info.modified_unix_seconds = modified_unix_seconds;
        let mut state = self.lock();
        if let Some((scope, inner)) = self.parse_envelope(key) {
            if let Some(BranchEntry::Live(stored)) =
                state.branch.get_mut(&(dataset.0, scope, inner.to_owned()))
            {
                stored.info.modified_unix_seconds = modified_unix_seconds;
            }
        } else {
            let main_key = self.normalize_main_key(key).to_owned();
            if let Some(stored) = state.main.get_mut(&(dataset.0, main_key)) {
                stored.info.modified_unix_seconds = modified_unix_seconds;
            }
        }
        Ok(info)
    }

    /// Convenience helper to read raw payload bytes of a stored object.
    pub fn get_bytes(&self, dataset: DatasetId, key: &str) -> Option<Vec<u8>> {
        let state = self.lock();
        self.resolve_stored(&state, dataset, key)
            .map(|entry| entry.data.clone())
    }

    /// Number of live objects stored in the primary (`main`) namespace.
    pub fn len(&self) -> usize {
        self.lock().main.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().main.is_empty()
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn parse_envelope<'a>(&self, key: &'a str) -> Option<(String, &'a str)> {
        if !self.branch_envelopes {
            return None;
        }
        let rest = key.strip_prefix(BRANCH_ENVELOPE_PREFIX)?;
        let (branch, tail) = rest.split_once('\x1e')?;
        let (as_of, inner) = tail.split_once('\x1e')?;
        if branch == "main" && as_of.is_empty() {
            return None;
        }
        Some((format!("{branch}\x1e{as_of}"), inner))
    }

    fn normalize_main_key<'a>(&self, key: &'a str) -> &'a str {
        if !self.branch_envelopes {
            return key;
        }
        if let Some(rest) = key.strip_prefix(BRANCH_ENVELOPE_PREFIX)
            && let Some((branch, tail)) = rest.split_once('\x1e')
            && let Some((as_of, inner)) = tail.split_once('\x1e')
            && branch == "main"
            && as_of.is_empty()
        {
            return inner;
        }
        key
    }

    fn resolve_stored<'a>(
        &self,
        state: &'a State,
        dataset: DatasetId,
        key: &str,
    ) -> Option<&'a StoredObject> {
        if let Some((scope, inner)) = self.parse_envelope(key) {
            if let Some(entry) = state.branch.get(&(dataset.0, scope, inner.to_owned())) {
                return match entry {
                    BranchEntry::Live(obj) => Some(obj),
                    BranchEntry::Deleted => None,
                };
            }
            return state.main.get(&(dataset.0, inner.to_owned()));
        }
        let main_key = self.normalize_main_key(key);
        state.main.get(&(dataset.0, main_key.to_owned()))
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
            self.modified_unix_seconds,
        )
    }

    fn list_branch(
        &self,
        state: &State,
        dataset: DatasetId,
        scope: &str,
        inner_prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> ObjectPage {
        let env_prefix = format!("{BRANCH_ENVELOPE_PREFIX}{scope}\x1e");
        let after_inner = after.map(|a| a.strip_prefix(&env_prefix).unwrap_or(a));

        let mut merged: BTreeMap<String, ObjectInfo> = BTreeMap::new();
        for ((ds, key), stored) in &state.main {
            if *ds == dataset.0
                && key.starts_with(inner_prefix)
                && after_inner.is_none_or(|a| key.as_str() > a)
            {
                let mut info = stored.info.clone();
                info.key = format!("{env_prefix}{key}");
                merged.insert(key.clone(), info);
            }
        }
        for ((ds, entry_scope, key), entry) in &state.branch {
            if *ds != dataset.0 || entry_scope != scope || !key.starts_with(inner_prefix) {
                continue;
            }
            if after_inner.is_some_and(|a| key.as_str() <= a) {
                continue;
            }
            match entry {
                BranchEntry::Live(stored) => {
                    let mut info = stored.info.clone();
                    info.key = format!("{env_prefix}{key}");
                    merged.insert(key.clone(), info);
                }
                BranchEntry::Deleted => {
                    merged.remove(key);
                }
            }
        }
        paginate_objects(merged.into_values(), limit)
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
        let stored = self
            .resolve_stored(&state, dataset, key)
            .ok_or(Error::NotFound)?;
        let mut info = stored.info.clone();
        info.key = key.to_owned();
        Ok(info)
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
        let current = self
            .resolve_stored(&state, dataset, key)
            .map(|s| s.info.clone());
        Self::check_condition(current.as_ref(), condition)?;

        if let Some((scope, inner)) = self.parse_envelope(key) {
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
            state.branch.insert(
                (dataset.0, scope, inner.to_owned()),
                BranchEntry::Live(Box::new(stored)),
            );
            return Ok(model::PutOutcome::Committed {
                info,
                stored_bytes: input.len() as u64,
            });
        }

        let main_key = self.normalize_main_key(key).to_owned();
        let info = self.build_info(
            &mut state,
            dataset,
            main_key.clone(),
            input,
            application_metadata,
        )?;
        let stored = StoredObject {
            info: info.clone(),
            data: input.to_vec(),
        };
        state.main.insert((dataset.0, main_key), stored);
        let mut out = info;
        out.key = key.to_owned();
        Ok(model::PutOutcome::Committed {
            info: out,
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
        let stored = self
            .resolve_stored(&state, object.dataset_id, &object.key)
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
        let current = self
            .resolve_stored(&state, dataset, key)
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

        if let Some((scope, inner)) = self.parse_envelope(key) {
            state
                .branch
                .insert((dataset.0, scope, inner.to_owned()), BranchEntry::Deleted);
            return Ok(());
        }
        let main_key = self.normalize_main_key(key).to_owned();
        state.main.remove(&(dataset.0, main_key));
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
        if let Some((scope, inner_prefix)) = self.parse_envelope(prefix) {
            return Ok(self.list_branch(&state, dataset, &scope, inner_prefix, after, limit));
        }
        let main_prefix = self.normalize_main_key(prefix);
        let main_after = after.map(|a| self.normalize_main_key(a));
        let iter = state
            .main
            .iter()
            .filter(|((ds, key), _)| {
                *ds == dataset.0
                    && key.starts_with(main_prefix)
                    && main_after.is_none_or(|a| key.as_str() > a)
            })
            .map(|(_, stored)| stored.info.clone());
        Ok(paginate_objects(iter, limit))
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut state = self.lock();
        if let Some((scope, inner_src)) = self.parse_envelope(source) {
            let inner_dst = self
                .parse_envelope(destination)
                .map_or(destination, |(_, d)| d);
            let mut stored = self
                .resolve_stored(&state, dataset, source)
                .cloned()
                .ok_or(Error::NotFound)?;
            stored.info.key = destination.to_owned();
            state.branch.insert(
                (dataset.0, scope.clone(), inner_src.to_owned()),
                BranchEntry::Deleted,
            );
            state.branch.insert(
                (dataset.0, scope, inner_dst.to_owned()),
                BranchEntry::Live(Box::new(stored)),
            );
            return Ok(());
        }
        let src = self.normalize_main_key(source).to_owned();
        let dst = self.normalize_main_key(destination).to_owned();
        let mut stored = state
            .main
            .remove(&(dataset.0, src))
            .ok_or(Error::NotFound)?;
        stored.info.key = dst.clone();
        state.main.insert((dataset.0, dst), stored);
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
                let stored = self
                    .resolve_stored(&state, source.dataset_id, &source.key)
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
