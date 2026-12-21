use super::{AgentPool, ClientConfig, Connection, Target};
use crate::{
    server::rbac,
    wire::{self, Encoder, objects},
};
use arc_swap::ArcSwapOption;
use contracts::{ObjectCloning, ObjectPublication, ObjectService};
use hyper::header::HeaderValue;
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, PutOutcome,
    Result,
};
use std::{
    io::{Read, Write},
    num::NonZeroU64,
    sync::Arc,
};

/// Server-advertised non-destructive object cloning capability parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CloneCapabilities {
    pub domain_id: [u8; 16],
    pub max_bytes: u64,
}

#[derive(Clone)]
pub struct ObjectClient {
    target: Target,
    epoch: Option<HeaderValue>,
    scope: Option<HeaderValue>,
    clone_caps: Arc<ArcSwapOption<(u64, Option<CloneCapabilities>)>>,
}

enum UploadInput<'a> {
    Stream(&'a mut dyn Read),
    Bytes(&'a [u8]),
}

impl ObjectClient {
    pub fn with_config(config: ClientConfig, epoch: u64) -> Result<Self> {
        let epoch = wire::object_owner_epoch(epoch)?;
        Self::from_connection(Connection::peer(config, None)?, Some(epoch), None)
    }

    pub fn with_tls(
        config: ClientConfig,
        epoch: u64,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let epoch = wire::object_owner_epoch(epoch)?;
        let conn = Connection::peer_tls(
            config,
            server_ca_pem,
            client_certificate_pem,
            client_key_pem,
        )?;
        Self::from_connection(conn, Some(epoch), None)
    }

    /// Attach an `x-gamja-object-scope` header (e.g. `"user"`, `"tenant:s3-parts"`,
    /// `"protocol:registry"`, `"tenant:web-multipart-parts"`).
    pub fn with_scope(mut self, scope: impl AsRef<str>) -> Result<Self> {
        let scope = scope.as_ref();
        rbac::validate_object_scope(scope)?;
        let header = HeaderValue::from_str(scope)
            .map_err(|_| Error::InvalidArgument("invalid object scope header".into()))?;
        self.scope = Some(header.clone());
        if let Target::Direct(ref mut conn) = self.target {
            conn.object_scope = Some(header);
        }
        self.clone_caps = Arc::new(ArcSwapOption::empty());
        Ok(self)
    }

    pub(crate) fn from_connection(
        mut connection: Connection,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<Self> {
        connection.object_owner_epoch = epoch.map(|e| e.get().into());
        Self::from_target(Target::Direct(connection), epoch, scope)
    }

    pub(crate) fn from_pool(
        pool: AgentPool,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<Self> {
        Self::from_target(Target::Pooled(pool), epoch, scope)
    }

    fn from_target(target: Target, epoch: Option<NonZeroU64>, scope: Option<&str>) -> Result<Self> {
        let client = Self {
            target,
            epoch: epoch.map(|e| e.get().into()),
            scope: None,
            clone_caps: Arc::new(ArcSwapOption::empty()),
        };
        match scope {
            Some(s) => client.with_scope(s),
            None => Ok(client),
        }
    }

    fn conn(&self, dataset: Option<DatasetId>) -> Result<Connection> {
        let mut conn = self.target.for_dataset(dataset)?;
        if matches!(self.target, Target::Pooled(_)) {
            conn.object_owner_epoch = self.epoch.clone();
            conn.object_scope = self.scope.clone();
        }
        Ok(conn)
    }

    /// Probe the server's non-destructive cloning domain & max bytes via `CMD 25` (`/v1/objects/clone`).
    pub fn probe_cloning(&self) -> Result<Option<CloneCapabilities>> {
        let generation = self.target.generation();
        let caps = self
            .conn(None)?
            .message(objects::PATH_CLONE, objects::probe_cloning()?, |d| {
                objects::decode_opt(d, "invalid object clone info tag", |d| {
                    Ok((model::binary::read_bytes(d.take(16)?)?, d.u64()?))
                })
            })?
            .map(|(domain_id, max_bytes)| CloneCapabilities {
                domain_id,
                max_bytes,
            });
        self.clone_caps.store(Some(Arc::new((generation, caps))));
        Ok(caps)
    }

    fn cached_or_probe_cloning(&self) -> Option<CloneCapabilities> {
        let generation = self.target.generation();
        if let Some(cached) = self.clone_caps.load().as_ref()
            && cached.0 == generation
        {
            return cached.1;
        }
        self.probe_cloning().ok().flatten()
    }

    /// Probe the durable activation proof without dispatching a storage operation.
    pub fn activation_digest(&self) -> Result<Option<[u8; 32]>> {
        let conn = self.conn(None)?;
        let resp = conn.post(wire::OBJECT_ACTIVATION_PATH, &[][..])?;
        let limit = if resp.is_success() {
            wire::MAX_OBJECT_ACTIVATION_REPLY
        } else {
            wire::MAX_ERROR_REPLY
        };
        conn.decode_with_limit(resp, limit, |d| {
            objects::decode_opt(d, "invalid object activation digest tag", |d| {
                model::binary::read_bytes(d.take(32)?)
            })
        })
    }

    fn upload(
        &self,
        req: Encoder,
        ds: DatasetId,
        key: &str,
        input: UploadInput<'_>,
    ) -> Result<PutOutcome> {
        let prefix = objects::write_prefix(req)?;
        let conn = self.conn(Some(ds))?;
        let (resp, len, digest) = match input {
            UploadInput::Stream(r) => conn.upload(objects::PATH_WRITE, prefix, r),
            UploadInput::Bytes(b) => conn.upload_bytes(objects::PATH_WRITE, prefix, b),
        }?;
        let info = objects::verify(conn.decode(resp, |d| d.publication_result())?, ds, key)?;
        if info.size != len || info.content_hash.is_some_and(|h| h.0 != digest) {
            return Err(Error::Corruption(
                "remote object receipt does not match uploaded stream".into(),
            ));
        }
        Ok(PutOutcome::Forwarded { info })
    }

    fn send_obj(&self, path: &str, ds: DatasetId, key: &str, e: Encoder) -> Result<ObjectInfo> {
        objects::verify(
            self.conn(Some(ds))?
                .message(path, e, |d| d.publication_result())?,
            ds,
            key,
        )
    }
}

impl ObjectService for ObjectClient {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.cached_or_probe_cloning()
            .map(|_| self as &dyn ObjectCloning)
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.send_obj(objects::PATH, ds, key, objects::head(ds, key)?)
    }
    fn put_object(
        &self,
        ds: DatasetId,
        key: &str,
        input: &mut dyn Read,
        cond: ObjectCondition,
        meta: &[u8],
    ) -> Result<PutOutcome> {
        self.upload(
            objects::write_object(ds, key, cond, meta)?,
            ds,
            key,
            UploadInput::Stream(input),
        )
    }
    fn put_object_bytes(
        &self,
        ds: DatasetId,
        key: &str,
        input: &[u8],
        cond: ObjectCondition,
        meta: &[u8],
    ) -> Result<PutOutcome> {
        self.upload(
            objects::write_object(ds, key, cond, meta)?,
            ds,
            key,
            UploadInput::Bytes(input),
        )
    }
    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let conn = self.conn(Some(object.dataset_id))?;
        if length > conn.max_stream_bytes
            || offset
                .checked_add(length)
                .is_none_or(|end| end > object.size)
        {
            return Err(Error::InvalidArgument("invalid RPC object range".into()));
        }
        let body = objects::range(
            object.dataset_id,
            &object.key,
            object.version.0,
            offset,
            length,
        )?
        .finish()?;
        let resp = conn.post(objects::PATH_READ, body)?;
        if !resp.is_success() {
            return conn.decode(resp, |_| {
                Err(Error::Corruption(
                    "unexpected successful error response".into(),
                ))
            });
        }
        wire::stream::decode(&mut resp.into_reader(), length, output)
    }
    fn delete_object(&self, ds: DatasetId, key: &str, cond: ObjectCondition) -> Result<()> {
        self.conn(Some(ds))?
            .message(objects::PATH, objects::delete(ds, key, cond)?, |_| Ok(()))
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let max = objects::check_list_limit(limit)?;
        self.conn(Some(ds))?.message(
            objects::PATH,
            objects::list(ds, prefix, after, limit as u16)?,
            |d| objects::decode_page(d, ds, prefix, after, max),
        )
    }
    fn rename_object(&self, ds: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.conn(Some(ds))?.message(
            objects::PATH,
            objects::rename(ds, source, destination)?,
            |_| Ok(()),
        )
    }
}

impl ObjectCloning for ObjectClient {
    fn domain_id(&self) -> [u8; 16] {
        self.cached_or_probe_cloning()
            .map_or([0; 16], |c| c.domain_id)
    }
    fn max_bytes(&self) -> u64 {
        self.cached_or_probe_cloning().map_or(0, |c| c.max_bytes)
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        src: &ObjectInfo,
        target: &str,
        cond: ObjectCondition,
        meta: &[u8],
    ) -> Result<ObjectInfo> {
        self.send_obj(
            objects::PATH_CLONE,
            src.dataset_id,
            target,
            objects::clone_object(domain, src, target, cond, meta)?,
        )
    }
    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        cond: ObjectCondition,
        meta: &[u8],
    ) -> Result<ObjectInfo> {
        let first = sources.first().ok_or_else(|| {
            Error::InvalidArgument("native compose requires at least one source".into())
        })?;
        self.send_obj(
            objects::PATH_CLONE,
            first.dataset_id,
            target,
            objects::compose_objects((domain, sources), target, cond, meta)?,
        )
    }
}

impl ObjectPublication for ObjectClient {
    fn lookup_publication(&self, req: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.conn(Some(req.dataset_id))?
            .message(objects::PATH, objects::lookup_publication(req)?, |d| {
                objects::decode_opt(d, "invalid durable publication status", |d| {
                    d.publication_result()
                })
            })?
            .map(|o| objects::verify(o, req.dataset_id, &req.key))
            .transpose()
    }
    fn put_object_once(
        &self,
        req: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<PutOutcome> {
        self.upload(
            objects::write_object_once(req)?,
            req.dataset_id,
            &req.key,
            UploadInput::Stream(input),
        )
    }
    fn put_composed_once(
        &self,
        req: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        self.send_obj(
            objects::PATH_CLONE,
            req.dataset_id,
            &req.key,
            objects::put_composed_once(req, (domain, sources))?,
        )
    }
}
