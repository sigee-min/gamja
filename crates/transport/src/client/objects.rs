use super::{AgentPool, ClientConfig, Connection, Target};
use crate::{
    server::rbac,
    wire::{self, Encoder},
};
use arc_swap::ArcSwapOption;
use contracts::{ObjectCloning, ObjectPublication, ObjectService};
use hyper::header::HeaderValue;
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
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
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::from_connection(Connection::peer(config, Some(tls))?, Some(epoch), None)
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
        let epoch = epoch.map(|e| e.get().into());
        connection.object_owner_epoch = epoch.clone();
        let client = Self {
            target: Target::Direct(connection),
            epoch,
            scope: None,
            clone_caps: Arc::new(ArcSwapOption::empty()),
        };
        match scope {
            Some(scope) => client.with_scope(scope),
            None => Ok(client),
        }
    }

    pub(crate) fn from_pool(
        pool: AgentPool,
        epoch: Option<NonZeroU64>,
        scope: Option<&str>,
    ) -> Result<Self> {
        let client = Self {
            target: Target::Pooled(pool),
            epoch: epoch.map(|e| e.get().into()),
            scope: None,
            clone_caps: Arc::new(ArcSwapOption::empty()),
        };
        match scope {
            Some(scope) => client.with_scope(scope),
            None => Ok(client),
        }
    }

    fn connection_for(&self, dataset: Option<DatasetId>) -> Result<Connection> {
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
        let mut e = Encoder::request(wire::CLONE_OBJECT);
        e.u8(0);
        let caps = self
            .connection_for(None)?
            .message(wire::OBJECT_CLONE_PATH, e, |d| match d.u8()? {
                0 => Ok(None),
                1 => {
                    let domain_id: [u8; 16] = model::binary::read_bytes(d.take(16)?)?;
                    let max_bytes = d.u64()?;
                    Ok(Some(CloneCapabilities {
                        domain_id,
                        max_bytes,
                    }))
                }
                _ => Err(Error::Corruption("invalid object clone info tag".into())),
            })?;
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
        let conn = self.connection_for(None)?;
        let response = conn.post(wire::OBJECT_ACTIVATION_PATH, &[][..])?;
        let limit = if response.is_success() {
            wire::MAX_OBJECT_ACTIVATION_REPLY
        } else {
            wire::MAX_ERROR_REPLY
        };
        conn.decode_with_limit(response, limit, |reply| match reply.u8()? {
            0 => Ok(None),
            1 => Ok(Some(model::binary::read_bytes(reply.take(32)?)?)),
            _ => Err(Error::Corruption(
                "invalid object activation digest tag".into(),
            )),
        })
    }

    fn upload(
        &self,
        request: Encoder,
        dataset: DatasetId,
        key: &str,
        input: UploadInput<'_>,
    ) -> Result<ObjectInfo> {
        let header = request.finish()?;
        if header.len() > wire::MAX_OBJECT_WRITE_HEADER {
            return Err(Error::InvalidArgument("oversized object RPC header".into()));
        }
        let header_len = model::binary::checked_u32_len(header.len(), "object RPC header")?;
        let mut prefix = Vec::with_capacity(4 + header.len());
        prefix.extend_from_slice(&header_len.to_le_bytes());
        prefix.extend_from_slice(&header);
        let conn = self.connection_for(Some(dataset))?;
        let (response, length, digest) = match input {
            UploadInput::Stream(reader) => conn.upload("/v1/objects/write", prefix, reader),
            UploadInput::Bytes(bytes) => conn.upload_bytes("/v1/objects/write", prefix, bytes),
        }?;
        let object = verify(
            conn.decode(response, |d| d.publication_result())?,
            dataset,
            key,
        )?;
        if object.size != length || object.content_hash.is_some_and(|hash| hash.0 != digest) {
            return Err(Error::Corruption(
                "remote object receipt does not match uploaded stream".into(),
            ));
        }
        Ok(object)
    }
}

fn request(command: u8, dataset: DatasetId, key: &str) -> Result<Encoder> {
    let mut e = Encoder::request(command);
    e.dataset(dataset);
    e.string(key)?;
    Ok(e)
}

fn put_request(
    dataset: DatasetId,
    key: &str,
    condition: ObjectCondition,
    metadata: &[u8],
) -> Result<Encoder> {
    let mut request = request(wire::WRITE_OBJECT, dataset, key)?;
    request.condition(condition);
    request.metadata(metadata)?;
    Ok(request)
}

fn verify(object: ObjectInfo, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
    if object.dataset_id != dataset || object.key != key {
        return Err(Error::Corruption("remote object identity differs".into()));
    }
    Ok(object)
}

impl ObjectService for ObjectClient {
    fn cloning(&self) -> Option<&dyn ObjectCloning> {
        self.cached_or_probe_cloning()
            .map(|_| self as &dyn ObjectCloning)
    }

    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let object = self.connection_for(Some(dataset))?.message(
            "/v1/objects",
            request(wire::HEAD, dataset, key)?,
            |d| d.publication_result(),
        )?;
        verify(object, dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.upload(
            put_request(dataset, key, condition, metadata)?,
            dataset,
            key,
            UploadInput::Stream(input),
        )
        .map(|info| model::PutOutcome::Forwarded { info })
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        self.upload(
            put_request(dataset, key, condition, metadata)?,
            dataset,
            key,
            UploadInput::Bytes(input),
        )
        .map(|info| model::PutOutcome::Forwarded { info })
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let conn = self.connection_for(Some(object.dataset_id))?;
        if length > conn.max_stream_bytes
            || offset
                .checked_add(length)
                .is_none_or(|end| end > object.size)
        {
            return Err(Error::InvalidArgument("invalid RPC object range".into()));
        }
        let mut e = request(wire::RANGE, object.dataset_id, &object.key)?;
        e.fixed(&object.version.0);
        e.u64(offset);
        e.u64(length);
        let response = conn.post("/v1/objects/read", e.finish()?)?;
        if !response.is_success() {
            return conn.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful error response".into(),
                ))
            });
        }
        wire::stream::decode(&mut response.into_reader(), length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut e = request(wire::DELETE, dataset, key)?;
        e.condition(condition);
        self.connection_for(Some(dataset))?
            .message("/v1/objects", e, |_| Ok(()))
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        if !(1..=contracts::MAX_OBJECT_BATCH).contains(&limit) {
            return Err(Error::InvalidArgument("invalid object list limit".into()));
        }
        let mut e = request(wire::LIST, dataset, prefix)?;
        e.optional_string(after)?;
        e.u16(limit as u16);
        self.connection_for(Some(dataset))?
            .message("/v1/objects", e, |d| {
                let n = usize::from(d.u16()?);
                if n > limit.min(wire::MAX_WIRE_OBJECT_BATCH) {
                    return Err(Error::Corruption(
                        "remote object batch exceeds limit".into(),
                    ));
                }
                let mut objects = Vec::with_capacity(n);
                let mut boundary = after;
                for _ in 0..n {
                    let object = d.publication_result()?;
                    if object.dataset_id != dataset
                        || !object.key.starts_with(prefix)
                        || boundary.is_some_and(|key| object.key.as_str() <= key)
                    {
                        return Err(Error::Corruption(
                            "remote object page is outside its ordered range".into(),
                        ));
                    }
                    objects.push(object);
                    boundary = objects.last().map(|object| object.key.as_str());
                }
                let next_cursor = d.optional_string()?;
                if next_cursor
                    .as_deref()
                    .is_some_and(|next| objects.last().is_none_or(|last| last.key != next))
                {
                    return Err(Error::Corruption(
                        "remote object page cursor is invalid".into(),
                    ));
                }
                Ok(ObjectPage {
                    objects,
                    next_cursor,
                })
            })
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut e = request(wire::RENAME, dataset, source)?;
        e.string(destination)?;
        self.connection_for(Some(dataset))?
            .message("/v1/objects", e, |_| Ok(()))
    }
}

impl ObjectCloning for ObjectClient {
    fn domain_id(&self) -> [u8; 16] {
        self.cached_or_probe_cloning()
            .map_or([0; 16], |caps| caps.domain_id)
    }

    fn max_bytes(&self) -> u64 {
        self.cached_or_probe_cloning()
            .map_or(0, |caps| caps.max_bytes)
    }

    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut e = Encoder::request(wire::CLONE_OBJECT);
        e.u8(1);
        e.fixed(&domain);
        e.publication_result(source)?;
        e.string(target)?;
        e.condition(condition);
        e.metadata(application_metadata)?;
        let object = self.connection_for(Some(source.dataset_id))?.message(
            wire::OBJECT_CLONE_PATH,
            e,
            |d| d.publication_result(),
        )?;
        verify(object, source.dataset_id, target)
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let first = sources.first().ok_or_else(|| {
            Error::InvalidArgument("native compose requires at least one source".into())
        })?;
        let mut e = Encoder::request(wire::CLONE_OBJECT);
        e.u8(2);
        e.fixed(&domain);
        e.u16(model::binary::checked_u16_len(
            sources.len(),
            "compose source count",
        )?);
        for source in sources {
            e.publication_result(source)?;
        }
        e.string(target)?;
        e.condition(condition);
        e.metadata(application_metadata)?;
        let object = self.connection_for(Some(first.dataset_id))?.message(
            wire::OBJECT_CLONE_PATH,
            e,
            |d| d.publication_result(),
        )?;
        verify(object, first.dataset_id, target)
    }
}

impl ObjectPublication for ObjectClient {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let mut e = Encoder::request(wire::LOOKUP_PUBLICATION);
        e.publication_request(request)?;
        self.connection_for(Some(request.dataset_id))?
            .message("/v1/objects", e, |d| match d.u8()? {
                0 => Ok(None),
                1 => verify(d.publication_result()?, request.dataset_id, &request.key).map(Some),
                _ => Err(Error::Corruption(
                    "invalid durable publication status".into(),
                )),
            })
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        let mut e = Encoder::request(wire::WRITE_OBJECT_ONCE);
        e.publication_request(request)?;
        self.upload(
            e,
            request.dataset_id,
            &request.key,
            UploadInput::Stream(input),
        )
        .map(|info| model::PutOutcome::Forwarded { info })
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        let mut e = Encoder::request(wire::CLONE_OBJECT);
        e.u8(3);
        e.publication_request(request)?;
        e.fixed(&domain);
        e.u16(model::binary::checked_u16_len(
            sources.len(),
            "compose source count",
        )?);
        for source in sources {
            e.publication_result(source)?;
        }
        let object = self.connection_for(Some(request.dataset_id))?.message(
            wire::OBJECT_CLONE_PATH,
            e,
            |d| d.publication_result(),
        )?;
        verify(object, request.dataset_id, &request.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    fn clone_caps_arcswap_option_waitfree_reads_and_scope_reset() -> Result<()> {
        let client = ObjectClient::with_config(
            ClientConfig::new(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 17400)),
                "object-clone-caps-test-token-32b",
            ),
            1,
        )?;
        assert!(client.clone_caps.load().is_none());

        // Cached negative probe result (server lacks cloning) returns None without RPC.
        client.clone_caps.store(Some(Arc::new((0, None))));
        assert_eq!(client.cached_or_probe_cloning(), None);
        assert!(client.cloning().is_none());

        // Cached positive probe result is shared across clones and read wait-free.
        let caps = CloneCapabilities {
            domain_id: [0xAB; 16],
            max_bytes: 64 << 20,
        };
        let cloned = client.clone();
        client.clone_caps.store(Some(Arc::new((0, Some(caps)))));
        assert_eq!(cloned.cached_or_probe_cloning(), Some(caps));
        assert!(cloned.cloning().is_some());
        assert_eq!(cloned.domain_id(), [0xAB; 16]);
        assert_eq!(cloned.max_bytes(), 64 << 20);

        // Changing scope resets clone_caps independently.
        let scoped = cloned.with_scope("user")?;
        assert!(scoped.clone_caps.load().is_none());
        assert_eq!(client.cached_or_probe_cloning(), Some(caps));
        Ok(())
    }
}
