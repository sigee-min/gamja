mod agent;
mod catalog;
mod pool;
pub(crate) mod slab;

pub use agent::AgentClient;
pub use catalog::CatalogClient;
pub use pool::{AgentEndpoint, AgentPool, AgentPoolConfig, DirectPeerPool};
pub use slab::{SlabAppendItem, SlabClient};

crate::cfg_items! {
    feature = "block" => { mod block; pub use block::{BlockAdminClient, BlockClient}; }
    feature = "files" => { mod files; pub use files::FilesClient; }
    feature = "object" => { mod objects; pub use objects::{CloneCapabilities, ObjectClient}; }
    feature = "rdb" => { pub mod rdb; pub use rdb::RdbPeerClient; }
    feature = "sqs" => { pub mod sqs; pub use sqs::SqsRpcClient; }
    feature = "table" => {
        pub(crate) mod publication;
        mod table;
        mod table_pooled;
        pub use table::TableClient;
        pub use table_pooled::{DirectoryFetcher, PooledTableClient};
    }
}

use crate::{
    rpc::{PinnedSession, RpcClient, RpcRequestBody, RpcResponse},
    server::auth,
    wire::{self, Decoder, Encoder},
};
use hyper::{HeaderMap, header::HeaderValue};
use model::{Error, Result};
use pki::ClientTlsConfig;
use serde::{Serialize, de::DeserializeOwned};
use std::{io::Read, net::SocketAddr, time::Duration};

#[cfg(feature = "table")]
pub(crate) fn shard_key(parts: &[&[u8]]) -> Vec<u8> {
    let len = parts.iter().map(|p| p.len()).sum::<usize>() + parts.len().saturating_sub(1);
    let mut key = Vec::with_capacity(len);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            key.push(0);
        }
        key.extend_from_slice(part);
    }
    key
}

#[derive(Clone)]
pub struct ClientConfig {
    pub address: SocketAddr,
    pub token: String,
    pub timeout: Duration,
    pub max_stream_bytes: u64,
}

impl ClientConfig {
    pub fn new(address: SocketAddr, token: impl Into<String>) -> Self {
        Self {
            address,
            token: token.into(),
            timeout: Duration::from_secs(30),
            max_stream_bytes: 64 * 1024 * 1024 * 1024,
        }
    }

    /// Client configuration for cluster SPIFFE mTLS (`AuthMode::MtlsPrincipal`, no bearer token).
    pub fn mtls(address: SocketAddr) -> Self {
        Self::new(address, String::new())
    }

    fn validate(&self, has_tls: bool) -> Result<()> {
        if !self.token.is_empty() || !has_tls {
            auth::validate_token(&self.token)?;
        }
        if self.timeout.is_zero()
            || self.max_stream_bytes == 0
            || self.max_stream_bytes > u64::MAX - wire::MAX_MESSAGE as u64
        {
            return Err(Error::InvalidArgument(
                "invalid RPC client timeout or stream limit".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) enum Target {
    Direct(Connection),
    Pooled(AgentPool),
}

impl Target {
    pub(crate) fn primary(&self) -> Result<Connection> {
        match self {
            Self::Direct(conn) => Ok(conn.clone()),
            Self::Pooled(pool) => pool.primary_connection(),
        }
    }

    #[cfg(feature = "table")]
    pub(crate) fn for_key(&self, key: &[u8]) -> Result<Connection> {
        match self {
            Self::Direct(conn) => Ok(conn.clone()),
            Self::Pooled(pool) => pool.connection_for_key(key),
        }
    }

    #[cfg(feature = "table")]
    pub(crate) fn for_key_with_addr(&self, key: &[u8]) -> Result<(Option<SocketAddr>, Connection)> {
        match self {
            Self::Direct(conn) => Ok((None, conn.clone())),
            Self::Pooled(pool) => {
                let (addr, conn) = pool.connection_and_addr_for_key(key)?;
                Ok((Some(addr), conn))
            }
        }
    }

    #[cfg(feature = "object")]
    pub(crate) fn for_dataset(&self, dataset: Option<model::DatasetId>) -> Result<Connection> {
        match dataset {
            Some(ds) => self.for_key(&ds.0.to_be_bytes()),
            None => self.primary(),
        }
    }

    #[cfg(feature = "table")]
    pub(crate) fn covered_group_leaders(&self) -> Result<Vec<Connection>> {
        match self {
            Self::Direct(conn) => Ok(vec![conn.clone()]),
            Self::Pooled(pool) => pool.covered_group_leader_connections(),
        }
    }

    pub(crate) fn all_ready_nodes(&self) -> Result<Vec<(String, Connection)>> {
        match self {
            Self::Direct(conn) => Ok(vec![("direct".to_owned(), conn.clone())]),
            Self::Pooled(pool) => pool.all_ready_node_connections(),
        }
    }

    pub(crate) fn known_node_ids(&self) -> Vec<String> {
        match self {
            Self::Direct(_) => vec!["direct".to_owned()],
            Self::Pooled(pool) => pool.endpoints().into_iter().map(|ep| ep.node_id).collect(),
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        match self {
            Self::Direct(_) => 0,
            Self::Pooled(pool) => pool.generation(),
        }
    }

    pub(crate) fn shares_connection(&self, other: &Self) -> bool {
        match (self.primary(), other.primary()) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }

    pub(crate) fn call_binary<Req: ?Sized, Resp>(
        &self,
        path: &str,
        req: &Req,
        limit: usize,
        encode: impl FnOnce(&Req) -> Result<Vec<u8>>,
        decode: impl FnOnce(&[u8]) -> Result<Resp>,
    ) -> Result<Resp> {
        let body = encode(req)?;
        self.primary()?.call_raw_binary(path, body, limit, decode)
    }

    #[cfg(feature = "table")]
    pub(crate) fn call_binary_keyed<Req: ?Sized, Resp>(
        &self,
        key: &[u8],
        path: &str,
        req: &Req,
        limit: usize,
        encode: impl FnOnce(&Req) -> Result<Vec<u8>>,
        decode: impl FnOnce(&[u8]) -> Result<Resp>,
    ) -> Result<Resp> {
        let body = encode(req)?;
        self.for_key(key)?
            .call_raw_binary(path, body, limit, decode)
    }

    #[cfg(feature = "table")]
    pub(crate) fn fanout_covered_binary<Req: ?Sized, Resp: Send + 'static>(
        &self,
        path: &'static str,
        req: &Req,
        limit: usize,
        encode: impl FnOnce(&Req) -> Result<Vec<u8>>,
        decode: fn(&[u8]) -> Result<Resp>,
    ) -> Result<Vec<Resp>> {
        Self::fanout_on(
            self.covered_group_leaders()?,
            path,
            req,
            limit,
            encode,
            decode,
        )
    }

    #[cfg(feature = "table")]
    fn fanout_on<Req: ?Sized, Resp: Send + 'static>(
        conns: Vec<Connection>,
        path: &'static str,
        req: &Req,
        limit: usize,
        encode: impl FnOnce(&Req) -> Result<Vec<u8>>,
        decode: fn(&[u8]) -> Result<Resp>,
    ) -> Result<Vec<Resp>> {
        let body = encode(req)?;
        if conns.len() <= 1 {
            let conn = conns.into_iter().next().ok_or_else(|| {
                Error::ResourceExhausted("no gamja-agent endpoints available".into())
            })?;
            return Ok(vec![conn.call_raw_binary(path, body, limit, decode)?]);
        }
        let results: Vec<Result<Resp>> = model::exec::global_fanout_pool()
            .map(conns, move |conn| {
                conn.call_raw_binary(path, body.clone(), limit, decode)
            })?;
        results.into_iter().collect()
    }
}

#[derive(Clone)]
pub(crate) struct Connection {
    max_stream_bytes: u64,
    authorization: Option<HeaderValue>,
    rpc: RpcClient,
    object_owner_epoch: Option<HeaderValue>,
    object_scope: Option<HeaderValue>,
    files_dataset: Option<HeaderValue>,
}

impl Connection {
    fn checked_peer(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
        msg: &'static str,
    ) -> Result<Self> {
        if tls.is_none() && !config.address.ip().is_loopback() {
            return Err(Error::InvalidArgument(msg.into()));
        }
        Self::build(config, tls, None)
    }

    pub(crate) fn peer(config: ClientConfig, tls: Option<ClientTlsConfig>) -> Result<Self> {
        Self::checked_peer(config, tls, "non-loopback owner RPC requires TLS")
    }

    pub(crate) fn peer_tls(
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = pki::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::peer(config, Some(tls))
    }

    pub(crate) fn replication_peer(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        Self::checked_peer(
            config,
            Some(tls.ok_or(Error::Unauthorized)?),
            "replication RPC requires mTLS",
        )
    }

    pub(crate) fn max_stream_bytes(&self) -> u64 {
        self.max_stream_bytes
    }

    fn build(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
        server_name: Option<String>,
    ) -> Result<Self> {
        config.validate(tls.is_some())?;
        let authorization = if config.token.is_empty() {
            None
        } else {
            let mut val = HeaderValue::from_str(&format!("Bearer {}", config.token))
                .map_err(|_| Error::InvalidArgument("invalid RPC authorization header".into()))?;
            val.set_sensitive(true);
            Some(val)
        };
        let server_name = server_name.unwrap_or_else(|| config.address.ip().to_string());
        let rpc = RpcClient::new(config.address, server_name, tls, config.timeout);
        Ok(Self {
            max_stream_bytes: config.max_stream_bytes,
            authorization,
            rpc,
            object_owner_epoch: None,
            object_scope: None,
            files_dataset: None,
        })
    }

    pub(crate) fn close_transport(&self) {
        self.rpc.close_sessions();
    }

    pub(crate) fn shares_transport(&self, other: &Self) -> bool {
        self.rpc.shares_transport(&other.rpc)
    }

    pub(crate) fn pin_session(&self) -> Result<PinnedSession> {
        self.rpc.pin_session(None)
    }

    pub(crate) fn post(&self, path: &str, body: impl AsRef<[u8]>) -> Result<RpcResponse> {
        let slice = body.as_ref();
        self.send_on(None, path, RpcRequestBody::Bytes(slice), Some(slice.len()))
    }

    pub(crate) fn post_reader(
        &self,
        path: &str,
        body: &mut dyn Read,
        length: Option<usize>,
    ) -> Result<RpcResponse> {
        self.send_on(None, path, RpcRequestBody::Reader(body), length)
    }

    fn send_on(
        &self,
        pinned: Option<&PinnedSession>,
        path: &str,
        body: RpcRequestBody<'_>,
        length: Option<usize>,
    ) -> Result<RpcResponse> {
        let headers = self.build_headers()?;
        let len = length.map(|n| n as u64);
        let resp = match pinned {
            Some(p) => self
                .rpc
                .send_on_session(p, path, &headers, body, len, None)?,
            None => self
                .rpc
                .send_with_timeout(path, &headers, body, len, None)?,
        };
        if resp.status == 401 || resp.status == 403 {
            return Err(Error::Unauthorized);
        }
        Ok(resp)
    }

    fn build_headers(&self) -> Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        headers.insert(
            hyper::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-gamja-rpc"),
        );
        if let Some(authorization) = &self.authorization {
            headers.insert(hyper::header::AUTHORIZATION, authorization.clone());
        }
        if let Some(epoch) = &self.object_owner_epoch {
            headers.insert(contracts::headers::OWNER_EPOCH, epoch.clone());
        }
        if let Some(scope) = &self.object_scope {
            headers.insert(contracts::headers::OBJECT_SCOPE, scope.clone());
        }
        if let Some(ds) = &self.files_dataset {
            headers.insert(contracts::headers::DATASET, ds.clone());
        }
        if let Some(principal) = contracts::shield::current_caller_principal()
            && contracts::shield::validate_caller_principal(&principal).is_ok()
            && let Ok(val) = HeaderValue::from_str(&principal)
        {
            headers.insert(contracts::headers::PRINCIPAL, val);
        }
        #[cfg(feature = "object")]
        if let Some(kind) = contracts::s3_events::publication_kind() {
            headers.insert(
                contracts::headers::S3_PUBLICATION_KIND,
                HeaderValue::from_static(kind.wire_name()),
            );
        }
        #[cfg(feature = "object")]
        if let contracts::s3_events::S3EventOwner::Verified {
            namespace,
            bucket_generation,
        } = contracts::s3_events::publication_owner()
        {
            let owner = HeaderValue::from_str(&format!("{namespace}:{bucket_generation}"))
                .map_err(|_| Error::InvalidArgument("invalid S3 publication owner".into()))?;
            headers.insert(contracts::headers::S3_PUBLICATION_OWNER, owner);
        }
        Ok(headers)
    }

    pub(crate) fn message<T>(
        &self,
        path: &str,
        encoder: Encoder,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        self.message_on(None, path, encoder, parse)
    }

    pub(crate) fn message_on<T>(
        &self,
        pinned: Option<&PinnedSession>,
        path: &str,
        encoder: Encoder,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        let bytes = encoder.finish()?;
        let response = self.send_on(
            pinned,
            path,
            RpcRequestBody::Bytes(&bytes),
            Some(bytes.len()),
        )?;
        self.decode(response, parse)
    }

    #[cfg(feature = "object")]
    pub(crate) fn upload(
        &self,
        path: &str,
        prefix: Vec<u8>,
        input: &mut dyn Read,
    ) -> Result<(RpcResponse, u64, [u8; 32])> {
        self.send_upload(path, prefix, input, None)
    }

    #[cfg(feature = "object")]
    pub(crate) fn upload_bytes(
        &self,
        path: &str,
        prefix: Vec<u8>,
        mut input: &[u8],
    ) -> Result<(RpcResponse, u64, [u8; 32])> {
        let payload_bytes = input.len();
        if payload_bytes as u64 > self.max_stream_bytes {
            return Err(Error::ResourceExhausted(
                "upload exceeds RPC client stream limit".into(),
            ));
        }
        let content_length = prefix
            .len()
            .checked_add(payload_bytes)
            .ok_or(Error::InvalidArgument("RPC content length overflow".into()))?;
        let (response, sent, hash) =
            self.send_upload(path, prefix, &mut input, Some(content_length))?;
        if response.is_success() && sent != payload_bytes as u64 {
            return Err(Error::Corruption(
                "RPC upload did not consume the complete payload".into(),
            ));
        }
        Ok((response, sent, hash))
    }

    #[cfg(feature = "object")]
    fn send_upload(
        &self,
        path: &str,
        prefix: Vec<u8>,
        input: &mut dyn Read,
        content_length: Option<usize>,
    ) -> Result<(RpcResponse, u64, [u8; 32])> {
        let mut hash = blake3::Hasher::new();
        let mut limited = wire::input::BoundedInput::new(input, self.max_stream_bytes);
        limited.hash = Some(&mut hash);
        let mut body = std::io::Cursor::new(prefix).chain(&mut limited);
        let response = self.post_reader(path, &mut body, content_length);
        if limited.exceeded {
            return Err(Error::ResourceExhausted(
                "upload exceeds RPC client stream limit".into(),
            ));
        }
        Ok((
            response?,
            self.max_stream_bytes - limited.remaining,
            *hash.finalize().as_bytes(),
        ))
    }

    pub(crate) fn decode<T>(
        &self,
        response: RpcResponse,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        self.decode_with_limit(response, wire::MAX_MESSAGE, parse)
    }

    pub(crate) fn call_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        path: &str,
        cmd: u8,
        req: &Req,
    ) -> Result<Resp> {
        self.message(path, Encoder::json_request(cmd, req)?, |d| {
            d.json_response()
        })
    }

    pub(crate) fn call_raw_binary<Resp>(
        &self,
        path: &str,
        body: Vec<u8>,
        limit: usize,
        decode: impl FnOnce(&[u8]) -> Result<Resp>,
    ) -> Result<Resp> {
        decode(&self.raw_binary(path, body, limit)?)
    }

    #[cfg(feature = "table")]
    pub(crate) fn call_binary<Req: ?Sized, Resp>(
        &self,
        path: &str,
        req: &Req,
        limit: usize,
        encode: impl FnOnce(&Req) -> Result<Vec<u8>>,
        decode: impl FnOnce(&[u8]) -> Result<Resp>,
    ) -> Result<Resp> {
        self.call_raw_binary(path, encode(req)?, limit, decode)
    }

    #[cfg(feature = "table")]
    pub(crate) async fn call_raw_binary_async<Resp>(
        &self,
        path: &str,
        body: Vec<u8>,
        limit: usize,
        decode: impl FnOnce(&[u8]) -> Result<Resp>,
    ) -> Result<Resp> {
        decode(&self.raw_binary_async(path, body, limit).await?)
    }

    /// A success payload can be smaller than an error frame, so the status picks the byte
    /// ceiling before the body is read.
    pub(crate) fn raw_binary(
        &self,
        path: &str,
        body: Vec<u8>,
        success_limit: usize,
    ) -> Result<Vec<u8>> {
        let response = self.post(path, &body)?;
        let limit = if response.is_success() {
            success_limit
        } else {
            wire::MAX_ERROR_REPLY
        };
        let (success_status, bytes) = read_bounded_reply(response, limit)?;
        check_raw_reply(success_status, bytes)
    }

    #[cfg(feature = "table")]
    pub(crate) async fn raw_binary_async(
        &self,
        path: &str,
        body: Vec<u8>,
        limit: usize,
    ) -> Result<Vec<u8>> {
        let headers = self.build_headers()?;
        let response = self
            .rpc
            .send_bytes_async(path, &headers, bytes::Bytes::from(body), None)
            .await?;
        if response.status == 401 || response.status == 403 {
            return Err(Error::Unauthorized);
        }
        let success_status = response.is_success();
        let bytes = response.into_reader().read_all_limited(limit).await?;
        check_raw_reply(success_status, bytes)
    }

    fn decode_with_limit<T>(
        &self,
        response: RpcResponse,
        limit: usize,
        parse: impl FnOnce(&mut Decoder<'_>) -> Result<T>,
    ) -> Result<T> {
        let (success_status, bytes) = read_bounded_reply(response, limit)?;
        let mut d = Decoder::response(&bytes)?;
        if !success_status {
            return Err(Error::Corruption(
                "non-success HTTP status carried a successful RPC result".into(),
            ));
        }
        let result = parse(&mut d)?;
        d.finish()?;
        Ok(result)
    }
}

fn read_bounded_reply(response: RpcResponse, limit: usize) -> Result<(bool, Vec<u8>)> {
    let success_status = response.is_success();
    let mut bytes = Vec::new();
    response
        .into_reader()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::OutcomeUnknown("RPC reply was interrupted".into()))?;
    if bytes.len() > limit {
        return Err(Error::Corruption("RPC reply exceeds limit".into()));
    }
    Ok((success_status, bytes))
}

fn check_raw_reply(success_status: bool, bytes: Vec<u8>) -> Result<Vec<u8>> {
    if !success_status {
        let _ = Decoder::response(&bytes)?;
        return Err(Error::Corruption(
            "non-success HTTP status carried a successful RPC result".into(),
        ));
    }
    Ok(bytes)
}

macro_rules! impl_peer_client {
    ($ty:ident, config_only) => {
        pub fn with_config(config: ClientConfig) -> Result<Self> {
            Self::with_tls_config(config, None)
        }
        pub(crate) fn with_tls_config(
            config: ClientConfig,
            tls: Option<pki::tls::ClientTlsConfig>,
        ) -> Result<Self> {
            Ok(Self::from_connection(Connection::peer(config, tls)?))
        }
    };
    ($ty:ident, target) => {
        impl_peer_client!($ty, config_only);
        pub(crate) fn from_connection(connection: Connection) -> Self {
            Self {
                target: Target::Direct(connection),
            }
        }
        pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
            Self {
                target: Target::Pooled(pool),
            }
        }
        /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
        pub fn shares_connection(&self, other: &Self) -> bool {
            self.target.shares_connection(&other.target)
        }
    };
    ($ty:ident, tls_via $(($($arg:ident: $arg_ty:ty),+))? |$c:ident| $body:expr) => {
        pub fn with_tls(
            config: ClientConfig,
            $($($arg: $arg_ty,)+)?
            server_ca_pem: &[u8],
            client_certificate_pem: &[u8],
            client_key_pem: &[u8],
        ) -> Result<Self> {
            let $c = Connection::peer_tls(
                config,
                server_ca_pem,
                client_certificate_pem,
                client_key_pem,
            )?;
            $body
        }
    };
    ($ty:ident, peer $(($($arg:ident: $arg_ty:ty),+))? |$c:ident| $body:expr) => {
        pub fn with_config(config: ClientConfig $(, $($arg: $arg_ty),+)?) -> Result<Self> {
            let $c = || Connection::peer(config, None);
            $body
        }
        pub fn with_tls(
            config: ClientConfig,
            $($($arg: $arg_ty,)+)?
            server_ca_pem: &[u8],
            client_certificate_pem: &[u8],
            client_key_pem: &[u8],
        ) -> Result<Self> {
            let $c = || {
                Connection::peer_tls(
                    config,
                    server_ca_pem,
                    client_certificate_pem,
                    client_key_pem,
                )
            };
            $body
        }
    };
}
pub(super) use impl_peer_client;
