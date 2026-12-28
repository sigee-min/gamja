//! In-memory S3 fixture shared by the metrics library and suite binary.

use crate::Result;
use bytes::Bytes;
use contracts::table::PlatformTableClient;
use contracts_test_support::{MemObjects, MemTable};
use futures_util::StreamExt;
use model::{DatasetId, Error};
use s3s::{
    S3, S3Request,
    auth::Credentials,
    dto::{GetObjectInput, PutObjectInput, StreamingBlob},
};
use std::{future::Future, pin::Pin, sync::Arc};

/// Configuration for an isolated in-memory S3 benchmark gateway.
#[derive(Clone, Copy)]
pub struct S3Fixture {
    pub bucket: &'static str,
    pub dataset: DatasetId,
    pub access_key: &'static str,
    pub secret_key: &'static str,
    pub directory_error: &'static str,
}

impl contracts::containers::Directory for S3Fixture {
    fn containers(
        &self,
        kind: contracts::containers::Kind,
    ) -> model::Result<Vec<contracts::containers::Container>> {
        if kind != contracts::containers::Kind::Bucket {
            return Ok(Vec::new());
        }
        Ok(vec![contracts::containers::Container {
            kind: contracts::containers::Kind::Bucket,
            id: self.bucket.to_owned(),
            name: self.bucket.to_owned(),
            dataset: self.dataset.0,
            revision: 1,
            slot: 0,
            read_only: false,
            creation_token: None,
        }])
    }

    fn create(
        &self,
        _: contracts::containers::Create,
    ) -> model::Result<contracts::containers::Container> {
        Err(Error::InvalidArgument(self.directory_error.into()))
    }

    fn delete(&self, _: contracts::containers::Kind, _: &str, _: u64) -> model::Result<()> {
        Err(Error::InvalidArgument(self.directory_error.into()))
    }

    fn enter(&self, _: DatasetId) -> model::Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }

    fn bucket(&self, name: &str) -> model::Result<DatasetId> {
        (name == self.bucket)
            .then_some(self.dataset)
            .ok_or(Error::NotFound)
    }
}

impl s3::CredentialProvider for S3Fixture {
    fn lookup<'life0, 'life1, 'async_trait>(
        &'life0 self,
        access_key: &'life1 str,
    ) -> Pin<
        Box<
            dyn Future<Output = model::Result<Option<s3::SigningCredential>>> + Send + 'async_trait,
        >,
    >
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let matched = access_key == self.access_key;
        let secret_key = self.secret_key;
        let key = self.access_key;
        Box::pin(std::future::ready(Ok(matched.then(|| {
            s3::SigningCredential {
                secret_key: secret_key.into(),
                session_token: None,
                expires_at: None,
                principal: format!("user:{key}"),
            }
        }))))
    }

    fn authorize<'life0, 'life1, 'life2, 'life3, 'life4, 'async_trait>(
        &'life0 self,
        access_key: &'life1 str,
        _: Option<&'life2 str>,
        _: &'life3 str,
        _: &'life4 str,
    ) -> Pin<Box<dyn Future<Output = model::Result<bool>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        'life3: 'async_trait,
        'life4: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(std::future::ready(Ok(access_key == self.access_key)))
    }
}

impl S3Fixture {
    fn make_request<T>(&self, input: T, method: http::Method, path: &str) -> S3Request<T> {
        let uri = path
            .parse::<http::Uri>()
            .unwrap_or_else(|_| http::Uri::from_static("/"));
        S3Request {
            input,
            method,
            uri,
            headers: http::HeaderMap::new(),
            extensions: http::Extensions::new(),
            credentials: Some(Credentials {
                access_key: self.access_key.into(),
                secret_key: self.secret_key.into(),
            }),
            region: None,
            service: Some("s3".into()),
            trailing_headers: None,
        }
    }

    pub fn gateway(
        self,
        workers: usize,
        max_active: usize,
        reserve: Option<Arc<s3::MemoryReserve>>,
    ) -> Result<s3::Gateway> {
        let objects = Arc::new(MemObjects::new());
        let parts = Arc::new(MemObjects::new());
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let mut cfg = s3::Config::new(s3::PersistentState { tables, parts }, Arc::new(self));
        cfg.security.credential_provider = Some(Arc::new(self));
        cfg.limits.storage_workers = workers;
        cfg.limits.read_workers = workers;
        cfg.limits.max_active_requests = max_active;
        cfg.admission.memory_reserve = reserve;
        Ok(s3::Gateway::new(objects, cfg)?)
    }

    pub async fn put(self, gateway: &s3::Gateway, key: &str, payload: Bytes) -> Result<()> {
        let input = PutObjectInput::builder()
            .bucket(self.bucket.to_owned())
            .key(key.to_owned())
            .content_length(Some(payload.len() as i64))
            .body(Some(StreamingBlob::from(payload)))
            .build()?;
        let mut req =
            self.make_request(input, http::Method::PUT, &format!("/{}/{key}", self.bucket));
        s3::authenticate_in_process(
            gateway,
            &mut req,
            self.bucket,
            contracts::iam_actions::s3::PUT_OBJECT,
        )
        .await?;
        gateway.put_object(req).await?;
        Ok(())
    }

    pub async fn get(self, gateway: &s3::Gateway, key: &str) -> Result<StreamingBlob> {
        let input = GetObjectInput::builder()
            .bucket(self.bucket.to_owned())
            .key(key.to_owned())
            .build()?;
        let mut req =
            self.make_request(input, http::Method::GET, &format!("/{}/{key}", self.bucket));
        s3::authenticate_in_process(
            gateway,
            &mut req,
            self.bucket,
            contracts::iam_actions::s3::GET_OBJECT,
        )
        .await?;
        gateway
            .get_object(req)
            .await?
            .output
            .body
            .ok_or_else(|| "missing s3 get_object body".into())
    }

    pub async fn drain(self, gateway: &s3::Gateway, key: &str, len: usize) -> Result<usize> {
        let mut body = self.get(gateway, key).await?;
        let mut total = 0;
        while let Some(chunk) = body.next().await {
            total += chunk?.len();
        }
        if total != len {
            return Err("s3 get_object byte count mismatch".into());
        }
        Ok(total)
    }
}
