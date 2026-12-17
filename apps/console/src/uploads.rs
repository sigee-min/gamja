//! Stateless remote resumable web uploads over `s3::multipart::web::Uploads` backed by
//! `ObjectClient("user")`, `ObjectClient("tenant:web-multipart-parts")`,
//! `PlatformTableClient` (`_gamja.s3.*`), and `CatalogClient`.

use crate::user_storage::uploads::{Body, Command, Uploads, Work};
use contracts::{
    ObjectService,
    containers::{Container, Directory},
};
use model::{DatasetId, Error, Result};
use s3::multipart::web::{StreamingBlob, Target};
use std::sync::Arc;

pub struct RemoteUploads {
    catalog: Arc<dyn Directory>,
    objects: Arc<dyn ObjectService>,
    engine: s3::multipart::web::Uploads,
    max: u64,
}

impl RemoteUploads {
    pub fn new(
        catalog: Arc<dyn Directory>,
        objects: Arc<dyn ObjectService>,
        engine: s3::multipart::web::Uploads,
        max: u64,
    ) -> Self {
        Self {
            catalog,
            objects,
            engine,
            max,
        }
    }

    fn resolve(&self, q: &Command) -> Result<Container> {
        self.catalog
            .containers(q.kind)?
            .into_iter()
            .find(|c| c.id == q.share || c.name == q.share)
            .ok_or(Error::NotFound)
    }

    fn target(&self, owner: String, q: &Command) -> Result<Target> {
        let c = self.resolve(q)?;
        if c.read_only {
            return Err(Error::Unauthorized);
        }
        let lease = Arc::from(self.catalog.enter(DatasetId(c.dataset))?);
        let current = self.resolve(q)?;
        if current.dataset != c.dataset {
            return Err(Error::Conflict("container changed".into()));
        }
        Ok(Target {
            namespace: format!("web:{}:{}:{}", q.kind.prefix(), c.name, c.dataset),
            dataset: c.dataset,
            key: q.path.clone(),
            owner,
            lease: Some(lease),
        })
    }
}

fn map_err(e: s3::multipart::web::UploadError) -> Error {
    match e.code().as_str() {
        "NoSuchUpload" | "NoSuchKey" => Error::NotFound,
        "AccessDenied" => Error::Unauthorized,
        "PreconditionFailed" | "OperationAborted" | "ConditionalRequestConflict" => {
            Error::Conflict("upload or target changed".into())
        }
        "SlowDown" | "ServiceUnavailable" => {
            Error::ResourceExhausted("upload capacity unavailable".into())
        }
        "BadDigest" | "InvalidArgument" | "InvalidPart" | "IncompleteBody" | "EntityTooLarge" => {
            Error::InvalidArgument("invalid upload data or checksum".into())
        }
        _ => Error::backend(e),
    }
}

impl Uploads for RemoteUploads {
    fn max_bytes(&self) -> u64 {
        self.max
    }

    fn command(&self, owner: String, q: Command) -> Work<serde_json::Value> {
        let target = self.target(owner, &q);
        let engine = self.engine.clone();
        let objects = self.objects.clone();
        let max = self.max;
        Box::pin(async move {
            let target = target?;
            let id = || {
                q.id.as_deref()
                    .ok_or(Error::InvalidArgument("upload ID required".into()))
            };
            match q.operation.as_str() {
                "begin" => {
                    let source = q
                        .source
                        .ok_or(Error::InvalidArgument("source metadata required".into()))?;
                    if source.size > max {
                        return Err(Error::InvalidArgument("file exceeds upload limit".into()));
                    }
                    s3::object::console_upload_metadata(&source.content_type)?;
                    let ds = DatasetId(target.dataset);
                    let key = target.key.clone();
                    let expected = q.expected_version;
                    let held = target.lease.clone();
                    let expected = tokio::task::spawn_blocking(move || {
                        let _lease = held;
                        match (objects.head_object(ds, &key), expected) {
                            (Err(Error::NotFound), None) => Ok(None),
                            (Ok(o), Some(expected)) => {
                                let version = if let model::ObjectReference::File(f) = &o.reference
                                {
                                    format!("{}:{}:{}", f.inode, f.generation, f.change)
                                } else {
                                    o.version.to_string()
                                };
                                if version != expected {
                                    return Err(Error::Conflict(
                                        "target changed before upload".into(),
                                    ));
                                }
                                Ok(Some(o.version))
                            }
                            (Ok(_), None) | (Err(Error::NotFound), Some(_)) => Err(
                                Error::Conflict("target already exists or was removed".into()),
                            ),
                            (Err(e), _) => Err(e),
                        }
                    })
                    .await
                    .map_err(|_| {
                        Error::ResourceExhausted("upload metadata worker failed".into())
                    })??;
                    let session = engine
                        .begin(target, source, expected)
                        .await
                        .map_err(map_err)?;
                    Ok(serde_json::json!({ "session": session }))
                }
                "list" => {
                    let page = engine.sessions(target, q.after).await.map_err(map_err)?;
                    serde_json::to_value(page).map_err(Error::backend)
                }
                "status" => {
                    let page = engine
                        .status(target, id()?, q.after_part.unwrap_or(0))
                        .await
                        .map_err(map_err)?;
                    serde_json::to_value(page).map_err(Error::backend)
                }
                "complete" => {
                    engine
                        .complete(
                            target,
                            id()?,
                            q.sha256
                                .clone()
                                .ok_or(Error::InvalidArgument("file SHA-256 required".into()))?,
                        )
                        .await
                        .map_err(map_err)?;
                    Ok(serde_json::json!({ "accepted": true }))
                }
                "abort" => {
                    engine.abort(target, id()?).await.map_err(map_err)?;
                    Ok(serde_json::json!({ "ok": true }))
                }
                _ => Err(Error::InvalidArgument("invalid upload operation".into())),
            }
        })
    }

    fn part(
        &self,
        owner: String,
        q: Command,
        number: i32,
        length: u64,
        checksum: String,
        body: Body,
    ) -> Work<contracts::uploads::Part> {
        let target = self.target(owner, &q);
        let engine = self.engine.clone();
        Box::pin(async move {
            let target = target?;
            engine
                .part(
                    target,
                    q.id.as_deref()
                        .ok_or(Error::InvalidArgument("upload ID required".into()))?,
                    number,
                    length,
                    checksum,
                    StreamingBlob::wrap(body),
                )
                .await
                .map_err(map_err)
        })
    }
}
