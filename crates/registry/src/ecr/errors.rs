use crate::{
    storage::RepoError,
    wire::{Error as WireError, Reply},
};
use bytes::Bytes;
use http::{HeaderValue, Response};
use http_body_util::{BodyExt, Full};
use serde_json::json;

pub const ECR_CONTENT_TYPE: &str = "application/x-amz-json-1.1";

/// Standard AWS ECR JSON 1.1 error codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EcrErrorCode {
    RepositoryNotFoundException,
    RepositoryAlreadyExistsException,
    RepositoryNotEmptyException,
    ImageNotFoundException,
    ImageTagAlreadyExistsException,
    InvalidParameterException,
    LayersNotFoundException,
    AccessDeniedException,
    UnrecognizedClientException,
    LimitExceededException,
    UnsupportedOperation,
    ServerException,
}

impl EcrErrorCode {
    const fn as_str(self) -> &'static str {
        match self {
            Self::RepositoryNotFoundException => "RepositoryNotFoundException",
            Self::RepositoryAlreadyExistsException => "RepositoryAlreadyExistsException",
            Self::RepositoryNotEmptyException => "RepositoryNotEmptyException",
            Self::ImageNotFoundException => "ImageNotFoundException",
            Self::ImageTagAlreadyExistsException => "ImageTagAlreadyExistsException",
            Self::InvalidParameterException => "InvalidParameterException",
            Self::LayersNotFoundException => "LayersNotFoundException",
            Self::AccessDeniedException => "AccessDeniedException",
            Self::UnrecognizedClientException => "UnrecognizedClientException",
            Self::LimitExceededException => "LimitExceededException",
            Self::UnsupportedOperation => "UnsupportedOperation",
            Self::ServerException => "ServerException",
        }
    }

    const fn status(self) -> u16 {
        match self {
            Self::ServerException => 500,
            _ => 400,
        }
    }
}

/// Wire-ready AWS ECR JSON 1.1 error.
#[derive(Clone, Debug)]
pub struct EcrError {
    pub(crate) code: EcrErrorCode,
    pub(crate) message: String,
}

impl EcrError {
    pub(crate) fn new(code: EcrErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub(crate) fn repository_not_found(repo: &str) -> Self {
        Self::new(
            EcrErrorCode::RepositoryNotFoundException,
            format!("The repository with name '{repo}' does not exist in the registry"),
        )
    }

    pub(crate) fn repository_already_exists(repo: &str) -> Self {
        Self::new(
            EcrErrorCode::RepositoryAlreadyExistsException,
            format!("The repository with name '{repo}' already exists in the registry"),
        )
    }

    pub(crate) fn repository_not_empty(repo: &str) -> Self {
        Self::new(
            EcrErrorCode::RepositoryNotEmptyException,
            format!(
                "The repository with name '{repo}' in registry cannot be deleted because it still contains images"
            ),
        )
    }

    pub(crate) fn image_not_found(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::ImageNotFoundException, detail)
    }

    pub(crate) fn image_tag_already_exists(tag: &str, repo: &str) -> Self {
        Self::new(
            EcrErrorCode::ImageTagAlreadyExistsException,
            format!(
                "The image tag '{tag}' already exists in the '{repo}' repository and cannot be overwritten because the repository is immutable"
            ),
        )
    }

    pub(crate) fn invalid_parameter(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::InvalidParameterException, detail)
    }

    pub(crate) fn layers_not_found(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::LayersNotFoundException, detail)
    }

    pub fn access_denied(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::AccessDeniedException, detail)
    }

    pub fn unrecognized_client(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::UnrecognizedClientException, detail)
    }

    pub(crate) fn limit_exceeded(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::LimitExceededException, detail)
    }

    pub(crate) fn unsupported_operation(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::UnsupportedOperation, detail)
    }

    pub fn server(detail: impl Into<String>) -> Self {
        Self::new(EcrErrorCode::ServerException, detail)
    }

    pub(crate) fn response(&self) -> Reply {
        let body = serde_json::to_vec(&json!({
            "__type": self.code.as_str(),
            "message": self.message,
        }))
        .unwrap_or_else(|_| {
            br#"{"__type":"ServerException","message":"internal serialization error"}"#.to_vec()
        });
        ecr_reply(self.code.status(), body)
    }
}

pub(crate) fn ecr_reply(status: u16, bytes: Vec<u8>) -> Reply {
    let mut response = Response::new(
        Full::new(Bytes::from(bytes))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    response
        .headers_mut()
        .insert("content-type", HeaderValue::from_static(ECR_CONTENT_TYPE));
    response
}

impl From<WireError> for EcrError {
    fn from(err: WireError) -> Self {
        match err.code {
            "MANIFEST_BLOB_UNKNOWN" | "BLOB_UNKNOWN" => Self::layers_not_found(err.message),
            "MANIFEST_INVALID" | "DIGEST_INVALID" | "NAME_INVALID" | "SIZE_INVALID" => {
                Self::invalid_parameter(err.message)
            }
            "MANIFEST_UNKNOWN" => Self::image_not_found(err.message),
            "NAME_UNKNOWN" => Self::new(EcrErrorCode::RepositoryNotFoundException, err.message),
            "UNAUTHORIZED" => Self::unrecognized_client(err.message),
            "DENIED" => Self::access_denied(err.message),
            "TOOMANYREQUESTS" => Self::limit_exceeded(err.message),
            _ if err.status == 413 => Self::limit_exceeded(err.message),
            _ if (400..500).contains(&err.status) => Self::invalid_parameter(err.message),
            _ => Self::server(err.message),
        }
    }
}

pub(crate) fn map_repo_err(repo: &str, err: RepoError) -> EcrError {
    match err {
        RepoError::NotFound => EcrError::repository_not_found(repo),
        RepoError::AlreadyExists => EcrError::repository_already_exists(repo),
        RepoError::NotEmpty => EcrError::repository_not_empty(repo),
        RepoError::Storage(wire) => wire.into(),
    }
}
