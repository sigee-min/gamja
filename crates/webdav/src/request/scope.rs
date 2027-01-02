use super::{State, body};
use crate::FileKind;
use auth::user::storage::{Binding, Node};
use contracts::files::FilesError;
use model::{Error, Result};
use parking_lot::Mutex;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Debug)]
pub(crate) struct Destination {
    pub(crate) path: String,
    pub(crate) existing: Option<Node>,
}

/// The request operation before its headers and storage context are resolved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OperationKind {
    Read,
    Inspect,
    Put,
    Mutate,
    Delete,
    Copy,
    Move,
    Lock,
}

impl OperationKind {
    pub(super) fn is_write(self) -> bool {
        !matches!(self, Self::Read | Self::Inspect)
    }

    pub(super) fn has_destination(self) -> bool {
        matches!(self, Self::Copy | Self::Move)
    }

    pub(super) fn resolve(
        self,
        headers: &http::HeaderMap,
        destination: Option<Destination>,
        collection_epoch: Option<u64>,
    ) -> Result<WebdavOperation> {
        match self {
            Self::Read => Ok(WebdavOperation::Read),
            Self::Inspect => Ok(WebdavOperation::Inspect),
            Self::Put => Ok(WebdavOperation::Put {
                content_type: headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("application/octet-stream")
                    .into(),
            }),
            Self::Mutate => Ok(WebdavOperation::Mutate),
            Self::Delete => Ok(WebdavOperation::Delete),
            Self::Copy => Ok(WebdavOperation::Copy {
                destination: destination
                    .ok_or(Error::InvalidArgument("Destination required".into()))?,
                collection_epoch,
                recursive: headers.get("depth").is_none_or(|v| v != "0"),
            }),
            Self::Move => Ok(WebdavOperation::Move {
                destination: destination
                    .ok_or(Error::InvalidArgument("Destination required".into()))?,
                collection_epoch,
            }),
            Self::Lock => Ok(WebdavOperation::Lock),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum WebdavOperation {
    Read,
    Inspect,
    Put {
        content_type: String,
    },
    Mutate,
    Delete,
    Copy {
        destination: Destination,
        collection_epoch: Option<u64>,
        recursive: bool,
    },
    Move {
        destination: Destination,
        collection_epoch: Option<u64>,
    },
    Lock,
}

impl WebdavOperation {
    pub(crate) fn is_put(&self) -> bool {
        matches!(self, Self::Put { .. })
    }

    pub(crate) fn content_type(&self) -> &str {
        match self {
            Self::Put { content_type } => content_type,
            _ => "application/octet-stream",
        }
    }

    pub(crate) fn destination(&self) -> Option<&Destination> {
        match self {
            Self::Copy { destination, .. } | Self::Move { destination, .. } => Some(destination),
            _ => None,
        }
    }

    pub(crate) fn collection_epoch(&self) -> Option<u64> {
        match self {
            Self::Copy {
                collection_epoch, ..
            }
            | Self::Move {
                collection_epoch, ..
            } => *collection_epoch,
            _ => None,
        }
    }

    pub(crate) fn target_version_for(&self, target_path: &str) -> Option<String> {
        self.destination()
            .filter(|dest| dest.path == target_path)
            .and_then(|dest| dest.existing.as_ref())
            .map(|node| node.version.clone())
    }

    pub(crate) fn should_copy_collection(
        &self,
        target_path: &str,
        source_node: Option<&Node>,
    ) -> bool {
        matches!(self, Self::Copy { destination, .. } if destination.path == target_path)
            && FileKind::of_opt(source_node).is_some_and(FileKind::is_dir)
    }

    pub(crate) fn is_deferred_destination(&self, path: &str) -> bool {
        let Some(Destination {
            path: target,
            existing: Some(node),
        }) = self.destination()
        else {
            return false;
        };
        path == target
            || (FileKind::of(node).is_dir()
                && path
                    .strip_prefix(target.as_str())
                    .is_some_and(|rest| rest.starts_with('/')))
    }

    pub(crate) fn is_deferred_lock_destination(&self, path: &str) -> bool {
        self.destination()
            .is_some_and(|dest| dest.path == path && dest.existing.is_some())
    }
}

#[derive(Clone, Debug)]
enum LifecyclePhase {
    ReceivingBody,
    Ready,
    Published(Node),
    CollectionCompleted,
    Conflicted,
    Cancelled,
}

struct LifecycleState {
    phase: LifecyclePhase,
    conflict: Option<ConflictKind>,
}

/// Which [`model::Error::Conflict`] the filesystem port reported, decoded through the shared
/// [`FilesError`] sentinel codec so the HTTP status reflects the real cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConflictKind {
    /// The name already exists.
    Exists,
    /// A directory still has children.
    NotEmpty,
    /// The node changed between lookup and commit (lost race with another writer).
    Stale,
    /// Any other conflict.
    Other,
}

impl ConflictKind {
    pub(crate) fn of(error: &Error) -> Option<Self> {
        let Error::Conflict(_) = error else {
            return None;
        };
        Some(match FilesError::from(error.duplicate()) {
            FilesError::Exists => Self::Exists,
            FilesError::NotEmpty => Self::NotEmpty,
            FilesError::Stale => Self::Stale,
            _ => Self::Other,
        })
    }
}

pub(crate) struct Scope {
    pub(crate) state: Arc<State>,
    pub(crate) auth: Arc<auth::webdav::Context>,
    pub(crate) share: String,
    pub(crate) binding: Arc<Binding>,
    binding_id: Arc<str>,
    pub(crate) source: String,
    pub(crate) source_node: Option<Node>,
    pub(crate) operation: WebdavOperation,
    pub(crate) cancel_signal: AtomicBool,
    lifecycle: Mutex<LifecycleState>,
    _mutation: Arc<body::Mutation>,
}

impl Scope {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        state: Arc<State>,
        auth: Arc<auth::webdav::Context>,
        share: String,
        binding: Arc<Binding>,
        source: String,
        source_node: Option<Node>,
        operation: WebdavOperation,
        mutation: Arc<body::Mutation>,
    ) -> Self {
        let binding_id = Arc::from(binding.id.as_str());
        Self {
            state,
            auth,
            share,
            binding,
            binding_id,
            source,
            source_node,
            operation,
            cancel_signal: AtomicBool::new(false),
            lifecycle: Mutex::new(LifecycleState {
                phase: LifecyclePhase::ReceivingBody,
                conflict: None,
            }),
            _mutation: mutation,
        }
    }

    pub(crate) fn binding_id(&self) -> Arc<str> {
        Arc::clone(&self.binding_id)
    }

    pub(crate) fn cancel(&self) {
        self.cancel_signal.store(true, Ordering::Release);
        self.lifecycle.lock().phase = LifecyclePhase::Cancelled;
    }

    pub(crate) fn complete_body(&self) -> bool {
        let mut lc = self.lifecycle.lock();
        if matches!(lc.phase, LifecyclePhase::ReceivingBody) {
            lc.phase = LifecyclePhase::Ready;
            true
        } else {
            false
        }
    }

    pub(crate) fn is_body_complete(&self) -> bool {
        matches!(
            self.lifecycle.lock().phase,
            LifecyclePhase::Ready
                | LifecyclePhase::Published(_)
                | LifecyclePhase::CollectionCompleted
        )
    }

    /// Record a filesystem conflict: blocks further commits of this request and keeps the
    /// latest conflict cause for the response status.
    pub(crate) fn mark_conflict(&self, kind: ConflictKind) {
        let mut lc = self.lifecycle.lock();
        if matches!(
            lc.phase,
            LifecyclePhase::ReceivingBody | LifecyclePhase::Ready | LifecyclePhase::Conflicted
        ) {
            lc.phase = LifecyclePhase::Conflicted;
        }
        lc.conflict = Some(kind);
    }

    /// The latest conflict cause, if the filesystem reported one.
    pub(crate) fn conflict(&self) -> Option<ConflictKind> {
        self.lifecycle.lock().conflict
    }

    pub(crate) fn complete_collection(&self) -> bool {
        let mut lc = self.lifecycle.lock();
        if matches!(lc.phase, LifecyclePhase::Ready) {
            lc.phase = LifecyclePhase::CollectionCompleted;
            true
        } else {
            false
        }
    }

    pub(crate) fn is_collection_copy_done(&self, path: &str) -> bool {
        matches!(self.operation, WebdavOperation::Copy { .. })
            && matches!(
                self.lifecycle.lock().phase,
                LifecyclePhase::CollectionCompleted
            )
            && path == self.source
    }

    pub(crate) fn published_node(&self) -> Option<Node> {
        match &self.lifecycle.lock().phase {
            LifecyclePhase::Published(node) => Some(node.clone()),
            _ => None,
        }
    }

    pub(crate) fn publish_node(&self, node: Node) -> bool {
        let mut lc = self.lifecycle.lock();
        if matches!(lc.phase, LifecyclePhase::Ready) {
            lc.phase = LifecyclePhase::Published(node);
            true
        } else {
            false
        }
    }

    pub(crate) fn allowed(&self, path: &str, action: &str) -> bool {
        self.auth.permissions.allows(&self.share, path, action)
    }

    pub(crate) fn check(&self, path: &str, action: &str) -> Result<()> {
        if !self.allowed(path, action) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
