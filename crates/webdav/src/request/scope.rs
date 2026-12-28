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

    pub(crate) fn is_read_attachment(&self) -> bool {
        matches!(self, Self::Read)
    }

    pub(crate) fn is_delete(&self) -> bool {
        matches!(self, Self::Delete)
    }

    pub(crate) fn is_copy(&self) -> bool {
        matches!(self, Self::Copy { .. })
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

    pub(crate) fn is_recursive_copy(&self) -> bool {
        matches!(
            self,
            Self::Copy {
                recursive: true,
                ..
            }
        )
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

struct RequestLifecycle {
    phase: Mutex<LifecyclePhase>,
    cancel_signal: AtomicBool,
}

impl RequestLifecycle {
    fn receiving_body() -> Self {
        Self {
            phase: Mutex::new(LifecyclePhase::ReceivingBody),
            cancel_signal: AtomicBool::new(false),
        }
    }

    fn complete_body(&self) -> bool {
        let mut phase = self.phase.lock();
        if matches!(&*phase, LifecyclePhase::ReceivingBody) {
            *phase = LifecyclePhase::Ready;
            true
        } else {
            false
        }
    }

    fn publish(&self, node: Node) -> bool {
        let mut phase = self.phase.lock();
        if matches!(&*phase, LifecyclePhase::Ready) {
            *phase = LifecyclePhase::Published(node);
            true
        } else {
            false
        }
    }

    fn complete_collection(&self) -> bool {
        let mut phase = self.phase.lock();
        if matches!(&*phase, LifecyclePhase::Ready) {
            *phase = LifecyclePhase::CollectionCompleted;
            true
        } else {
            false
        }
    }

    fn mark_conflict(&self) {
        let mut phase = self.phase.lock();
        if matches!(
            &*phase,
            LifecyclePhase::ReceivingBody | LifecyclePhase::Ready | LifecyclePhase::Conflicted
        ) {
            *phase = LifecyclePhase::Conflicted;
        }
    }

    fn cancel(&self) {
        self.cancel_signal.store(true, Ordering::Release);
        *self.phase.lock() = LifecyclePhase::Cancelled;
    }

    fn cancel_signal(&self) -> &AtomicBool {
        &self.cancel_signal
    }

    fn is_body_complete(&self) -> bool {
        matches!(
            &*self.phase.lock(),
            LifecyclePhase::Ready
                | LifecyclePhase::Published(_)
                | LifecyclePhase::CollectionCompleted
        )
    }

    fn is_collection_done(&self) -> bool {
        matches!(&*self.phase.lock(), LifecyclePhase::CollectionCompleted)
    }

    fn published_node(&self) -> Option<Node> {
        match &*self.phase.lock() {
            LifecyclePhase::Published(node) => Some(node.clone()),
            _ => None,
        }
    }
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

pub(crate) struct ScopeParams {
    pub(crate) state: Arc<State>,
    pub(crate) auth: Arc<auth::webdav::Context>,
    pub(crate) share: String,
    pub(crate) binding: Arc<Binding>,
    pub(crate) source: String,
    pub(crate) source_node: Option<Node>,
    pub(crate) operation: WebdavOperation,
    pub(crate) mutation: Arc<body::Mutation>,
}

pub(crate) struct Scope {
    state: Arc<State>,
    auth: Arc<auth::webdav::Context>,
    share: String,
    binding: Arc<Binding>,
    source: String,
    source_node: Option<Node>,
    operation: WebdavOperation,
    lifecycle: RequestLifecycle,
    conflict: Mutex<Option<ConflictKind>>,
    _mutation: Arc<body::Mutation>,
}

impl Scope {
    pub(crate) fn new(params: ScopeParams) -> Self {
        Self {
            state: params.state,
            auth: params.auth,
            share: params.share,
            binding: params.binding,
            source: params.source,
            source_node: params.source_node,
            operation: params.operation,
            lifecycle: RequestLifecycle::receiving_body(),
            conflict: Mutex::new(None),
            _mutation: params.mutation,
        }
    }

    pub(crate) fn state(&self) -> &Arc<State> {
        &self.state
    }

    pub(crate) fn auth(&self) -> &Arc<auth::webdav::Context> {
        &self.auth
    }

    pub(crate) fn share(&self) -> &str {
        &self.share
    }

    pub(crate) fn binding(&self) -> &Arc<Binding> {
        &self.binding
    }

    pub(crate) fn source(&self) -> &str {
        &self.source
    }

    pub(crate) fn source_node(&self) -> Option<&Node> {
        self.source_node.as_ref()
    }

    pub(crate) fn operation(&self) -> &WebdavOperation {
        &self.operation
    }

    pub(crate) fn cancel(&self) {
        self.lifecycle.cancel();
    }

    pub(crate) fn cancel_signal(&self) -> &AtomicBool {
        self.lifecycle.cancel_signal()
    }

    pub(crate) fn complete_body(&self) -> bool {
        self.lifecycle.complete_body()
    }

    pub(crate) fn is_body_complete(&self) -> bool {
        self.lifecycle.is_body_complete()
    }

    /// Record a filesystem conflict: blocks further commits of this request and keeps the
    /// latest conflict cause for the response status.
    pub(crate) fn mark_conflict(&self, kind: ConflictKind) {
        self.lifecycle.mark_conflict();
        *self.conflict.lock() = Some(kind);
    }

    /// The latest conflict cause, if the filesystem reported one.
    pub(crate) fn conflict(&self) -> Option<ConflictKind> {
        *self.conflict.lock()
    }

    pub(crate) fn complete_collection(&self) -> bool {
        self.lifecycle.complete_collection()
    }

    pub(crate) fn is_collection_copy_done(&self, path: &str) -> bool {
        self.operation.is_copy() && self.lifecycle.is_collection_done() && path == self.source
    }

    pub(crate) fn published_node(&self) -> Option<Node> {
        self.lifecycle.published_node()
    }

    pub(crate) fn publish_node(&self, node: Node) -> bool {
        self.lifecycle.publish(node)
    }

    pub(crate) fn deferred_destination(&self, path: &str) -> bool {
        self.operation.is_deferred_destination(path)
    }

    pub(crate) fn is_deferred_lock_destination(&self, path: &str) -> bool {
        self.operation.is_deferred_lock_destination(path)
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
