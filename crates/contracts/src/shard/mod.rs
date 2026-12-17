//! Coarse owner calls. A read body owns one immutable selected version; it is consumed once.
use crate::frames::FrameSink;
use model::{DatasetId, ObjectCondition, ObjectInfo, ObjectPage, ObjectVersion, Result};
use std::io::{Read, Write};
#[derive(Clone, Copy, Debug)]
pub struct ReadRequest<'a> {
    pub dataset: DatasetId,
    pub key: &'a str,
    pub expected_version: Option<ObjectVersion>,
}
pub struct ReadReply {
    pub object: ObjectInfo,
    pub body: Box<dyn ReadBody>,
}
/// Single-use handle owning an immutable, version-pinned object body selected by a shard read.
///
/// Consumed once via either [`ReadBody::copy`] (generic `Write` streaming) or, when
/// [`ReadBody::supports_frames`] returns `true`, zero-copy [`ReadBody::frames`] delivery
/// into a [`FrameSink`].
pub trait ReadBody: Send {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()>;
    fn supports_frames(&self) -> bool {
        false
    }
    fn frames(
        self: Box<Self>,
        _offset: u64,
        _length: u64,
        _sink: &mut dyn FrameSink,
    ) -> Result<()> {
        Err(model::Error::InvalidArgument(
            "owned frames unavailable".into(),
        ))
    }
}
pub enum Command<'a> {
    Put {
        dataset: DatasetId,
        key: &'a str,
        input: &'a mut dyn Read,
        condition: ObjectCondition,
        metadata: &'a [u8],
    },
    PutBytes {
        dataset: DatasetId,
        key: &'a str,
        input: &'a [u8],
        condition: ObjectCondition,
        metadata: &'a [u8],
    },
    PutVerifiedBuffered {
        dataset: DatasetId,
        key: &'a str,
        input: crate::puts::VerifiedBufferedPut,
        condition: ObjectCondition,
        metadata: &'a [u8],
    },
    Delete {
        dataset: DatasetId,
        key: &'a str,
        condition: ObjectCondition,
    },
    Rename {
        dataset: DatasetId,
        source: &'a str,
        target: &'a str,
    },
    List {
        dataset: DatasetId,
        prefix: &'a str,
        after: Option<&'a str>,
        limit: usize,
    },
}
pub enum Reply {
    Object(ObjectInfo),
    Page(ObjectPage),
    Done,
}
/// Coarse shard-owner boundary for single-hop object reads and mutations.
///
/// Allows protocol adapters to open version-checked [`ReadReply`] handles and dispatch
/// [`Command`] mutations directly against the owning shard without redundant namespace
/// lookups. Thread-safe across concurrent protocol workers.
pub trait ShardService: Send + Sync {
    fn read(&self, request: ReadRequest<'_>) -> Result<ReadReply>;
    fn execute(&self, command: Command<'_>) -> Result<Reply>;
}

/// Local capability/fallback resolution. No namespace lookup is repeated by the returned body.
///
/// Backends that do not override [`crate::ObjectService::open_read`] (such as remote
/// `transport::ObjectClient`, generic `pool::storage::Storage`, and test fakes)
/// resolve metadata once via `head_object` and stream ranges via `RangeFallbackBody`.
pub fn open_local(
    objects: &std::sync::Arc<dyn crate::ObjectService>,
    request: ReadRequest<'_>,
) -> Result<ReadReply> {
    let reply = match objects.open_read(request.dataset, request.key) {
        Some(result) => result?,
        None => {
            let object = objects.head_object(request.dataset, request.key)?;
            range_reply(objects, object)
        }
    };
    validate_reply(reply, request)
}
/// Build a read reply for an already resolved immutable object reference.
/// The owning object service resolves the receipt through its approval journal
/// or durable Blob state without looking up the current namespace version.
pub fn range_reply(
    objects: &std::sync::Arc<dyn crate::ObjectService>,
    object: ObjectInfo,
) -> ReadReply {
    let frames = objects.verified_frames(&object).is_some();
    let body = Box::new(RangeFallbackBody {
        objects: objects.clone(),
        object: object.clone(),
        frames,
    });
    ReadReply { object, body }
}

fn validate_reply(reply: ReadReply, request: ReadRequest<'_>) -> Result<ReadReply> {
    if reply.object.dataset_id != request.dataset || reply.object.key != request.key {
        return Err(model::Error::Corruption(
            "read receiver returned another object".into(),
        ));
    }
    if request
        .expected_version
        .is_some_and(|version| version != reply.object.version)
    {
        return Err(model::Error::Conflict("read object version changed".into()));
    }
    Ok(reply)
}
pub fn read(
    objects: &std::sync::Arc<dyn crate::ObjectService>,
    request: ReadRequest<'_>,
) -> Result<ReadReply> {
    if let Some(owner) = objects.shard() {
        validate_reply(owner.read(request)?, request)
    } else {
        open_local(objects, request)
    }
}

/// Range-based [`ReadBody`] adapter for [`crate::ObjectService`] backends that return `None` from
/// `open_read` (e.g. remote `ObjectClient` using `get_range`, and
/// `pool::storage::Storage` exposing `verified_frames` without a single-shot `open_read` handle).
struct RangeFallbackBody {
    objects: std::sync::Arc<dyn crate::ObjectService>,
    object: ObjectInfo,
    frames: bool,
}
impl ReadBody for RangeFallbackBody {
    fn copy(self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        self.objects.get_range(&self.object, offset, length, output)
    }
    fn supports_frames(&self) -> bool {
        self.frames
    }
    fn frames(self: Box<Self>, offset: u64, length: u64, sink: &mut dyn FrameSink) -> Result<()> {
        self.objects
            .verified_frames(&self.object)
            .ok_or(model::Error::InvalidArgument(
                "verified read receiver unavailable".into(),
            ))?
            .get_range_frames(&self.object, offset, length, sink)
    }
}

