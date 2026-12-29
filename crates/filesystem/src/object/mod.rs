mod listing;
mod metadata;
mod pinned;
mod publish;
mod read;
mod stage;

pub(crate) use pinned::NativeReads;
pub(crate) use publish::check_condition;
pub(crate) use read::VersionBaseFramesRequest;

pub(crate) mod ledger;

/// Result of one staged publication. `New` reports whether it created or replaced the entry;
/// `Published` and `Replay` objects are already stamped with this call's [`::model::ObjectMutation`].
enum StageOutcome {
    New(
        contracts::files::FileAttributes,
        ::model::ChunkId,
        ::model::ObjectMutation,
        u64,
    ),
    Published {
        info: ::model::ObjectInfo,
        stored_bytes: u64,
    },
    Replay(::model::ObjectInfo),
}
pub(crate) use listing::{NativeListing, NativeListingNode};
