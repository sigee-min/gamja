//! Single authority for every table `Error::Conflict` sentinel crossing `:7000` and the
//! controller table catalog.
//!
//! Producers (table engine, agent table runtime, controller table catalog) build conflicts ONLY
//! through [`TableConflict`] (fixed texts) and the identifier-carrying constructors
//! [`partition_out_of_split_range`], [`branch_not_active`], [`table_name_exists_message`] and
//! [`table_id_exists_message`]. Consumers (gateways, pooled clients) classify what they receive
//! ONLY through [`TableConflictReason`] and [`is_partition_moved_error`].
//!
//! Every text is a byte-identical cross-process sentinel and must never change: older peers emit
//! exactly these texts (none of them has changed since it was introduced), so exact recognition
//! is also the legacy recognition. Texts that no producer of this vocabulary emits are reported as
//! [`TableConflictReason::Unavailable`] instead of being guessed from substrings.

use super::TableId;
use model::Error;
use std::fmt;

/// Prefix of the split-fence rejection emitted when a write lands outside the partition's active
/// (non-sealed) split range. Every agent version that fences a moved partition emits a `Conflict`
/// containing it.
pub const PARTITION_OUT_OF_SPLIT_RANGE: &str = "partition key out of active split range";

/// Split-fence rejection for `table_id` at fence `epoch`.
pub fn partition_out_of_split_range(table_id: TableId, epoch: u64) -> Error {
    Error::Conflict(
        format!("{PARTITION_OUT_OF_SPLIT_RANGE} for table {table_id} at epoch {epoch}").into(),
    )
}

/// Returns `true` when `error` is the table engine's split-fence rejection, i.e. the partition
/// moved/split and the caller must refresh its directory and retry once.
///
/// Only the engine's split-fence sentinel qualifies. Other `Conflict` texts that merely mention an
/// epoch (controller directory CAS, cold-tier manifests, stripe manifests) are not routing
/// rejections and must not trigger a directory refresh.
pub fn is_partition_moved_error(error: &Error) -> bool {
    matches!(error, Error::Conflict(msg) if msg.contains(PARTITION_OUT_OF_SPLIT_RANGE))
}

/// Engine rejection of a write against a branch that is not active (merged, dropped, sealed).
pub fn branch_not_active(branch_id: impl fmt::Display) -> Error {
    Error::Conflict(NamedConflict::BranchNotActive.render(branch_id).into())
}

/// Controller table-catalog rejection: a table named `name` already exists.
pub fn table_name_exists_message(name: impl fmt::Display) -> String {
    NamedConflict::TableNameExists.render(name)
}

/// Controller table-catalog rejection: a table with `id` already exists.
pub fn table_id_exists_message(id: TableId) -> String {
    NamedConflict::TableIdExists.render(id)
}

/// Prefix of the fail-closed `TableIdConflict` rejection: the single `TableId` catalog refuses to
/// bind `id` to `requested` because `holder` already owns it (no renumbering, no data rewrite).
pub const TABLE_ID_CONFLICT: &str = "TableIdConflict: ";

/// Table-id catalog rejection naming both owners of the contested `id`.
pub fn table_id_conflict(id: TableId, requested: &str, holder: &str) -> Error {
    Error::Conflict(
        NamedConflict::TableIdConflict
            .render(format_args!(
                "table ID {id} requested by '{requested}' is held by '{holder}'"
            ))
            .into(),
    )
}

/// Returns `true` when `error` is the catalog's fail-closed [`table_id_conflict`] rejection.
pub fn is_table_id_conflict(error: &Error) -> bool {
    matches!(error, Error::Conflict(msg) if msg.starts_with(TABLE_ID_CONFLICT))
}

/// Controller partition-directory compare-and-swap rejection: the directory is at `current`, not
/// the caller's `expected` epoch. A control-plane CAS race, never a routing rejection: it is not
/// recognized by [`is_partition_moved_error`] and gateways report it as
/// [`TableConflictReason::Unavailable`].
pub fn directory_epoch_mismatch_message(expected: u64, current: u64) -> String {
    format!("partition directory epoch mismatch: expected {expected}, current {current}")
}

/// Conditional split-fence owner-token mismatch: prevents stale unfencing or concurrent split
/// controllers from overwriting an active or committed fence.
pub fn split_fence_token_mismatch_error(expected: u64, actual: u64) -> Error {
    Error::Conflict(
        format!("split fence owner token mismatch: expected {expected}, actual {actual}").into(),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionCheck {
    Put,
    Update,
    Delete,
    TxPut,
    TxUpdate,
    TxDelete,
    TxConditionCheck,
}

macro_rules! table_conflicts {
    (
        fixed { $( $var:ident => $msg:literal, $reason:ident; )* }
        cond { $( $cvar:ident => $cmsg:literal; )* }
    ) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TableConflict {
            $( $var, )*
            Condition(ConditionCheck),
        }

        impl TableConflict {
            pub const ALL: [Self; 21] = [
                $( Self::$var, )*
                $( Self::Condition(ConditionCheck::$cvar), )*
            ];

            pub const fn message(self) -> &'static str {
                match self {
                    $( Self::$var => $msg, )*
                    $( Self::Condition(ConditionCheck::$cvar) => $cmsg, )*
                }
            }

            pub const fn reason(self) -> TableConflictReason {
                match self {
                    $( Self::$var => TableConflictReason::$reason, )*
                    Self::Condition(_) => TableConflictReason::ConditionFailed,
                }
            }

            pub fn from_message(message: &str) -> Option<Self> {
                Self::ALL.into_iter().find(|c| c.message() == message)
            }

            pub fn of(error: &Error) -> Option<Self> {
                match error {
                    Error::Conflict(message) => Self::from_message(message),
                    _ => None,
                }
            }
        }
    };
}

table_conflicts! {
    fixed {
        TableAlreadyExists => "table id or name already exists", ResourceInUse;
        TableSchemaMismatch => "table id already exists with a different schema", ResourceInUse;
        ImportSchemaMismatch => "import snapshot schema conflicts with existing table schema", ResourceInUse;
        ClientRequestTokenReused => "client_request_token reused with different transaction payload", IdempotencyMismatch;
        TxIdPreparedWithDifferentAction => "tx_id already prepared with different action", TransactionConflict;
        ItemLocked => "item locked by an in-flight prepared transaction", TransactionConflict;
        PreparedItemChanged => "prepared item changed before 2PC commit", TransactionConflict;
        TransactionAborted => "transaction already aborted", TransactionConflict;
        TransactionCommitted => "transaction already committed", TransactionConflict;
        SnapshotReleased => "write overlay snapshot already released", Unavailable;
        ReplicaIsFollower => "Tier 1 replica is a Follower; consistent reads must route to the active Primary", Unavailable;
        FollowerSkipsMaintenance => "follower replica skips table maintenance", Unavailable;
        StoreFencedOrDraining => "store is fenced or draining", Unavailable;
        ColdTierManifestEpochMismatch => "ColdVectorTier manifest epoch mismatch", Unavailable;
    }
    cond {
        Put => "conditional put check failed";
        Update => "conditional update check failed";
        Delete => "conditional delete check failed";
        TxPut => "transaction Put condition failed";
        TxUpdate => "transaction Update condition failed";
        TxDelete => "transaction Delete condition failed";
        TxConditionCheck => "transaction ConditionCheck failed";
    }
}

impl From<TableConflict> for Error {
    fn from(conflict: TableConflict) -> Self {
        Error::Conflict(conflict.message().into())
    }
}

/// Identifier-carrying conflict texts: `prefix + identifier + suffix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NamedConflict {
    PartitionOutOfSplitRange,
    BranchNotActive,
    TableNameExists,
    TableIdExists,
    TableIdConflict,
}

impl NamedConflict {
    const ALL: [Self; 5] = [
        Self::PartitionOutOfSplitRange,
        Self::BranchNotActive,
        Self::TableNameExists,
        Self::TableIdExists,
        Self::TableIdConflict,
    ];

    const fn shape(self) -> (&'static str, &'static str) {
        match self {
            // Text: `{PARTITION_OUT_OF_SPLIT_RANGE} for table {id} at epoch {epoch}`.
            Self::PartitionOutOfSplitRange => (PARTITION_OUT_OF_SPLIT_RANGE, ""),
            Self::BranchNotActive => ("branch '", "' is not active"),
            Self::TableNameExists => ("table '", "' already exists"),
            Self::TableIdExists => ("table ID ", " already exists"),
            Self::TableIdConflict => (TABLE_ID_CONFLICT, ""),
        }
    }

    const fn reason(self) -> TableConflictReason {
        match self {
            Self::PartitionOutOfSplitRange => TableConflictReason::Unavailable,
            Self::BranchNotActive
            | Self::TableNameExists
            | Self::TableIdExists
            | Self::TableIdConflict => TableConflictReason::ResourceInUse,
        }
    }

    fn render(self, identifier: impl fmt::Display) -> String {
        let (prefix, suffix) = self.shape();
        format!("{prefix}{identifier}{suffix}")
    }

    fn recognize(message: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|named| {
            let (prefix, suffix) = named.shape();
            message
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_suffix(suffix))
                .is_some_and(|identifier| !identifier.is_empty() || suffix.is_empty())
        })
    }
}

/// Typed reason of a table `Conflict` arriving over the wire (consumer vocabulary). Single
/// classification authority for every gateway that maps table conflicts onto a client protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableConflictReason {
    /// The named table/branch/resource already exists or is not in a usable state.
    ResourceInUse,
    /// A `client_request_token` was reused with a different payload.
    IdempotencyMismatch,
    /// A condition expression evaluated false.
    ConditionFailed,
    /// The item is locked by, or already bound to, another 2PC transaction.
    TransactionConflict,
    /// Transient replica/lifecycle/routing state rejected the request (retryable), or the text is
    /// not part of this vocabulary.
    Unavailable,
}

impl TableConflictReason {
    /// Exact recognition of a table conflict text; `None` when no producer of this vocabulary
    /// emits it.
    pub fn recognize(message: &str) -> Option<Self> {
        TableConflict::from_message(message)
            .map(TableConflict::reason)
            .or_else(|| NamedConflict::recognize(message).map(NamedConflict::reason))
    }

    /// Classify a `Conflict` message; unrecognized texts are reported as
    /// [`TableConflictReason::Unavailable`], never as a definite client-side failure.
    pub fn classify(message: &str) -> Self {
        Self::recognize(message).unwrap_or(Self::Unavailable)
    }

    /// Classify `error`, or `None` when it is not a `Conflict`.
    pub fn of(error: &Error) -> Option<Self> {
        match error {
            Error::Conflict(message) => Some(Self::classify(message)),
            _ => None,
        }
    }
}
