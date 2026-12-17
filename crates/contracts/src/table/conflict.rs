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

/// Which condition expression evaluated false.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConditionCheck {
    /// Single-item `PutItem` condition.
    Put,
    /// Single-item `UpdateItem` condition.
    Update,
    /// Single-item `DeleteItem` condition.
    Delete,
    /// `TransactWriteItems` `Put` condition.
    TxPut,
    /// `TransactWriteItems` `Update` condition.
    TxUpdate,
    /// `TransactWriteItems` `Delete` condition.
    TxDelete,
    /// `TransactWriteItems` `ConditionCheck` action.
    TxConditionCheck,
}

/// Typed table conflict with a fixed text (producer vocabulary).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableConflict {
    /// `CreateTable` raced an existing table id or name.
    TableAlreadyExists,
    /// Schema sync found the table id bound to a different schema.
    TableSchemaMismatch,
    /// A split range import carries a schema different from the existing table's.
    ImportSchemaMismatch,
    /// A `client_request_token` was reused with a different transaction payload.
    ClientRequestTokenReused,
    /// A 2PC `tx_id` was prepared again with a different action.
    TxIdPreparedWithDifferentAction,
    /// The item is locked by another in-flight prepared transaction.
    ItemLocked,
    /// The prepared item changed between prepare and commit.
    PreparedItemChanged,
    /// The transaction was already aborted.
    TransactionAborted,
    /// The transaction was already committed.
    TransactionCommitted,
    /// A condition expression evaluated false.
    Condition(ConditionCheck),
    /// The write overlay's snapshot was released before the operation finished.
    SnapshotReleased,
    /// A consistent read reached a Tier 1 follower replica.
    ReplicaIsFollower,
    /// Table maintenance was attempted on a follower replica.
    FollowerSkipsMaintenance,
    /// The backing store is fenced or draining.
    StoreFencedOrDraining,
    /// The cold vector tier manifest moved between read and compare-and-swap.
    ColdTierManifestEpochMismatch,
}

impl TableConflict {
    /// Every conflict, for exhaustive recognition and contract tests.
    pub const ALL: [Self; 21] = [
        Self::TableAlreadyExists,
        Self::TableSchemaMismatch,
        Self::ImportSchemaMismatch,
        Self::ClientRequestTokenReused,
        Self::TxIdPreparedWithDifferentAction,
        Self::ItemLocked,
        Self::PreparedItemChanged,
        Self::TransactionAborted,
        Self::TransactionCommitted,
        Self::Condition(ConditionCheck::Put),
        Self::Condition(ConditionCheck::Update),
        Self::Condition(ConditionCheck::Delete),
        Self::Condition(ConditionCheck::TxPut),
        Self::Condition(ConditionCheck::TxUpdate),
        Self::Condition(ConditionCheck::TxDelete),
        Self::Condition(ConditionCheck::TxConditionCheck),
        Self::SnapshotReleased,
        Self::ReplicaIsFollower,
        Self::FollowerSkipsMaintenance,
        Self::StoreFencedOrDraining,
        Self::ColdTierManifestEpochMismatch,
    ];

    /// Byte-identical wire text of this conflict.
    pub const fn message(self) -> &'static str {
        match self {
            Self::TableAlreadyExists => "table id or name already exists",
            Self::TableSchemaMismatch => "table id already exists with a different schema",
            Self::ImportSchemaMismatch => {
                "import snapshot schema conflicts with existing table schema"
            }
            Self::ClientRequestTokenReused => {
                "client_request_token reused with different transaction payload"
            }
            Self::TxIdPreparedWithDifferentAction => "tx_id already prepared with different action",
            Self::ItemLocked => "item locked by an in-flight prepared transaction",
            Self::PreparedItemChanged => "prepared item changed before 2PC commit",
            Self::TransactionAborted => "transaction already aborted",
            Self::TransactionCommitted => "transaction already committed",
            Self::Condition(ConditionCheck::Put) => "conditional put check failed",
            Self::Condition(ConditionCheck::Update) => "conditional update check failed",
            Self::Condition(ConditionCheck::Delete) => "conditional delete check failed",
            Self::Condition(ConditionCheck::TxPut) => "transaction Put condition failed",
            Self::Condition(ConditionCheck::TxUpdate) => "transaction Update condition failed",
            Self::Condition(ConditionCheck::TxDelete) => "transaction Delete condition failed",
            Self::Condition(ConditionCheck::TxConditionCheck) => {
                "transaction ConditionCheck failed"
            }
            Self::SnapshotReleased => "write overlay snapshot already released",
            Self::ReplicaIsFollower => {
                "Tier 1 replica is a Follower; consistent reads must route to the active Primary"
            }
            Self::FollowerSkipsMaintenance => "follower replica skips table maintenance",
            Self::StoreFencedOrDraining => "store is fenced or draining",
            Self::ColdTierManifestEpochMismatch => "ColdVectorTier manifest epoch mismatch",
        }
    }

    /// Client-facing reason every gateway reports for this conflict.
    pub const fn reason(self) -> TableConflictReason {
        match self {
            Self::TableAlreadyExists | Self::TableSchemaMismatch | Self::ImportSchemaMismatch => {
                TableConflictReason::ResourceInUse
            }
            Self::ClientRequestTokenReused => TableConflictReason::IdempotencyMismatch,
            Self::TxIdPreparedWithDifferentAction
            | Self::ItemLocked
            | Self::PreparedItemChanged
            | Self::TransactionAborted
            | Self::TransactionCommitted => TableConflictReason::TransactionConflict,
            Self::Condition(_) => TableConflictReason::ConditionFailed,
            Self::SnapshotReleased
            | Self::ReplicaIsFollower
            | Self::FollowerSkipsMaintenance
            | Self::StoreFencedOrDraining
            | Self::ColdTierManifestEpochMismatch => TableConflictReason::Unavailable,
        }
    }

    /// Exact recognition of a fixed-text conflict message.
    pub fn from_message(message: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.message() == message)
    }

    /// Exact recognition of `error` as a fixed-text table conflict.
    pub fn of(error: &Error) -> Option<Self> {
        match error {
            Error::Conflict(message) => Self::from_message(message),
            _ => None,
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins the producer vocabulary to the consumer classifier every gateway uses.
    #[test]
    fn every_conflict_round_trips_through_the_classifier() {
        for conflict in TableConflict::ALL {
            let error = Error::from(conflict);
            assert!(matches!(&error, Error::Conflict(m) if m == conflict.message()));
            assert_eq!(TableConflict::of(&error), Some(conflict));
            assert_eq!(
                TableConflictReason::recognize(conflict.message()),
                Some(conflict.reason()),
                "{conflict:?}"
            );
            assert_eq!(
                TableConflictReason::of(&error),
                Some(conflict.reason()),
                "{conflict:?}"
            );
            assert!(!is_partition_moved_error(&error));
        }
    }

    #[test]
    fn identifier_carrying_producers_are_recognized_exactly() {
        use TableConflictReason::*;
        let named = [
            (partition_out_of_split_range(TableId(9), 4), Unavailable),
            (branch_not_active("feature-1"), ResourceInUse),
            (
                Error::Conflict(table_name_exists_message("orders").into()),
                ResourceInUse,
            ),
            (
                Error::Conflict(table_id_exists_message(TableId(12)).into()),
                ResourceInUse,
            ),
            (
                table_id_conflict(TableId(3), "_gamja.sqs.queues", "orders"),
                ResourceInUse,
            ),
        ];
        for (error, reason) in named {
            let message = error.message().unwrap_or_default();
            assert_eq!(
                TableConflictReason::recognize(message),
                Some(reason),
                "{message}"
            );
            assert_eq!(TableConflict::of(&error), None, "{message}");
        }
        assert_eq!(
            branch_not_active("b1").message(),
            Some("branch 'b1' is not active")
        );
        assert_eq!(
            table_name_exists_message("orders"),
            "table 'orders' already exists"
        );
        assert_eq!(
            table_id_exists_message(TableId(12)),
            "table ID 12 already exists"
        );
        let conflict = table_id_conflict(TableId(3), "_gamja.sqs.queues", "orders");
        assert_eq!(
            conflict.message(),
            Some(
                "TableIdConflict: table ID 3 requested by '_gamja.sqs.queues' is held by 'orders'"
            )
        );
        assert!(is_table_id_conflict(&conflict));
        assert!(!is_table_id_conflict(&Error::Conflict(
            table_id_exists_message(TableId(3)).into()
        )));
    }

    /// Texts outside the vocabulary are never guessed into a definite client failure.
    #[test]
    fn unrecognized_texts_fall_back_to_unavailable() {
        use TableConflictReason::*;
        for message in [
            "some future conflict text",
            "CONDITIONAL PUT CHECK FAILED",
            "row locked by tx_id",
            "conditional put check failed ",
            "partition directory epoch mismatch: expected 2, current 3",
            "table '' already exists",
            "parent branch 'b1' is not active",
            "branch 'b1' already exists",
        ] {
            assert_eq!(TableConflictReason::recognize(message), None, "{message}");
            assert_eq!(
                TableConflictReason::classify(message),
                Unavailable,
                "{message}"
            );
        }
        assert_eq!(TableConflictReason::of(&Error::NotFound), None);
    }

    #[test]
    fn split_fence_is_the_only_partition_moved_sentinel() {
        let error = partition_out_of_split_range(TableId(9), 4);
        assert_eq!(
            error.message(),
            Some("partition key out of active split range for table 9 at epoch 4")
        );
        assert!(is_partition_moved_error(&error));
        let directory_cas = directory_epoch_mismatch_message(2, 3);
        assert_eq!(
            directory_cas,
            "partition directory epoch mismatch: expected 2, current 3"
        );
        assert_eq!(
            TableConflictReason::classify(&directory_cas),
            TableConflictReason::Unavailable
        );
        for unrelated in [
            directory_cas.as_str(),
            "partition directory epoch must advance from 2 to 3, got 5",
            TableConflict::ColdTierManifestEpochMismatch.message(),
            "stripe manifest epoch mismatch on delete",
            "stripe manifest CAS epoch mismatch: expected 1, found 2",
            "conditional put check failed",
        ] {
            assert!(!is_partition_moved_error(&Error::Conflict(
                unrelated.to_owned().into()
            )));
        }
        assert!(!is_partition_moved_error(&Error::InvalidArgument(
            PARTITION_OUT_OF_SPLIT_RANGE.into()
        )));
        assert!(!is_partition_moved_error(&Error::NotFound));
    }
}
