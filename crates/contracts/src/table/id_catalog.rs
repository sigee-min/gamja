//! Single `TableId` allocation authority (#889).
//!
//! [`TableIdCatalog`] is the only production code that mints a [`TableId`]. Catalog owners (the
//! controller's Raft-replicated table catalog today) feed it their committed state and persist
//! what it decides; it never reads or writes storage itself, so every topology shares one
//! allocation and binding rule instead of re-deriving `max + 1` locally.
//!
//! Platform-managed tables are bound by name through versioned [`PlatformTableIdRecord`]s. A
//! binding is idempotent for the same name, id and key shape, and fails closed with
//! [`table_id_conflict`] when the name or id is already owned by someone else: existing ids are
//! never renumbered and table data is never rewritten.

use super::{
    EnsurePlatformTableSpec, KeySchema, PlatformService, TableConflict, TableId, TableSchema,
    table_id_conflict, validate_platform_table_name,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Upper bound on platform-table id bindings held by one catalog.
pub const MAX_PLATFORM_TABLE_IDS: usize = 4096;

/// First id of the user-table range: user DDL ids ([`TableIdCatalog::next_user_id`]) start here.
/// Platform ids come from the same catalog ([`TableIdCatalog::next_id`]) and every id is unique
/// within it, so the range split is only a readability aid, never a collision guard.
pub const USER_TABLE_ID_BASE: u64 = 1 << 32;

/// Version 1 payload of a durable platform-table id binding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformTableIdRecordV1 {
    pub name: String,
    pub table_id: TableId,
    pub service: PlatformService,
    pub key_schema: KeySchema,
}

/// Durable, versioned binding of a `_gamja.<service>.<table>` name to its catalog [`TableId`].
///
/// The wire form carries an explicit `"version"` tag so records and replicated commands written by
/// any release stay decodable by every later release; new shapes get a new variant, never an
/// in-place change of an existing one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "version")]
pub enum PlatformTableIdRecord {
    #[serde(rename = "1")]
    V1(PlatformTableIdRecordV1),
}

impl PlatformTableIdRecord {
    /// Builds and validates a binding of `spec` to `table_id`.
    pub fn from_spec(spec: &EnsurePlatformTableSpec, table_id: TableId) -> Result<Self> {
        spec.validate()?;
        Self::v1(&spec.name, table_id, spec.service, spec.key_schema.clone())
    }

    /// Builds the binding an existing on-disk platform `schema` already holds (adoption).
    pub fn from_schema(schema: &TableSchema) -> Result<Self> {
        schema.validate()?;
        let service = schema.platform_service().ok_or_else(|| {
            Error::InvalidArgument(
                format!("table '{}' is not platform-managed", schema.name).into(),
            )
        })?;
        Self::v1(&schema.name, schema.id, service, schema.key_schema.clone())
    }

    fn v1(name: &str, table_id: TableId, service: PlatformService, key: KeySchema) -> Result<Self> {
        let record = Self::V1(PlatformTableIdRecordV1 {
            name: name.to_owned(),
            table_id,
            service,
            key_schema: key,
        });
        record.validate()?;
        Ok(record)
    }

    /// Validates the id and the `_gamja.<service>.<table>` name of any record version.
    pub fn validate(&self) -> Result<()> {
        let Self::V1(v1) = self;
        v1.table_id.validate()?;
        v1.key_schema.validate()?;
        validate_platform_table_name(v1.service, &v1.name)
    }

    pub fn name(&self) -> &str {
        let Self::V1(v1) = self;
        &v1.name
    }

    pub const fn table_id(&self) -> TableId {
        let Self::V1(v1) = self;
        v1.table_id
    }

    pub const fn service(&self) -> PlatformService {
        let Self::V1(v1) = self;
        v1.service
    }

    pub fn key_schema(&self) -> &KeySchema {
        let Self::V1(v1) = self;
        &v1.key_schema
    }

    /// Same platform table identity (name, owning service, primary key shape), ignoring the id.
    fn same_table(&self, other: &Self) -> bool {
        self.name() == other.name()
            && self.service() == other.service()
            && self.key_schema() == other.key_schema()
    }
}

/// Outcome of [`TableIdCatalog::reserve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableIdReservation {
    /// The identical binding is already committed; nothing to write.
    AlreadyBound,
    /// The binding is free and must be persisted by the catalog owner.
    Bind,
}

/// The single `TableId` allocation and binding authority.
pub struct TableIdCatalog;

impl TableIdCatalog {
    /// Next id to mint: strictly above the durable `watermark` floor and every `max_assigned` id.
    pub fn next_id(watermark: u64, max_assigned: u64) -> Result<TableId> {
        let above_assigned = max_assigned
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("table id space exhausted".into()))?;
        Ok(TableId(watermark.max(above_assigned).max(1)))
    }

    /// Next user-table id: [`Self::next_id`] floored at [`USER_TABLE_ID_BASE`].
    pub fn next_user_id(watermark: u64, max_assigned: u64) -> Result<TableId> {
        Self::next_id(watermark.max(USER_TABLE_ID_BASE), max_assigned)
    }

    /// Recheck the allocator floor inside a replicated catalog transaction.
    pub fn is_next_user_id(watermark: u64, id: TableId) -> Result<bool> {
        Ok(Self::next_user_id(watermark, 0)? == id)
    }

    /// Watermark after `id` is committed, so no later [`Self::next_id`] can return it again.
    pub fn advance_watermark(watermark: u64, id: TableId) -> u64 {
        watermark.max(id.get().saturating_add(1))
    }

    /// Watermark seeded above every id already held by the catalog owner's store, so ids minted
    /// before the catalog existed (e.g. former client-derived ids) are never handed out again.
    pub fn seed_watermark(watermark: u64, held: impl IntoIterator<Item = TableId>) -> u64 {
        held.into_iter().fold(watermark, Self::advance_watermark)
    }

    /// Decides whether `requested` may be committed, given the binding already held under its
    /// name (`by_name`) and the current owner of its id (`id_holder`, any table kind).
    pub fn reserve(
        by_name: Option<&PlatformTableIdRecord>,
        id_holder: Option<&str>,
        requested: &PlatformTableIdRecord,
    ) -> Result<TableIdReservation> {
        requested.validate()?;
        if let Some(existing) = by_name {
            if !existing.same_table(requested) {
                return Err(TableConflict::TableSchemaMismatch.into());
            }
            if existing.table_id() == requested.table_id() {
                return Ok(TableIdReservation::AlreadyBound);
            }
            let holder = format!(
                "{} (bound to table ID {})",
                existing.name(),
                existing.table_id()
            );
            return Err(table_id_conflict(
                requested.table_id(),
                requested.name(),
                &holder,
            ));
        }
        match id_holder {
            Some(holder) => Err(table_id_conflict(
                requested.table_id(),
                requested.name(),
                holder,
            )),
            None => Ok(TableIdReservation::Bind),
        }
    }
}

