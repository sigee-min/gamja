//! Canonical BLAKE3-sealed binary codec and fingerprinting for [`CatalogPin`].
//!
//! Reuses `crate::catalog::codec::{encode_catalog_record, decode_catalog_record}` as the
//! single serialization authority so no second catalog codec exists.

use super::super::{ExitCode, MaintenanceError};
use super::CatalogPin;
use crate::catalog::codec::{CatalogRecord, decode_catalog_record, encode_catalog_record};
use model::binary::{Endian, Magic, open_sealed_frame, seal_versioned_frame};

const CATALOG_PIN_MAGIC: &[u8; 6] = &Magic::RdbCatalogV1.as_6();
const CATALOG_PIN_VERSION: u16 = 1;
pub(super) const MAX_CATALOG_PIN_BYTES: usize = 64 * 1024 * 1024;
const MAX_PIN_RECORDS: usize = 65_536;
const MAX_CLUSTER_ID_BYTES: usize = 4096;
const MAX_PIN_RECORD_BYTES: usize = 4 * 1024 * 1024;

impl CatalogPin {
    /// Stable BLAKE3 hex fingerprint over the canonical sorted catalog snapshot.
    pub fn fingerprint(&self) -> Result<String, MaintenanceError> {
        let bytes = self.encode()?;
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }

    /// Encode this pin into a BLAKE3-sealed frame wrapping canonical `CatalogRecord` entries.
    pub fn encode(&self) -> Result<Vec<u8>, MaintenanceError> {
        let count = self.databases.len()
            + self.schemas.len()
            + self.tables.len()
            + self.indexes.len()
            + self.roles.len()
            + self.snapshots.len();
        seal_versioned_frame(
            CATALOG_PIN_MAGIC,
            CATALOG_PIN_VERSION,
            Endian::Big,
            1024 + count * 128,
            |w| {
                w.write_str_u32(
                    &self.cluster_id,
                    MAX_CLUSTER_ID_BYTES,
                    "cluster_id",
                    Endian::Big,
                )?;
                w.write_u64_be(self.schema_epoch);
                w.write_u32_be(count as u32);
                for rec in self.as_records() {
                    let raw = encode_catalog_record(&rec)?;
                    w.write_bytes_u32(&raw, MAX_PIN_RECORD_BYTES, "cat_rec", Endian::Big)?;
                }
                Ok(())
            },
        )
        .map_err(|e| MaintenanceError::new(ExitCode::Internal, format!("encode catalog pin: {e}")))
    }

    /// Decode a BLAKE3-sealed [`CatalogPin`] frame.
    pub fn decode(bytes: &[u8]) -> Result<Self, MaintenanceError> {
        if bytes.len() > MAX_CATALOG_PIN_BYTES {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                "catalog pin exceeds size bound",
            ));
        }
        let mut r = open_sealed_frame(
            bytes,
            CATALOG_PIN_MAGIC,
            CATALOG_PIN_VERSION,
            Endian::Big,
            "rdb_catalog_pin",
        )
        .map_err(|e| {
            MaintenanceError::new(ExitCode::InvalidInput, format!("bad catalog pin: {e}"))
        })?;
        let invalid =
            |e: model::Error| MaintenanceError::new(ExitCode::InvalidInput, e.to_string());
        let cluster_id = r
            .read_str_u32(MAX_CLUSTER_ID_BYTES, "cluster_id", Endian::Big)
            .map_err(invalid)?
            .to_owned();
        let schema_epoch = r.read_u64_be().map_err(invalid)?;
        let count = r
            .read_len_u32(MAX_PIN_RECORDS, "cat_rec_count", Endian::Big)
            .map_err(invalid)?;
        let mut pin = Self {
            cluster_id,
            schema_epoch,
            databases: Vec::new(),
            schemas: Vec::new(),
            tables: Vec::new(),
            indexes: Vec::new(),
            roles: Vec::new(),
            snapshots: Vec::new(),
        };
        for _ in 0..count {
            let raw = r
                .read_bytes_u32(MAX_PIN_RECORD_BYTES, "cat_rec", Endian::Big)
                .map_err(invalid)?;
            match decode_catalog_record(raw).map_err(invalid)? {
                CatalogRecord::Database(d) => pin.databases.push(d),
                CatalogRecord::Schema(s) => pin.schemas.push(s),
                CatalogRecord::Table(t) => pin.tables.push(t),
                CatalogRecord::Index(i) => pin.indexes.push(i),
                CatalogRecord::Role(role) => pin.roles.push(role),
                CatalogRecord::Snapshot(snap) => pin.snapshots.push(snap),
                CatalogRecord::Cluster(_) => {
                    return Err(MaintenanceError::new(
                        ExitCode::InvalidInput,
                        "unexpected cluster record inside catalog pin",
                    ));
                }
            }
        }
        r.finish().map_err(invalid)?;
        Ok(pin)
    }

    fn as_records(&self) -> impl Iterator<Item = CatalogRecord> + '_ {
        self.databases
            .iter()
            .cloned()
            .map(CatalogRecord::Database)
            .chain(self.schemas.iter().cloned().map(CatalogRecord::Schema))
            .chain(self.tables.iter().cloned().map(CatalogRecord::Table))
            .chain(self.indexes.iter().cloned().map(CatalogRecord::Index))
            .chain(self.roles.iter().cloned().map(CatalogRecord::Role))
            .chain(self.snapshots.iter().cloned().map(CatalogRecord::Snapshot))
    }
}
