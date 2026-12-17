//! Strongly typed KV table and codec abstractions for `gamja-controller` state.

use super::snapshot::PersistentMap;
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::{marker::PhantomData, sync::Arc};
use volume::kv::{
    AccessGuard, ReadOnlyTable, ReadTransaction, Table, TableDefinition, WriteTransaction,
};

#[cfg(test)]
thread_local! {
    pub(crate) static OUTBOX_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Strongly typed JSON codec for KV store records with fail-closed `Error::Corruption` decoding.
pub(crate) struct TypedKvCodec<T> {
    corrupt_msg: &'static str,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for TypedKvCodec<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for TypedKvCodec<T> {}

impl<T> TypedKvCodec<T> {
    /// Construct a typed KV codec using `corrupt_msg` on deserialization failure.
    pub(crate) const fn new(corrupt_msg: &'static str) -> Self {
        Self {
            corrupt_msg,
            _marker: PhantomData,
        }
    }

    /// Decode a raw KV value slice into `T`, failing closed with `Error::Corruption`.
    pub(crate) fn decode(&self, raw: &[u8]) -> Result<T>
    where
        T: DeserializeOwned,
    {
        #[cfg(test)]
        if std::any::type_name::<T>()
            == std::any::type_name::<contracts::events::OutboxEventRecord>()
        {
            OUTBOX_DECODES.update(|n| n + 1);
        }
        serde_json::from_slice(raw).map_err(|_| Error::Corruption(self.corrupt_msg.into()))
    }

    /// Decode an optional KV `AccessGuard`, failing closed with `Error::Corruption`.
    pub(crate) fn decode_guard(&self, guard: Option<AccessGuard<&[u8]>>) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        guard.map(|g| self.decode(g.value())).transpose()
    }

    /// Encode a value into canonical JSON bytes.
    pub(crate) fn encode(&self, value: &T) -> Result<Vec<u8>>
    where
        T: Serialize,
    {
        serde_json::to_vec(value).map_err(Error::backend)
    }

    /// Read and decode a single key from an already-opened read-only KV table.
    pub(crate) fn get_from_read(
        &self,
        table: &ReadOnlyTable<&[u8], &[u8]>,
        key: &[u8],
    ) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        self.decode_guard(table.get(key)?)
    }

    /// Read and decode a single key from an already-opened writable KV table.
    pub(crate) fn get_from(
        &self,
        table: &Table<'_, '_, &[u8], &[u8]>,
        key: &[u8],
    ) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        self.decode_guard(table.get(key)?)
    }

    /// Encode and write a single key into an already-opened writable KV table.
    pub(crate) fn put_into(
        &self,
        table: &mut Table<'_, '_, &[u8], &[u8]>,
        key: &[u8],
        value: &T,
    ) -> Result<()>
    where
        T: Serialize,
    {
        let bytes = self.encode(value)?;
        table.insert(key, bytes.as_slice())?;
        Ok(())
    }

    /// Scan and decode all values from an already-opened writable KV table.
    pub(crate) fn scan(&self, table: &Table<'_, '_, &[u8], &[u8]>) -> Result<Vec<T>>
    where
        T: DeserializeOwned,
    {
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            out.push(self.decode(val.value())?);
        }
        Ok(out)
    }

    /// Decode a row from `OPS_STATE` and insert it into an `Arc<str>`-keyed persistent map.
    pub(crate) fn insert_arc_entry(
        &self,
        map: &mut PersistentMap<Arc<str>, Arc<T>>,
        raw: &[u8],
        key_fn: impl FnOnce(&T) -> String,
    ) -> Result<()>
    where
        T: DeserializeOwned,
    {
        let rec = self.decode(raw)?;
        let id: Arc<str> = Arc::from(key_fn(&rec));
        map.insert(id, Arc::new(rec));
        Ok(())
    }
}

/// Typed descriptor binding a `volume::kv::TableDefinition` name to its [`TypedKvCodec<T>`].
pub(crate) struct TypedStoreTable<T> {
    table_name: &'static str,
    codec: TypedKvCodec<T>,
}

impl<T> Clone for TypedStoreTable<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for TypedStoreTable<T> {}

impl<T> TypedStoreTable<T> {
    /// Declare a typed controller KV table with its fail-closed corruption message.
    pub(crate) const fn new(table_name: &'static str, corrupt_msg: &'static str) -> Self {
        Self {
            table_name,
            codec: TypedKvCodec::new(corrupt_msg),
        }
    }

    /// Underlying `volume::kv::TableDefinition` for raw table registration and range queries.
    pub(crate) const fn def(&self) -> TableDefinition<'static, &'static [u8], &'static [u8]> {
        TableDefinition::new(self.table_name)
    }

    /// Borrow the underlying typed JSON codec.
    pub(crate) const fn codec(&self) -> TypedKvCodec<T> {
        self.codec
    }

    /// Read and decode a single key from a read transaction.
    pub(crate) fn get_read(&self, tx: &ReadTransaction, key: &[u8]) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        let table = tx.open_table(self.def())?;
        self.codec.get_from_read(&table, key)
    }

    /// Read and decode a single key from an already-opened writable table.
    pub(crate) fn get_from(
        &self,
        table: &Table<'_, '_, &[u8], &[u8]>,
        key: &[u8],
    ) -> Result<Option<T>>
    where
        T: DeserializeOwned,
    {
        self.codec.get_from(table, key)
    }

    /// Encode and write a single key into an already-opened writable table.
    pub(crate) fn put_into(
        &self,
        table: &mut Table<'_, '_, &[u8], &[u8]>,
        key: &[u8],
        value: &T,
    ) -> Result<()>
    where
        T: Serialize,
    {
        self.codec.put_into(table, key, value)
    }

    /// Encode and write a single key in a write transaction.
    pub(crate) fn put(&self, tx: &WriteTransaction<'_>, key: &[u8], value: &T) -> Result<()>
    where
        T: Serialize,
    {
        let mut table = tx.open_table(self.def())?;
        self.codec.put_into(&mut table, key, value)
    }

    /// Delete a single key in a write transaction, returning `true` if a record was removed.
    pub(crate) fn delete(&self, tx: &WriteTransaction<'_>, key: &[u8]) -> Result<bool> {
        let mut table = tx.open_table(self.def())?;
        Ok(table.remove(key)?.is_some())
    }

    /// Scan and decode all values from a read transaction.
    pub(crate) fn scan_read(&self, tx: &ReadTransaction) -> Result<Vec<T>>
    where
        T: DeserializeOwned,
    {
        let table = tx.open_table(self.def())?;
        let mut out = Vec::new();
        for row in table.iter()? {
            let (_, val) = row?;
            out.push(self.codec.decode(val.value())?);
        }
        Ok(out)
    }

    /// Scan and decode all `(key, value)` pairs from an already-opened writable table.
    pub(crate) fn scan(&self, table: &Table<'_, '_, &[u8], &[u8]>) -> Result<Vec<T>>
    where
        T: DeserializeOwned,
    {
        self.codec.scan(table)
    }

    /// Scan all records from a read transaction into a `PersistentMap<K, Arc<T>>`.
    pub(crate) fn load_persistent_map<K: Ord + Clone>(
        &self,
        tx: &ReadTransaction,
        key_fn: impl Fn(&T) -> K,
    ) -> Result<PersistentMap<K, Arc<T>>>
    where
        T: DeserializeOwned,
    {
        let table = tx.open_table(self.def())?;
        let mut out = PersistentMap::new();
        for row in table.iter()? {
            let (_, val) = row?;
            let rec = self.codec.decode(val.value())?;
            let key = key_fn(&rec);
            out.insert(key, Arc::new(rec));
        }
        Ok(out)
    }

    /// Scan all records from a read transaction into a `PersistentMap<Arc<str>, Arc<T>>`.
    pub(crate) fn load_arc_map(
        &self,
        tx: &ReadTransaction,
        key_fn: impl Fn(&T) -> &str,
    ) -> Result<PersistentMap<Arc<str>, Arc<T>>>
    where
        T: DeserializeOwned,
    {
        self.load_persistent_map(tx, |rec| Arc::from(key_fn(rec)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{NAMESPACE, open_or_create_store};
    use serde::Deserialize;
    use tempfile::tempdir;

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct SampleRow {
        id: String,
        generation: u64,
    }

    const SAMPLE_TABLE: TypedStoreTable<SampleRow> =
        TypedStoreTable::new("typed_test_rows", "corrupt typed_test_rows record");

    #[test]
    fn typed_kv_codec_and_store_table_roundtrip_and_fail_closed() {
        let codec = TypedKvCodec::<SampleRow>::new("corrupt sample");
        let bytes = codec
            .encode(&SampleRow {
                id: "alpha".into(),
                generation: 7,
            })
            .unwrap();
        assert_eq!(
            codec.decode(&bytes).unwrap(),
            SampleRow {
                id: "alpha".into(),
                generation: 7,
            }
        );
        let err = codec.decode(b"{not-json").unwrap_err();
        assert!(matches!(err, Error::Corruption(msg) if msg == "corrupt sample"));

        let dir = tempdir().unwrap();
        let store_path = dir.path().join("typed-test.img");
        let db = volume::kv::Database::raw(
            open_or_create_store(&store_path, crate::config::MIN_STATE_CAPACITY_BYTES).unwrap(),
            NAMESPACE,
        )
        .unwrap();

        let tx = db.begin_write().unwrap();
        tx.open_table(SAMPLE_TABLE.def()).unwrap();
        SAMPLE_TABLE
            .put(
                &tx,
                b"row-1",
                &SampleRow {
                    id: "row-1".into(),
                    generation: 11,
                },
            )
            .unwrap();
        tx.commit().unwrap();

        let rtx = db.begin_read().unwrap();
        assert_eq!(
            SAMPLE_TABLE.get_read(&rtx, b"row-1").unwrap(),
            Some(SampleRow {
                id: "row-1".into(),
                generation: 11,
            })
        );
        assert_eq!(SAMPLE_TABLE.get_read(&rtx, b"missing").unwrap(), None);
        let loaded = SAMPLE_TABLE.load_arc_map(&rtx, |r| r.id.as_str()).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded.get("row-1").unwrap().generation, 11);
        drop(rtx);

        let wtx = db.begin_write().unwrap();
        {
            let mut raw_tbl = wtx.open_table(SAMPLE_TABLE.def()).unwrap();
            raw_tbl
                .insert(b"bad".as_slice(), b"{corrupt".as_slice())
                .unwrap();
        }
        wtx.commit().unwrap();

        let rtx = db.begin_read().unwrap();
        let corrupt_err = SAMPLE_TABLE.get_read(&rtx, b"bad").unwrap_err();
        assert!(
            matches!(corrupt_err, Error::Corruption(msg) if msg == "corrupt typed_test_rows record")
        );
    }
}
