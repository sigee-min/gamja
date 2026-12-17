use super::{
    AccessGuard, Error, Key, Range, Result, Value,
    database::WRITE_SHARDS,
    encoding::{self, Registry},
    transaction::{RawWriter, ReadContext, Source},
};
use std::{borrow::Borrow, marker::PhantomData, ops::RangeBounds, sync::Arc};

pub struct ReadOnlyTable<K: Key + 'static, V: Value + 'static> {
    context: Arc<ReadContext>,
    registry_key: Arc<Vec<u8>>,
    prefix: Arc<crate::Value>,
    delta_prefix: Arc<Vec<u8>>,
    registry: Registry,
    _types: PhantomData<(K, V)>,
}

pub struct Table<'table, 'db, K: Key + 'static, V: Value + 'static> {
    writer: &'table RawWriter<'db>,
    index: usize,
    _types: PhantomData<(K, V)>,
}

impl<K: Key + 'static, V: Value + 'static> ReadOnlyTable<K, V> {
    pub(super) fn raw(
        context: Arc<ReadContext>,
        registry_key: Arc<Vec<u8>>,
        prefix: Arc<crate::Value>,
        delta_prefix: Arc<Vec<u8>>,
        registry: Registry,
    ) -> Self {
        Self {
            context,
            registry_key,
            prefix,
            delta_prefix,
            registry,
            _types: PhantomData,
        }
    }

    pub fn get<'k>(&self, key: impl Borrow<K::SelfType<'k>>) -> Result<Option<AccessGuard<V>>> {
        let bytes = K::as_bytes(key.borrow());
        let encoded = encoding::row_key(self.prefix.as_slice(), self.registry.key, bytes.as_ref())?;
        if self.registry.value.numeric() {
            let kind = self.registry.value;
            return self
                .context
                .snapshot
                .get_with(&encoded, |raw| AccessGuard::raw_inline(raw, kind));
        }
        self.context
            .snapshot
            .get(&encoded)?
            .map(|value| AccessGuard::raw_value(value, self.registry.value))
            .transpose()
    }

    /// Zero-copy point lookup invoking `f` directly on the validated borrowed value slice.
    pub fn get_with<'k, R>(
        &self,
        key: impl Borrow<K::SelfType<'k>>,
        f: impl FnOnce(V::SelfType<'_>) -> Result<R>,
    ) -> Result<Option<R>> {
        let bytes = K::as_bytes(key.borrow());
        let encoded = encoding::row_key(self.prefix.as_slice(), self.registry.key, bytes.as_ref())?;
        let kind = self.registry.value;
        self.context.snapshot.get_with(&encoded, |raw| {
            kind.validate(raw)?;
            f(V::try_from_bytes(raw)?)
        })
    }

    pub fn len(&self) -> Result<u64> {
        let base_rows = self
            .context
            .snapshot
            .get_with(&self.registry_key, |raw| Ok(Registry::decode(raw)?.rows))?
            .ok_or_else(|| Error::corruption("native table does not exist"))?;
        let mut delta_sum = 0i128;
        self.context
            .snapshot
            .scan_prefix_iter(&self.delta_prefix, WRITE_SHARDS)
            .visit(|_, val| {
                delta_sum += encoding::decode_shard_delta(val)? as i128;
                Ok(())
            })?;
        encoding::combine_row_count(base_rows, delta_sum)
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    pub fn range<'k, KR>(
        &self,
        bounds: impl RangeBounds<KR> + 'k,
    ) -> Result<Range<'static, 'static, K, V>>
    where
        KR: Borrow<K::SelfType<'k>> + 'k,
    {
        Range::raw(
            Source::Read(self.context.clone()),
            self.prefix.clone(),
            self.registry.key,
            self.registry.value,
            bounds,
        )
    }

    pub fn iter(&self) -> Result<Range<'static, 'static, K, V>> {
        self.range::<K::SelfType<'static>>(..)
    }
}

impl<'table, 'db, K: Key + 'static, V: Value + 'static> Table<'table, 'db, K, V> {
    pub(super) fn raw(writer: &'table RawWriter<'db>, index: usize) -> Self {
        Self {
            writer,
            index,
            _types: PhantomData,
        }
    }

    pub fn get<'k>(&self, key: impl Borrow<K::SelfType<'k>>) -> Result<Option<AccessGuard<V>>> {
        let tables = self.writer.tables.try_borrow().map_err(|_| borrowed())?;
        let state = &tables[self.index];
        let bytes = K::as_bytes(key.borrow());
        let encoded = encoding::row_key(&state.prefix, state.registry.key, bytes.as_ref())?;
        self.writer
            .transaction_ref()?
            .get(&encoded)?
            .map(|value| AccessGuard::raw_value(value, state.registry.value))
            .transpose()
    }

    pub fn insert<'k, 'v>(
        &mut self,
        key: impl Borrow<K::SelfType<'k>>,
        value: impl Borrow<V::SelfType<'v>>,
    ) -> Result<Option<AccessGuard<V>>> {
        let mut tables = self
            .writer
            .tables
            .try_borrow_mut()
            .map_err(|_| borrowed())?;
        let state = &mut tables[self.index];
        let raw_key = K::as_bytes(key.borrow());
        let encoded = encoding::row_key(&state.prefix, state.registry.key, raw_key.as_ref())?;
        let raw_value = V::as_bytes(value.borrow());
        let bytes = raw_value.as_ref();
        state.registry.value.validate(bytes)?;
        if bytes.len() > crate::tree::MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "native table value exceeds page tree bound".into(),
            ));
        }
        let mut transaction = self.writer.transaction_ref()?;
        let old = transaction.get(&encoded)?;
        if let Some(old) = &old {
            state.registry.value.validate(old.as_slice())?;
        }
        let rows = if old.is_none() {
            state
                .registry
                .rows
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("native row count exhausted".into()))?
        } else {
            state.registry.rows
        };
        transaction.put(&encoded, bytes)?;
        if rows != state.registry.rows {
            state.registry.rows = rows;
            state.dirty = true;
        }
        old.map(|value| AccessGuard::raw_value(value, state.registry.value))
            .transpose()
    }

    pub fn remove<'k>(
        &mut self,
        key: impl Borrow<K::SelfType<'k>>,
    ) -> Result<Option<AccessGuard<V>>> {
        let mut tables = self
            .writer
            .tables
            .try_borrow_mut()
            .map_err(|_| borrowed())?;
        let state = &mut tables[self.index];
        let raw_key = K::as_bytes(key.borrow());
        let encoded = encoding::row_key(&state.prefix, state.registry.key, raw_key.as_ref())?;
        let mut transaction = self.writer.transaction_ref()?;
        let old = transaction.get(&encoded)?;
        if let Some(old) = &old {
            state.registry.value.validate(old.as_slice())?;
            let rows = state
                .registry
                .rows
                .checked_sub(1)
                .ok_or_else(|| Error::corruption("native row count underflow"))?;
            transaction.delete(&encoded)?;
            state.registry.rows = rows;
            state.dirty = true;
        }
        old.map(|value| AccessGuard::raw_value(value, state.registry.value))
            .transpose()
    }

    pub fn len(&self) -> Result<u64> {
        Ok(
            self.writer.tables.try_borrow().map_err(|_| borrowed())?[self.index]
                .registry
                .rows,
        )
    }

    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }

    pub fn range<'k, KR>(&self, bounds: impl RangeBounds<KR> + 'k) -> Result<Range<'_, 'db, K, V>>
    where
        KR: Borrow<K::SelfType<'k>> + 'k,
    {
        let tables = self.writer.tables.try_borrow().map_err(|_| borrowed())?;
        let state = &tables[self.index];
        let prefix = Arc::new(self.writer.transaction_ref()?.retain_bytes(&state.prefix)?);
        Range::raw(
            Source::Write(self.writer),
            prefix,
            state.registry.key,
            state.registry.value,
            bounds,
        )
    }

    pub fn iter(&self) -> Result<Range<'_, 'db, K, V>> {
        self.range::<K::SelfType<'static>>(..)
    }
}

impl<K: Key + 'static, V: Value + 'static> Drop for Table<'_, '_, K, V> {
    fn drop(&mut self) {
        if let Ok(mut tables) = self.writer.tables.try_borrow_mut() {
            tables[self.index].opened = false;
        }
    }
}

fn borrowed() -> Error {
    Error::ResourceExhausted("native table registry is borrowed".into())
}
