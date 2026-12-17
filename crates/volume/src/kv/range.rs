use super::{
    AccessGuard, Error, Key, Result, Value,
    encoding::{self, Kind},
    transaction::Source,
};
use std::{
    borrow::Borrow,
    marker::PhantomData,
    ops::{Bound, RangeBounds},
    sync::Arc,
};

const RANGE_PREFETCH_BATCH: usize = 64;

pub struct Range<'range, 'db, K: Key + 'static, V: Value + 'static> {
    inner: RawRange<'range, 'db>,
    _types: PhantomData<(K, V)>,
}

struct ScanPageBuf {
    scan: Arc<crate::Scan>,
    next_idx: usize,
}

#[derive(Clone)]
enum CursorKey {
    Retained(Arc<crate::Value>),
    ScanEntry {
        scan: Arc<crate::Scan>,
        index: usize,
    },
}

impl CursorKey {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Retained(value) => value.as_slice(),
            Self::ScanEntry { scan, index } => &scan.entries[*index].0,
        }
    }
}

struct RawRange<'range, 'db> {
    source: Source<'range, 'db>,
    prefix: Arc<crate::Value>,
    lower: Bound<CursorKey>,
    upper: Bound<CursorKey>,
    key: Kind,
    value: Kind,
    front_buf: Option<ScanPageBuf>,
    back_buf: Option<ScanPageBuf>,
    front_exhausted: bool,
    back_exhausted: bool,
    finished: bool,
}

struct Row {
    source: RowSource,
    prefix: usize,
    key_kind: Kind,
    value_kind: Kind,
}

enum RowSource {
    Point {
        key: Arc<crate::Value>,
        value: crate::Value,
    },
    Scan {
        scan: Arc<crate::Scan>,
        index: usize,
    },
}

impl<'range, 'db, K: Key + 'static, V: Value + 'static> Range<'range, 'db, K, V> {
    pub(super) fn raw<'k, KR>(
        source: Source<'range, 'db>,
        prefix: Arc<crate::Value>,
        key: Kind,
        value: Kind,
        bounds: impl RangeBounds<KR>,
    ) -> Result<Self>
    where
        KR: Borrow<K::SelfType<'k>>,
    {
        let encode = |bound: Bound<&KR>| -> Result<Bound<CursorKey>> {
            Ok(match bound {
                Bound::Unbounded => Bound::Unbounded,
                Bound::Included(key_value) => {
                    let bytes = K::as_bytes(key_value.borrow());
                    let bytes = encoding::row_key(prefix.as_slice(), key, bytes.as_ref())?;
                    Bound::Included(CursorKey::Retained(Arc::new(source.retain(&bytes)?)))
                }
                Bound::Excluded(key_value) => {
                    let bytes = K::as_bytes(key_value.borrow());
                    let bytes = encoding::row_key(prefix.as_slice(), key, bytes.as_ref())?;
                    Bound::Excluded(CursorKey::Retained(Arc::new(source.retain(&bytes)?)))
                }
            })
        };
        let lower = match encode(bounds.start_bound())? {
            Bound::Unbounded => Bound::Included(CursorKey::Retained(prefix.clone())),
            value => value,
        };
        let upper = match encode(bounds.end_bound())? {
            Bound::Unbounded => Bound::Excluded(CursorKey::Retained(Arc::new(
                source.retain(&encoding::successor(prefix.as_slice())?)?,
            ))),
            value => value,
        };
        Ok(Self {
            inner: RawRange {
                source,
                prefix,
                lower,
                upper,
                key,
                value,
                front_buf: None,
                back_buf: None,
                front_exhausted: false,
                back_exhausted: false,
                finished: false,
            },
            _types: PhantomData,
        })
    }

    fn raw_row(row: Row) -> Result<(AccessGuard<K>, AccessGuard<V>)> {
        match row.source {
            RowSource::Point { key, value } => Ok((
                AccessGuard::raw_key(key, row.prefix, row.key_kind)?,
                AccessGuard::raw_value(value, row.value_kind)?,
            )),
            RowSource::Scan { scan, index } => Ok((
                AccessGuard::raw_scan_key(scan.clone(), index, row.prefix, row.key_kind)?,
                AccessGuard::raw_row(scan, index, row.value_kind)?,
            )),
        }
    }

    fn step(&mut self, reverse: bool) -> Option<Result<(AccessGuard<K>, AccessGuard<V>)>> {
        match self.inner.next(reverse) {
            Ok(None) => None,
            Ok(Some(row)) => {
                let result = Self::raw_row(row);
                if result.is_err() {
                    self.inner.finish();
                }
                Some(result)
            }
            Err(error) => Some(Err(error)),
        }
    }
}

impl<K: Key + 'static, V: Value + 'static> Iterator for Range<'_, '_, K, V> {
    type Item = Result<(AccessGuard<K>, AccessGuard<V>)>;

    fn next(&mut self) -> Option<Self::Item> {
        self.step(false)
    }
}

impl<K: Key + 'static, V: Value + 'static> DoubleEndedIterator for Range<'_, '_, K, V> {
    fn next_back(&mut self) -> Option<Self::Item> {
        self.step(true)
    }
}

impl RawRange<'_, '_> {
    fn in_range(&self, key: &[u8]) -> bool {
        let lower = match &self.lower {
            Bound::Included(bound) => key >= bound.as_slice(),
            Bound::Excluded(bound) => key > bound.as_slice(),
            Bound::Unbounded => true,
        };
        let upper = match &self.upper {
            Bound::Included(bound) => key <= bound.as_slice(),
            Bound::Excluded(bound) => key < bound.as_slice(),
            Bound::Unbounded => true,
        };
        lower && upper && key.starts_with(self.prefix.as_slice())
    }

    fn can_advance_past(&self, reverse: bool, cursor: &[u8]) -> bool {
        if reverse {
            match &self.lower {
                Bound::Included(bound) | Bound::Excluded(bound) => cursor > bound.as_slice(),
                Bound::Unbounded => true,
            }
        } else {
            match &self.upper {
                Bound::Included(bound) | Bound::Excluded(bound) => cursor < bound.as_slice(),
                Bound::Unbounded => true,
            }
        }
    }

    fn set_bound(&mut self, reverse: bool, bound: Bound<CursorKey>) {
        if reverse {
            self.upper = bound;
        } else {
            self.lower = bound;
        }
    }

    fn finish(&mut self) {
        self.finished = true;
        self.front_buf = None;
        self.back_buf = None;
        self.lower = Bound::Unbounded;
        self.upper = Bound::Unbounded;
    }

    fn next(&mut self, reverse: bool) -> Result<Option<Row>> {
        if self.finished {
            return Ok(None);
        }
        let result = self.advance(reverse);
        if result.is_err() || matches!(result, Ok(None)) {
            self.finish();
        }
        result
    }

    fn advance(&mut self, reverse: bool) -> Result<Option<Row>> {
        let (cursor, inclusive) = {
            let chosen = if reverse { &self.upper } else { &self.lower };
            match chosen {
                Bound::Included(key) => (key.clone(), true),
                Bound::Excluded(key) => (key.clone(), false),
                Bound::Unbounded => return Err(Error::corruption("unbounded native table cursor")),
            }
        };
        if inclusive {
            let cursor_bytes = cursor.as_slice();
            if self.in_range(cursor_bytes)
                && let Some(value) = self.source.get(cursor_bytes)?
            {
                let key = match cursor {
                    CursorKey::Retained(key) => key,
                    CursorKey::ScanEntry { .. } => {
                        return Err(Error::corruption("inclusive cursor backed by scan entry"));
                    }
                };
                self.set_bound(reverse, Bound::Excluded(CursorKey::Retained(key.clone())));
                return Ok(Some(Row {
                    source: RowSource::Point { key, value },
                    prefix: self.prefix.len(),
                    key_kind: self.key,
                    value_kind: self.value,
                }));
            }
            self.set_bound(reverse, Bound::Excluded(cursor.clone()));
        }
        if !self.can_advance_past(reverse, cursor.as_slice()) {
            return Ok(None);
        }
        let Some((scan, index)) = self.next_buffered_entry(reverse, cursor.as_slice())? else {
            return Ok(None);
        };
        let entry_key = &scan.entries[index].0;
        if !self.in_range(entry_key) {
            return Ok(None);
        }
        self.set_bound(
            reverse,
            Bound::Excluded(CursorKey::ScanEntry {
                scan: scan.clone(),
                index,
            }),
        );
        Ok(Some(Row {
            source: RowSource::Scan { scan, index },
            prefix: self.prefix.len(),
            key_kind: self.key,
            value_kind: self.value,
        }))
    }

    fn next_buffered_entry(
        &mut self,
        reverse: bool,
        cursor: &[u8],
    ) -> Result<Option<(Arc<crate::Scan>, usize)>> {
        let opposite = match if reverse { &self.lower } else { &self.upper } {
            Bound::Included(key) => Bound::Included(key.as_slice()),
            Bound::Excluded(key) => Bound::Excluded(key.as_slice()),
            Bound::Unbounded => Bound::Unbounded,
        };
        let (buf_slot, exhausted) = if reverse {
            (&mut self.back_buf, &mut self.back_exhausted)
        } else {
            (&mut self.front_buf, &mut self.front_exhausted)
        };
        if buf_slot.is_none() {
            if *exhausted {
                return Ok(None);
            }
            let scan = self.source.scan(
                self.prefix.as_slice(),
                cursor,
                opposite,
                reverse,
                RANGE_PREFETCH_BATCH,
            )?;
            if scan.entries.is_empty() {
                *exhausted = true;
                return Ok(None);
            }
            *buf_slot = Some(ScanPageBuf { scan, next_idx: 0 });
        }
        let buf = buf_slot
            .as_mut()
            .ok_or_else(|| Error::corruption("missing scan prefetch buffer"))?;
        let index = buf.next_idx;
        let scan = buf.scan.clone();
        buf.next_idx += 1;
        if buf.next_idx >= buf.scan.entries.len() {
            if buf.scan.entries.len() < RANGE_PREFETCH_BATCH || buf.scan.next_cursor.is_none() {
                *exhausted = true;
            }
            *buf_slot = None;
        }
        Ok(Some((scan, index)))
    }
}
