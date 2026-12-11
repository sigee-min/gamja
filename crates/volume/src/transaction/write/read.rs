use super::super::{Scan, Value, read};
use super::Transaction;
use crate::{Address, Error, PAGE_BYTES, Result, device::SnapshotReader, page::PageRead, tree};
use std::ops::Bound;

/// Native writer scan bounds, independent of the committed tree and its overlay.
pub(super) struct ScanRange<'a> {
    pub(super) prefix: &'a [u8],
    pub(super) cursor_key: Option<&'a [u8]>,
    pub(super) opposite: Bound<&'a [u8]>,
    pub(super) limit: usize,
    pub(super) reverse: bool,
}

/// The base tree stays committed until apply_overlay; pending bytes are never cache entries.
struct CommittedReader<'a> {
    reader: SnapshotReader,
    inner: &'a super::super::Inner,
}
impl PageRead for CommittedReader<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        self.inner
            .cache
            .read(&self.reader, &self.inner.budget, address)
    }
    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
        self.inner
            .cache
            .read_verified(&self.reader, &self.inner.budget, address)
    }
}
impl Transaction<'_> {
    fn committed_reader(&self) -> Result<CommittedReader<'_>> {
        // Use our existing Group guard, never re-enter Store admission or its group mutex.
        Ok(CommittedReader {
            reader: self.group.snapshot_reader()?,
            inner: self.inner,
        })
    }
    /// Read a guard from the committed root under this writer's existing lease.
    pub fn get_committed(&self, key: &[u8]) -> Result<Option<Value>> {
        self.inner.count_key_reads(1);
        if key.len() > tree::MAX_KEY_BYTES {
            return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
        }
        read::get_value(&self.tree, &self.committed_reader()?, self.inner, key)
    }

    /// Scan committed and pending keys under this writer's existing lease without charging
    /// transaction operation or byte write budget.
    pub(crate) fn scan_unbudgeted(&self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.overlay.scan(
            &self.tree,
            &self.committed_reader()?,
            self.inner,
            after,
            limit,
            false,
        )
    }

    pub fn get(&mut self, key: &[u8]) -> Result<Option<Value>> {
        self.inner.count_key_reads(1);
        self.run(key.len(), |transaction| {
            if key.len() > tree::MAX_KEY_BYTES {
                return Err(Error::InvalidArgument("raw key exceeds tree limit".into()));
            }
            match transaction.overlay.get(key) {
                Some(Some(value)) => Ok(Some(read::retain_value(transaction.inner, value)?)),
                Some(None) => Ok(None),
                None => read::get_value(
                    &transaction.tree,
                    &transaction.committed_reader()?,
                    transaction.inner,
                    key,
                ),
            }
        })
    }
    pub fn scan(&mut self, after: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.run(after.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                after,
                limit,
                false,
            )
        })
    }
    pub fn scan_reverse(&mut self, before: Option<&[u8]>, limit: usize) -> Result<Scan> {
        self.run(before.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                before,
                limit,
                true,
            )
        })
    }
    pub fn scan_prefix_bounded(
        &mut self,
        prefix: &[u8],
        cursor: Option<&[u8]>,
        opposite: Bound<&[u8]>,
        reverse: bool,
        limit: usize,
    ) -> Result<Scan> {
        self.run(cursor.map_or(0, <[u8]>::len), |transaction| {
            transaction.overlay.scan_bounded(
                &transaction.tree,
                &transaction.committed_reader()?,
                transaction.inner,
                ScanRange {
                    prefix,
                    cursor_key: cursor,
                    opposite,
                    limit,
                    reverse,
                },
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::{Limits, Store, device::Group};
    use crate::{
        PAGE_BYTES, Transaction,
        page::{PageRead, PageWrite},
    };

    fn batch_writer<'a>(tx: &'a mut Transaction<'_>) -> super::super::writer::Writer<'a> {
        let committed = tx.group.snapshot_reader().unwrap();
        super::super::writer::Writer {
            committed,
            inner: tx.inner,
            limit: tx.inner.budget.limits().max_write_bytes,
            group: &mut tx.group,
            appended: &mut tx.appended_bytes,
        }
    }

    fn store(path: &std::path::Path, cache_bytes: usize) -> Store {
        Store::new(
            Group::create_image(path, 32 << 20).unwrap(),
            Limits {
                cache_bytes,
                ..Limits::default()
            },
        )
        .unwrap()
    }

    #[test]
    fn logical_key_read_counter_includes_points_misses_and_scan_materializations() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(&dir.path().join("key-read-counter"), 2 << 20);
        store
            .transaction(|tx| {
                tx.put(b"p:a", b"a")?;
                tx.put(b"p:b", b"b")?;
                tx.put(b"outside", b"x")
            })
            .unwrap();
        let before = store.logical_key_reads();
        let snap = store.snapshot().unwrap();
        assert!(snap.get(b"missing").unwrap().is_none());
        assert!(
            snap.get_with(b"p:a", |raw| Ok(raw.len()))
                .unwrap()
                .is_some()
        );
        snap.visit_inline_sorted(&[b"p:a", b"p:b"], |_, value| {
            assert!(value.is_some());
            Ok(())
        })
        .unwrap();
        assert_eq!(snap.scan_prefix(b"p:", None, 2).unwrap().entries.len(), 2);
        assert_eq!(store.logical_key_reads() - before, 6);
        drop(snap);
        let mut tx = store.begin_write().unwrap();
        assert!(tx.get(b"p:a").unwrap().is_some());
        assert!(tx.get_committed(b"missing").unwrap().is_none());
        assert_eq!(store.logical_key_reads() - before, 8);
        tx.abort().unwrap();
    }

    #[test]
    fn raw_scan_preserves_row_admission_while_bounded_scan_uses_selected_rows() {
        let directory = tempfile::tempdir().unwrap();
        let limits = Limits {
            cache_bytes: 0,
            ..Limits::for_memory_budget(4 << 20).unwrap()
        };
        let store = Store::new(
            Group::create_image(directory.path().join("scan-admission"), 32 << 20).unwrap(),
            limits,
        )
        .unwrap();
        store
            .transaction(|tx| tx.put(b"prefix:key", b"value"))
            .unwrap();

        for reverse in [false, true] {
            let mut tx = store.begin_write().unwrap();
            let stats = store.budget_stats();
            assert_eq!(stats.cache_bytes, 0);
            // Enough for the scan page and selected small row, not the raw scan's
            // maximum-row admission. No reclaimable cache can relax this constraint.
            let available = store.limits().memory_bytes - stats.used_bytes;
            let _held = store.reserve_memory(available - (32 << 10)).unwrap();
            let bounded = tx
                .scan_prefix_bounded(b"prefix:", None, super::Bound::Unbounded, reverse, 1)
                .unwrap();
            assert_eq!(
                bounded.entries,
                vec![(b"prefix:key".to_vec(), b"value".to_vec())]
            );
            assert!(bounded.next_cursor.is_none());
            drop(bounded);

            let raw = if reverse {
                tx.scan_reverse(None, 1)
            } else {
                tx.scan(None, 1)
            };
            assert!(matches!(raw, Err(crate::Error::ResourceExhausted(_))));
            tx.abort().unwrap();
        }

        // Unrestricted reverse scan before the empty key must still enforce raw row
        // admission even at EOF, while bounded reverse scans stay on selected-row admission.
        {
            let mut tx = store.begin_write().unwrap();
            let stats = store.budget_stats();
            assert_eq!(stats.cache_bytes, 0);
            let available = store.limits().memory_bytes - stats.used_bytes;
            let _held = store.reserve_memory(available - (32 << 10)).unwrap();

            let bounded_empty = tx
                .scan_prefix_bounded(b"prefix:", Some(b""), super::Bound::Unbounded, true, 1)
                .unwrap();
            assert!(bounded_empty.entries.is_empty());
            assert!(bounded_empty.next_cursor.is_none());
            drop(bounded_empty);

            assert!(matches!(
                tx.scan_reverse(Some(b""), 1),
                Err(crate::Error::ResourceExhausted(_))
            ));
            tx.abort().unwrap();
        }
    }

    #[test]
    fn bounded_scan_materializes_zero_out_of_range_or_lookahead_values() {
        use std::ops::Bound;

        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("bounded-mat"), 2 << 20);
        let overflow = vec![0xCDu8; 40 * 1024];

        // Seed B+Tree with oversized overflow neighbors and small inline in-range rows.
        store
            .transaction(|tx| {
                tx.put(b"a:0", &overflow)?;
                tx.put(b"m:000", &overflow)?;
                for i in 1..=4u8 {
                    let key = format!("m:00{i}");
                    tx.put(key.as_bytes(), &[i; 8])?;
                }
                tx.put(b"m:005", &overflow)?;
                tx.put(b"z:0", &overflow)?;
                Ok(())
            })
            .unwrap();

        let mat_total = || {
            crate::tree::value_materializations()
                + crate::transaction::overlay_row_materializations()
        };

        // 1. Tree-only Snapshot: full-page lookahead onto an in-range overflow value (m:005 / m:000)
        //    and bounded scans next to overflow neighbors must perform zero overflow reads.
        {
            let snap = store.snapshot().unwrap();
            let ov_before = crate::tree::overflow_value_reads();
            let mat_before = mat_total();
            let fwd = snap
                .scan_prefix_bounded(b"m:", Some(b"m:000"), Bound::Included(b"m:005"), false, 4)
                .unwrap();
            assert_eq!(fwd.entries.len(), 4);
            assert!(fwd.next_cursor.is_some());
            assert_eq!(crate::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(mat_total() - mat_before, 4);

            let ov_before = crate::tree::overflow_value_reads();
            let mat_before = mat_total();
            let rev = snap
                .scan_prefix_bounded(b"m:", Some(b"m:005"), Bound::Included(b"m:000"), true, 4)
                .unwrap();
            assert_eq!(rev.entries.len(), 4);
            assert!(rev.next_cursor.is_some());
            assert_eq!(crate::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(mat_total() - mat_before, 4);

            let ov_before = crate::tree::overflow_value_reads();
            let mat_before = mat_total();
            let bounded_fwd = snap
                .scan_prefix_bounded(b"m:", Some(b"m:000"), Bound::Excluded(b"m:005"), false, 4)
                .unwrap();
            assert_eq!(bounded_fwd.entries.len(), 4);
            assert!(bounded_fwd.next_cursor.is_none());
            assert_eq!(crate::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(mat_total() - mat_before, 4);
        }

        // 2. Native writer with staged puts/updates/tombstones: lookahead & shadowed keys
        //    must not materialize unused B+Tree or overflow values.
        {
            let mut tx = store.begin_write().unwrap();
            tx.put(b"m:002", b"updated!").unwrap();
            tx.delete(b"m:003").unwrap();
            tx.put(b"m:0025", b"inserted").unwrap();
            tx.put(b"a:1", &overflow).unwrap();
            tx.put(b"z:1", &overflow).unwrap();

            let ov_before = crate::tree::overflow_value_reads();
            let mat_before = mat_total();
            let fwd = tx
                .scan_prefix_bounded(b"m:", Some(b"m:000"), Bound::Included(b"m:005"), false, 4)
                .unwrap();
            assert_eq!(fwd.entries.len(), 4);
            assert!(fwd.next_cursor.is_some());
            assert_eq!(crate::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(mat_total() - mat_before, 4);

            let ov_before = crate::tree::overflow_value_reads();
            let mat_before = mat_total();
            let rev = tx
                .scan_prefix_bounded(b"m:", Some(b"m:005"), Bound::Included(b"m:000"), true, 4)
                .unwrap();
            assert_eq!(rev.entries.len(), 4);
            assert!(rev.next_cursor.is_some());
            assert_eq!(crate::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(mat_total() - mat_before, 4);
            tx.abort().unwrap();
        }

        // 3. Committed delta overlay + B+Tree merge: lookahead onto in-range overflow value
        //    must perform zero overflow reads and zero discarded materializations.
        {
            store
                .commit_kv_ops(
                    &[
                        crate::KvOp::Put(b"m:002", b"wal_upd!"),
                        crate::KvOp::Delete(b"m:003"),
                        crate::KvOp::Put(b"m:0025", b"wal_ins!"),
                    ],
                    crate::DEFAULT_KV_COMMIT_TIMEOUT,
                )
                .unwrap();
            let snap = store.snapshot().unwrap();
            let ov_before = crate::tree::overflow_value_reads();
            let mat_before = mat_total();
            let fwd = snap
                .scan_prefix_bounded(b"m:", Some(b"m:000"), Bound::Included(b"m:005"), false, 4)
                .unwrap();
            assert_eq!(fwd.entries.len(), 4);
            assert!(fwd.next_cursor.is_some());
            assert_eq!(crate::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(mat_total() - mat_before, 4);

            let ov_before = crate::tree::overflow_value_reads();
            let mat_before = mat_total();
            let rev = snap
                .scan_prefix_bounded(b"m:", Some(b"m:005"), Bound::Included(b"m:000"), true, 4)
                .unwrap();
            assert_eq!(rev.entries.len(), 4);
            assert!(rev.next_cursor.is_some());
            assert_eq!(crate::tree::overflow_value_reads() - ov_before, 0);
            assert_eq!(mat_total() - mat_before, 4);
        }
    }

    #[test]
    fn writer_and_batch_cache_reuse_bypass_pending_and_reject_stale_headers() {
        // 1. Writer gets/scans share bounded cache, overlay & pending bytes stay separate, and committed payload reader works under view exhaustion.
        {
            let directory = tempfile::tempdir().unwrap();
            let mut counts = Vec::new();
            for cache_bytes in [0, 2 << 20] {
                let store = store(&directory.path().join(cache_bytes.to_string()), cache_bytes);
                store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
                let mut tx = store.begin_write().unwrap();
                let before = store.inner.cache.page_reads();
                for _ in 0..64 {
                    assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"value");
                }
                counts.push(store.inner.cache.page_reads() - before);
                let warm = store.inner.cache.page_reads();
                assert_eq!(tx.scan(None, 2).unwrap().entries[0].1, b"value");
                assert_eq!(tx.scan_reverse(None, 2).unwrap().entries[0].1, b"value");
                if cache_bytes != 0 {
                    assert_eq!(store.inner.cache.page_reads(), warm);
                }
                tx.abort().unwrap();
                assert!(store.budget_stats().cache_bytes <= cache_bytes);
            }
            assert_eq!(counts, [64, 1]);

            let store = Store::new(
                Group::create_image(directory.path().join("committed-pay"), 16 << 20).unwrap(),
                Limits {
                    max_transfer_bytes: PAGE_BYTES,
                    max_read_views: 1,
                    ..Limits::default()
                },
            )
            .unwrap();
            let published = store
                .transaction(|tx| tx.append_bytes(&[7; PAGE_BYTES]))
                .unwrap();
            let view = store.snapshot().unwrap();
            let mut tx = store.begin_write().unwrap();
            let pending = tx.append_bytes(&[9; PAGE_BYTES]).unwrap();
            let cost = tx.write_cost();
            let before = store.telemetry();
            tx.with_committed_payload_reader(|read| {
                let mut output = [0; PAGE_BYTES];
                read(published, &mut output)?;
                assert_eq!(output, [7; PAGE_BYTES]);
                assert!(read(pending, &mut output).is_err());
                assert!(matches!(
                    read(published, &mut [0; PAGE_BYTES + 1]),
                    Err(crate::Error::InvalidArgument(_))
                ));
                Ok(())
            })
            .unwrap();
            let after = store.telemetry();
            assert_eq!(tx.write_cost(), cost);
            assert_eq!(after.reads - before.reads, 3);
            assert_eq!(after.read_bytes - before.read_bytes, PAGE_BYTES as u64);
            assert_eq!(after.errors - before.errors, 2);
            assert!(matches!(
                store.snapshot(),
                Err(crate::Error::ResourceExhausted(_))
            ));
            tx.abort().unwrap();
            drop(view);
        }

        // 2. Overlay isolation, pending page cache bypass, and aborted address reuse.
        {
            let directory = tempfile::tempdir().unwrap();
            let store = store(&directory.path().join("pool"), 2 << 20);
            store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
            let old = store.snapshot().unwrap();
            assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
            let baseline = store.budget_stats().used_bytes;
            let cache_reads = store.inner.cache.page_reads();
            let abandoned = {
                let mut tx = store.begin_write().unwrap();
                tx.put(b"key", b"abandoned").unwrap();
                assert_eq!(tx.get_committed(b"key").unwrap().unwrap().as_ref(), b"old");
                assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"abandoned");
                let address = {
                    let mut writer = batch_writer(&mut tx);
                    let address = writer.append_page(&[7; PAGE_BYTES]).unwrap();
                    assert!(!writer.committed.committed_page_candidate(address).unwrap());
                    assert_eq!(writer.read_page(address).unwrap(), [7; PAGE_BYTES]);
                    address
                };
                tx.abort().unwrap();
                address
            };
            assert_eq!(store.budget_stats().used_bytes, baseline);
            assert_eq!(store.inner.cache.page_reads(), cache_reads);
            let mut tx = store.begin_write().unwrap();
            {
                let mut writer = batch_writer(&mut tx);
                let reused = writer.append_page(&[9; PAGE_BYTES]).unwrap();
                assert_eq!(reused, abandoned);
                assert_eq!(writer.read_page(reused).unwrap(), [9; PAGE_BYTES]);
            }
            tx.abort().unwrap();
            assert_eq!(old.get(b"key").unwrap().unwrap().as_ref(), b"old");
        }

        // 3. Batch writer reuses warm pages, overlay commit avoids extra positional reads, and corrupt segment headers fail closed.
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            let directory = tempfile::tempdir().unwrap();
            let mut calls = Vec::new();
            for cache_bytes in [0, 2 << 20] {
                let store = store(
                    &directory.path().join(format!("c{cache_bytes}")),
                    cache_bytes,
                );
                store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
                let mut tx = store.begin_write().unwrap();
                let root = tx.root().unwrap();
                assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"old");
                if cache_bytes != 0 {
                    let before = crate::device::read_syscalls();
                    let writer = batch_writer(&mut tx);
                    for _ in 0..16 {
                        writer.read_page(root).unwrap();
                    }
                    assert_eq!(crate::device::read_syscalls() - before, 0);
                }
                let before = crate::device::read_syscalls();
                tx.put(b"key", b"new").unwrap();
                tx.commit().unwrap();
                calls.push(crate::device::read_syscalls() - before);
                assert_eq!(store.get(b"key").unwrap().unwrap().as_ref(), b"new");
            }
            assert_eq!(calls, [2, 1]);

            let path = directory.path().join("corrupt-hdr");
            let store = store(&path, 16 << 20);
            let btree_base = store.block_container().btree_window().0;
            store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
            assert_eq!(store.get(b"key").unwrap().unwrap().as_ref(), b"old");
            let root = store.root().unwrap().unwrap();
            store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let offset =
                btree_base + crate::format::DATA_START + root.segment * crate::SEGMENT_BYTES + 100;
            let mut byte = [0];
            file.read_exact_at(&mut byte, offset).unwrap();
            byte[0] ^= 0x80;
            file.write_all_at(&byte, offset).unwrap();
            file.sync_all().unwrap();
            let mut tx = store.begin_write().unwrap();
            assert!(tx.group.read_page(root).is_ok());
            assert!(matches!(
                batch_writer(&mut tx).read_verified_page(root),
                Err(crate::Error::Corruption(_))
            ));
            tx.abort().unwrap();
        }
    }

    #[test]
    fn checksum_proof_sharing_excludes_pending_pages_and_rechecks_unverified_reads() {
        // 1. Checksum proof is shared across snapshot/writer/batch reads, never inherited by pending pages.
        {
            let directory = tempfile::tempdir().unwrap();
            let store = store(&directory.path().join("proof"), 2 << 20);
            store.transaction(|tx| tx.put(b"key", b"old")).unwrap();
            let snapshot = store.snapshot().unwrap();
            let before = crate::tree::codec::checksum_checks();
            for _ in 0..32 {
                assert_eq!(snapshot.get(b"key").unwrap().unwrap().as_ref(), b"old");
            }
            assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
            let root = snapshot.root().unwrap();
            let mut tx = store.begin_write().unwrap();
            for _ in 0..32 {
                assert_eq!(tx.get(b"key").unwrap().unwrap().as_ref(), b"old");
            }
            let mut writer = batch_writer(&mut tx);
            for _ in 0..32 {
                writer.read_verified_page(root).unwrap();
            }
            assert_eq!(crate::tree::codec::checksum_checks() - before, 1);
            let bytes = writer.read_page(root).unwrap();
            let pending = writer.append_page(&bytes).unwrap();
            for _ in 0..2 {
                writer.read_verified_page(pending).unwrap();
            }
            assert_eq!(crate::tree::codec::checksum_checks() - before, 3);
            drop(writer);
            tx.abort().unwrap();

            // Default PageRead rechecks every read and VerifiedPage owns an immutable copy.
            let tx = store.begin_write().unwrap();
            let direct_before = crate::tree::codec::checksum_checks();
            for _ in 0..4 {
                tx.group.read_verified_page(root).unwrap();
            }
            assert_eq!(crate::tree::codec::checksum_checks() - direct_before, 4);
            let mut original = tx.group.read_page(root).unwrap();
            let verified = crate::page::VerifiedPage::new(original).unwrap();
            original[100] ^= 0x80;
            assert_ne!(verified.bytes(), &original);
            assert!(crate::page::VerifiedPage::new(original).is_err());
            tx.abort().unwrap();
        }

        // 2. Concurrent readers share one checksum proof for the same immutable cached bytes.
        let directory = tempfile::tempdir().unwrap();
        let store = store(&directory.path().join("concurrent-proof"), 2 << 20);
        store.transaction(|tx| tx.put(b"key", b"value")).unwrap();
        let snapshot = std::sync::Arc::new(store.snapshot().unwrap());
        snapshot.read_page(snapshot.root().unwrap()).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(5));
        let mut threads = Vec::new();
        for _ in 0..4 {
            let snapshot = snapshot.clone();
            let barrier = barrier.clone();
            threads.push(std::thread::spawn(move || {
                barrier.wait();
                let before = crate::tree::codec::checksum_checks();
                for _ in 0..32 {
                    assert_eq!(snapshot.get(b"key").unwrap().unwrap().as_ref(), b"value");
                }
                crate::tree::codec::checksum_checks() - before
            }));
        }
        barrier.wait();
        let total: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(total, 1);
    }
}
