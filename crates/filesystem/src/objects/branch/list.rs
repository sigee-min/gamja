use super::super::branch_codec::{decode_branch_entry, entry_to_object_info};
use super::{BranchedObjectService, ObjectBranchView, resolve_non_main_selector};
use ::model::{DatasetId, Error, ObjectInfo, ObjectPage, Result};
use contracts::{
    ObjectService,
    branch::BranchSelector,
    branch_cow::{branch_obj_key, branch_obj_prefix},
};
use std::{cmp::Ordering, collections::VecDeque};

const MAX_BRANCH_SCAN_PAGE: usize = 256;

impl BranchedObjectService {
    pub fn list_objects_branch(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        selector: Option<&BranchSelector>,
    ) -> Result<ObjectPage> {
        let Some(sel) = resolve_non_main_selector(selector) else {
            return self.inner.list_objects(dataset, prefix, after, limit);
        };
        if limit == 0 || limit > contracts::MAX_OBJECT_BATCH {
            return Err(Error::InvalidArgument(
                "object list limit must be 1..=128".into(),
            ));
        }
        if prefix.len() > contracts::validation::MAX_OBJECT_KEY_BYTES || prefix.contains('\0') {
            return Err(Error::InvalidArgument(
                "invalid shared object list bounds".into(),
            ));
        }
        let view = self.open_branch_view(sel)?;
        let ds_prefix = branch_obj_prefix(dataset);
        let mut scan_prefix = Vec::with_capacity(ds_prefix.len() + prefix.len());
        scan_prefix.extend_from_slice(&ds_prefix);
        scan_prefix.extend_from_slice(prefix.as_bytes());
        let after_key = match after {
            Some(a) => Some(branch_obj_key(dataset, a)?),
            None => None,
        };

        let overlay_page_limit = (limit + 1).clamp(16, MAX_BRANCH_SCAN_PAGE);
        let base_page_limit = (limit + 1).clamp(16, contracts::MAX_OBJECT_BATCH);
        let mut overlay = OverlayPageCursor::new(
            view.as_ref(),
            dataset,
            &ds_prefix,
            &scan_prefix,
            after_key,
            overlay_page_limit,
        );
        let mut base =
            BasePageCursor::new(self.inner.as_ref(), dataset, prefix, after, base_page_limit);

        let mut objects = Vec::with_capacity(limit + 1);
        while objects.len() <= limit {
            let cmp = match (overlay.peek_key()?, base.peek_key()?) {
                (Some(ok), Some(bk)) => Some(ok.cmp(bk)),
                (Some(_), None) => Some(Ordering::Less),
                (None, Some(_)) => Some(Ordering::Greater),
                (None, None) => None,
            };
            match cmp {
                None => break,
                Some(Ordering::Less) => {
                    if let Some((_, Some(info))) = overlay.pop() {
                        objects.push(info);
                    }
                }
                Some(Ordering::Equal) => {
                    let _ = base.pop();
                    if let Some((_, Some(info))) = overlay.pop() {
                        objects.push(info);
                    }
                }
                Some(Ordering::Greater) => {
                    if let Some(info) = base.pop() {
                        objects.push(info);
                    }
                }
            }
        }

        let has_more = objects.len() > limit;
        if has_more {
            objects.truncate(limit);
        }
        let next_cursor = if has_more {
            objects.last().map(|o| o.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
}

/// Bounded streaming cursor over `ObjectBranchView::scan_prefix`.
struct OverlayPageCursor<'a> {
    view: &'a dyn ObjectBranchView,
    dataset: DatasetId,
    ds_prefix: &'a [u8],
    scan_prefix: &'a [u8],
    after_key: Option<Vec<u8>>,
    page_limit: usize,
    buf: VecDeque<(String, Option<ObjectInfo>)>,
    exhausted: bool,
}

impl<'a> OverlayPageCursor<'a> {
    fn new(
        view: &'a dyn ObjectBranchView,
        dataset: DatasetId,
        ds_prefix: &'a [u8],
        scan_prefix: &'a [u8],
        after_key: Option<Vec<u8>>,
        page_limit: usize,
    ) -> Self {
        Self {
            view,
            dataset,
            ds_prefix,
            scan_prefix,
            after_key,
            page_limit,
            buf: VecDeque::new(),
            exhausted: false,
        }
    }

    fn peek_key(&mut self) -> Result<Option<&str>> {
        while self.buf.is_empty() && !self.exhausted {
            let rows = self.view.scan_prefix(
                self.scan_prefix,
                self.after_key.as_deref(),
                self.page_limit,
            )?;
            if rows.is_empty() {
                self.exhausted = true;
                break;
            }
            let as_of_gen = self.view.as_of_generation();
            for (raw_k, raw_v) in rows {
                if let Some(key_bytes) = raw_k.strip_prefix(self.ds_prefix)
                    && let Ok(key_str) = std::str::from_utf8(key_bytes)
                {
                    let entry = decode_branch_entry(&raw_v)?;
                    // Materialize metadata and drop raw_v/inline payloads immediately so only
                    // O(limit) ObjectInfo records remain buffered.
                    let info = entry_to_object_info(self.dataset, key_str, as_of_gen, &entry)?;
                    self.buf.push_back((key_str.to_owned(), info));
                }
                self.after_key = Some(raw_k);
            }
        }
        Ok(self.buf.front().map(|(k, _)| k.as_str()))
    }

    fn pop(&mut self) -> Option<(String, Option<ObjectInfo>)> {
        self.buf.pop_front()
    }
}

/// Bounded streaming cursor over `ObjectService::list_objects`.
struct BasePageCursor<'a> {
    inner: &'a dyn ObjectService,
    dataset: DatasetId,
    prefix: &'a str,
    after: Option<String>,
    page_limit: usize,
    buf: VecDeque<ObjectInfo>,
    exhausted: bool,
}

impl<'a> BasePageCursor<'a> {
    fn new(
        inner: &'a dyn ObjectService,
        dataset: DatasetId,
        prefix: &'a str,
        after: Option<&str>,
        page_limit: usize,
    ) -> Self {
        Self {
            inner,
            dataset,
            prefix,
            after: after.map(str::to_owned),
            page_limit,
            buf: VecDeque::new(),
            exhausted: false,
        }
    }

    fn peek_key(&mut self) -> Result<Option<&str>> {
        if self.buf.is_empty() && !self.exhausted {
            let page = self.inner.list_objects(
                self.dataset,
                self.prefix,
                self.after.as_deref(),
                self.page_limit,
            )?;
            self.after = page.next_cursor;
            if self.after.is_none() || page.objects.is_empty() {
                self.exhausted = true;
            }
            self.buf.extend(page.objects);
        }
        Ok(self.buf.front().map(|obj| obj.key.as_str()))
    }

    fn pop(&mut self) -> Option<ObjectInfo> {
        self.buf.pop_front()
    }
}
