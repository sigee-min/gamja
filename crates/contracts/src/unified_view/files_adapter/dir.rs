#![forbid(unsafe_code)]
//! Directory paging with bounded `ShardedCache` cursor paging.

use super::{ProjectedFilesAdapter, helpers::to_file_attributes};
use crate::{
    files::{DirEntry, DirPage, FilesError, FilesResult, MAX_DIR_PAGE_LIMIT, NameDirPage},
    unified_view::ProjectedDirPage,
};

pub(super) const MAX_COOKIE_CACHE_ENTRIES: usize = 16_384;

impl ProjectedFilesAdapter {
    pub(super) fn readdir_with_cursor_cache(
        &self,
        directory: u64,
        after_cookie: u64,
        limit: usize,
    ) -> FilesResult<DirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir limit must be positive"));
        }
        let capped = limit.min(MAX_DIR_PAGE_LIMIT);
        if after_cookie == u64::MAX {
            return Ok(DirPage {
                entries: Vec::new(),
                eof: true,
            });
        }
        let page = if after_cookie == 0 {
            self.port
                .readdir_page(
                    &self.projection_id,
                    directory,
                    None,
                    capped,
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?
        } else if let Some(after_name) = self.cursor_cache.get(&(directory, after_cookie)) {
            self.port
                .readdir_page(
                    &self.projection_id,
                    directory,
                    Some(&after_name),
                    capped,
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?
        } else {
            self.readdir_page_by_ordinal(directory, after_cookie, capped)?
        };

        let mut entries = Vec::with_capacity(page.entries.len());
        for (idx, node) in page.entries.into_iter().enumerate() {
            let cookie = after_cookie
                .checked_add(1 + idx as u64)
                .ok_or_else(|| FilesError::invalid("readdir cookie overflow"))?;
            entries.push(DirEntry {
                cookie,
                name: node.name,
                inode: node.inode,
                attrs: None,
            });
        }

        for entry in &entries {
            self.cursor_cache
                .insert((directory, entry.cookie), entry.name.clone());
        }
        Ok(DirPage {
            entries,
            eof: page.eof,
        })
    }

    fn readdir_page_by_ordinal(
        &self,
        directory: u64,
        skip_count: u64,
        limit: usize,
    ) -> FilesResult<ProjectedDirPage> {
        let mut skipped = 0u64;
        let mut cursor: Option<String> = None;
        while skipped < skip_count {
            let remaining = (skip_count - skipped).min(MAX_DIR_PAGE_LIMIT as u64) as usize;
            let mut page = self
                .port
                .readdir_page(
                    &self.projection_id,
                    directory,
                    cursor.as_deref(),
                    remaining,
                    &self.principal,
                    &self.roles,
                )
                .map_err(FilesError::from)?;
            if page.entries.is_empty() || page.eof {
                page.entries.clear();
                page.eof = true;
                return Ok(page);
            }
            skipped += page.entries.len() as u64;
            cursor = page.entries.last().map(|node| node.name.clone());
        }
        self.port
            .readdir_page(
                &self.projection_id,
                directory,
                cursor.as_deref(),
                limit,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)
    }

    pub(super) fn readdir_by_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<NameDirPage> {
        if limit == 0 {
            return Err(FilesError::invalid("readdir_names limit must be positive"));
        }
        let capped = limit.min(MAX_DIR_PAGE_LIMIT);
        let page = self
            .port
            .readdir_page(
                &self.projection_id,
                directory,
                after_name,
                capped,
                &self.principal,
                &self.roles,
            )
            .map_err(FilesError::from)?;
        let entries = page
            .entries
            .into_iter()
            .map(|node| DirEntry {
                cookie: node.inode,
                attrs: Some(to_file_attributes(&node)),
                name: node.name,
                inode: node.inode,
            })
            .collect();
        Ok(NameDirPage {
            directory: to_file_attributes(&page.directory),
            entries,
            eof: page.eof,
        })
    }
}
