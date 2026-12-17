use crate::{FileSystem, format::*, model::*};
use contracts::files::{DirEntry, DirPage, FileKind, MAX_DIR_PAGE_LIMIT, NameDirPage};
use contracts::{BlobPort, NamespacePort};

pub(crate) fn decode_named_entry(key: &[u8], value: &[u8]) -> Result<DirEntry> {
    if !(9..=263).contains(&key.len()) || value.len() != 16 {
        return Err(corrupt("invalid directory entry"));
    }
    let name = std::str::from_utf8(&key[8..])
        .map_err(|_| corrupt("invalid directory name"))?
        .to_owned();
    let mut cursor = ::model::binary::ByteCursor::new(value);
    Ok(DirEntry {
        inode: cursor.read_u64_be()?,
        cookie: cursor.read_u64_be()?,
        name,
        attrs: None,
    })
}

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    pub fn readdir_names(
        &self,
        inode: u64,
        after: Option<&str>,
        limit: usize,
    ) -> Result<NameDirPage> {
        if limit == 0
            || limit > MAX_DIR_PAGE_LIMIT
            || after.is_some_and(|s| s.len() > 255 || s.contains('/'))
        {
            // Preserve fenced-owner error precedence without capturing a snapshot for invalid input.
            self.require_approval_healthy()?;
            return Err(Error::Invalid);
        }
        let (tx, pending) = self.read_transaction_for_dataset()?;
        let directory = self
            .projected_node_ref_at(&tx, inode, pending.as_ref())?
            .attrs;
        if directory.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        let table = tx.open_table(ENTRIES).map_err(backend)?;
        let mut start = inode.to_be_bytes().to_vec();
        if let Some(after) = after {
            start.extend(after.as_bytes());
        }
        let lower = if after.is_some() {
            std::ops::Bound::Excluded(start.as_slice())
        } else {
            std::ops::Bound::Included(start.as_slice())
        };
        let mut entries = Vec::with_capacity(limit + 1);
        for row in table
            .range::<&[u8]>((lower, std::ops::Bound::Unbounded))
            .map_err(backend)?
        {
            let (k, v) = row.map_err(backend)?;
            if !k.value().starts_with(&inode.to_be_bytes()) {
                break;
            }
            entries.push(decode_named_entry(k.value(), v.value())?);
            if entries.len() > limit {
                break;
            }
        }
        let eof = entries.len() <= limit;
        if !eof {
            entries.pop();
        }
        for entry in &mut entries {
            entry.attrs = Some(
                self.projected_node_ref_at(&tx, entry.inode, pending.as_ref())?
                    .attrs,
            );
        }
        Ok(NameDirPage {
            directory,
            entries,
            eof,
        })
    }
    pub fn lookup(&self, parent: u64, name: &str) -> Result<u64> {
        self.require_approval_healthy()?;
        let tx = self.database.begin_read().map_err(backend)?;
        self.lookup_at(&tx, parent, name)
    }
    pub(crate) fn lookup_at(
        &self,
        tx: &volume::kv::ReadTransaction,
        parent: u64,
        name: &str,
    ) -> Result<u64> {
        let node = self.node_at(tx, parent)?;
        if node.attrs.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        if name == "." {
            return Ok(parent);
        }
        if name == ".." {
            return Ok(node.parent);
        }
        let key = name_key(parent, name)?;
        let table = tx.open_table(ENTRIES).map_err(backend)?;
        let value = table
            .get(key.as_slice())
            .map_err(backend)?
            .ok_or(Error::NotFound)?;
        let b = value.value();
        if b.len() != 16 {
            return Err(corrupt("invalid directory entry"));
        }
        Ok(::model::binary::read_u64_be(&b[..8])?)
    }
    pub fn readdir(&self, inode: u64, after: u64, limit: usize) -> Result<DirPage> {
        self.readdir_inner(inode, after, limit, false)
    }

    pub fn readdir_plus(&self, inode: u64, after: u64, limit: usize) -> Result<DirPage> {
        self.readdir_inner(inode, after, limit, true)
    }

    fn readdir_inner(
        &self,
        inode: u64,
        after: u64,
        limit: usize,
        include_attrs: bool,
    ) -> Result<DirPage> {
        if limit == 0 || limit > 128 {
            return Err(Error::Invalid);
        }
        let (tx, pending) = if include_attrs {
            self.read_transaction_for_dataset()?
        } else {
            self.require_approval_healthy()?;
            (self.database.begin_read().map_err(backend)?, None)
        };
        if self.node_at(&tx, inode)?.attrs.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        let table = tx.open_table(COOKIES).map_err(backend)?;
        let start = block_key(inode, after);
        let mut entries = Vec::with_capacity(limit + 1);
        for row in table
            .range::<&[u8]>((
                std::ops::Bound::Excluded(start.as_slice()),
                std::ops::Bound::Unbounded,
            ))
            .map_err(backend)?
        {
            let (k, v) = row.map_err(backend)?;
            let b = k.value();
            if !b.starts_with(&inode.to_be_bytes()) {
                break;
            }
            if b.len() != 16 || v.value().len() < 9 || v.value().len() > 263 {
                return Err(corrupt("invalid directory cookie"));
            }
            let cookie = ::model::binary::read_u64_be(&b[8..])?;
            let data = v.value();
            let child = ::model::binary::read_u64_be(&data[..8])?;
            let name = std::str::from_utf8(&data[8..])
                .map_err(|_| corrupt("invalid directory name"))?
                .to_owned();
            entries.push(DirEntry {
                cookie,
                name,
                inode: child,
                attrs: None,
            });
            if entries.len() > limit {
                break;
            }
        }
        let eof = entries.len() <= limit;
        if !eof {
            entries.pop();
        }
        if include_attrs {
            for entry in &mut entries {
                entry.attrs = match self.projected_node_ref_at(&tx, entry.inode, pending.as_ref()) {
                    Ok(node) => Some(node.attrs),
                    Err(Error::Stale | Error::NotFound) => None,
                    Err(err) => return Err(err),
                };
            }
        }
        Ok(DirPage { entries, eof })
    }
}
