use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::vec::IntoIter;

use ::model::{Error, ObjectPage, Result};
use contracts::files::{DirEntry, FileKind, MAX_DIR_PAGE_LIMIT};
use contracts::{BlobPort, MAX_OBJECT_BATCH, NamespacePort, ObjectService};

use super::{FileObjects, object_error};
use crate::FileSystem;

const MAX_KEY_BYTES: usize = contracts::validation::MAX_OBJECT_KEY_BYTES;

struct Frame {
    inode: u64,
    cookie: u64,
    path_len: usize,
    buffered: IntoIter<DirEntry>,
    eof: bool,
}

impl Frame {
    fn new(inode: u64, path_len: usize) -> Self {
        Self {
            inode,
            cookie: 0,
            path_len,
            buffered: Vec::new().into_iter(),
            eof: false,
        }
    }

    fn next_entry<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync>(
        &mut self,
        fs: &FileSystem<M, B>,
    ) -> Result<Option<DirEntry>> {
        if let Some(entry) = self.buffered.next() {
            return Ok(Some(entry));
        }
        if self.eof {
            return Ok(None);
        }
        let page = fs
            .readdir_plus(self.inode, self.cookie, MAX_DIR_PAGE_LIMIT)
            .map_err(object_error)?;
        self.eof = page.eof;
        self.buffered = page.entries.into_iter();
        Ok(self.buffered.next())
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static>
    FileObjects<M, B>
{
    pub(crate) fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        if limit == 0
            || limit > MAX_OBJECT_BATCH
            || prefix.len() > MAX_KEY_BYTES
            || prefix.contains('\0')
            || after.is_some_and(|after| after.len() > MAX_KEY_BYTES)
        {
            return Err(Error::InvalidArgument(
                "invalid shared object list bounds".into(),
            ));
        }
        if let Some(page) = self.list_native(prefix, after, limit)? {
            return Ok(page);
        }
        let (candidates, more) =
            collect_fallback_candidates(self.filesystem.as_ref(), prefix, after, limit)?;
        let mut objects = Vec::with_capacity(candidates.len());
        for key in candidates {
            match self.head_object(self.dataset, &key) {
                Ok(object) => objects.push(object),
                Err(Error::NotFound | Error::Conflict(_)) => {
                    return Err(Error::Conflict(
                        "namespace changed while listing objects".into(),
                    ));
                }
                Err(error) => return Err(error),
            }
        }
        let next_cursor = if more {
            objects.last().map(|object| object.key.clone())
        } else {
            None
        };
        Ok(ObjectPage {
            objects,
            next_cursor,
        })
    }
}

fn collect_fallback_candidates<M: NamespacePort + Send + Sync, B: BlobPort + Send + Sync>(
    fs: &FileSystem<M, B>,
    prefix: &str,
    after: Option<&str>,
    limit: usize,
) -> Result<(BTreeSet<String>, bool)> {
    if after.is_some_and(|a| a > prefix && !a.starts_with(prefix)) {
        return Ok((BTreeSet::new(), false));
    }
    let candidate_limit = limit + 1;
    let mut candidates: BTreeSet<String> = BTreeSet::new();
    let mut path = String::new();
    let mut stack = vec![Frame::new(fs.root(), 0)];
    while let Some(frame) = stack.last_mut() {
        path.truncate(frame.path_len);
        let Some(entry) = frame.next_entry(fs)? else {
            stack.pop();
            continue;
        };
        if entry.cookie <= frame.cookie {
            return Err(Error::Corruption(
                "non-progressing filesystem directory cookie"
                    .to_owned()
                    .into(),
            ));
        }
        frame.cookie = entry.cookie;
        let sep_len = usize::from(frame.path_len > 0);
        if frame.path_len + sep_len + entry.name.len() > MAX_KEY_BYTES {
            continue;
        }
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(&entry.name);
        let upper = (candidates.len() >= candidate_limit)
            .then(|| candidates.last().map(String::as_str))
            .flatten();
        let maybe_file = file_could_match(&path, prefix, after, upper);
        let maybe_dir = dir_could_match(&path, prefix, after, upper);
        if !maybe_file && !maybe_dir {
            continue;
        }
        let attributes = match entry.attrs {
            Some(attributes) => attributes,
            None => match fs.getattr(entry.inode) {
                Ok(attributes) => attributes,
                Err(crate::model::Error::NotFound | crate::model::Error::Stale) => continue,
                Err(error) => return Err(object_error(error)),
            },
        };
        match attributes.kind {
            FileKind::Directory if maybe_dir => {
                stack.push(Frame::new(entry.inode, path.len()));
            }
            FileKind::File if maybe_file => {
                candidates.insert(path.clone());
                if candidates.len() > candidate_limit {
                    candidates.pop_last();
                }
            }
            _ => {}
        }
    }
    let more = candidates.len() > limit;
    if more {
        candidates.pop_last();
    }
    Ok((candidates, more))
}

fn file_could_match(path: &str, prefix: &str, after: Option<&str>, upper: Option<&str>) -> bool {
    path.starts_with(prefix) && after.is_none_or(|a| path > a) && upper.is_none_or(|u| path < u)
}

fn dir_could_match(path: &str, prefix: &str, after: Option<&str>, upper: Option<&str>) -> bool {
    path.len() + 1 < MAX_KEY_BYTES
        && dir_matches_prefix(path, prefix)
        && after.is_none_or(|a| dir_after_ok(path, a))
        && upper.is_none_or(|u| cmp_dir_prefix(path, u).is_lt())
}

fn dir_matches_prefix(path: &str, prefix: &str) -> bool {
    path.starts_with(prefix)
        || prefix
            .strip_prefix(path)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn dir_after_ok(path: &str, after: &str) -> bool {
    let p = path.as_bytes();
    let a = after.as_bytes();
    let shared = p.len().min(a.len());
    match p[..shared].cmp(&a[..shared]) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => a.len() <= p.len() || a[p.len()] <= b'/',
    }
}

fn cmp_dir_prefix(path: &str, other: &str) -> Ordering {
    let p = path.as_bytes();
    let o = other.as_bytes();
    let shared = p.len().min(o.len());
    match p[..shared].cmp(&o[..shared]) {
        Ordering::Equal => {}
        ord => return ord,
    }
    if o.len() <= p.len() {
        Ordering::Greater
    } else {
        match b'/'.cmp(&o[p.len()]) {
            Ordering::Equal => {
                if o.len() == p.len() + 1 {
                    Ordering::Equal
                } else {
                    Ordering::Less
                }
            }
            ord => ord,
        }
    }
}
