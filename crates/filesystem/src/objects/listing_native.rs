use super::{FileObjects, object_error};
use crate::{NativeListing, NativeListingNode, model::Error as FsError};
use ::model::{Error, MAX_META_BYTES, ObjectInfo, ObjectPage, Result};
use contracts::{
    BlobPort, MAX_OBJECT_BATCH, NamespacePort,
    files::{DirEntry, FileKind},
};

const KEY_BYTES: usize = contracts::validation::MAX_OBJECT_KEY_BYTES;
const NAME_BYTES: usize = 255;

struct Position {
    name: String,
    exclusive: bool,
}

struct Frame {
    inode: u64,
    path_len: usize,
    position: Position,
    next: Option<DirEntry>,
    deferred: Vec<DirEntry>,
    exhausted: bool,
}

struct Work(usize);

impl Work {
    fn step(&mut self) -> bool {
        if let Some(remaining) = self.0.checked_sub(1) {
            self.0 = remaining;
            true
        } else {
            false
        }
    }
}

impl<M: NamespacePort + Send + Sync + 'static, B: BlobPort + Send + Sync + 'static>
    FileObjects<M, B>
{
    pub(super) fn list_native(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Option<ObjectPage>> {
        let after = after.unwrap_or_default();
        let lower = prefix.max(after);
        let Some(view) = self.filesystem.native_listing().map_err(object_error)? else {
            return Ok(None);
        };
        if !lower.starts_with(prefix) {
            return Ok(Some(ObjectPage {
                objects: Vec::new(),
                next_cursor: None,
            }));
        }
        // Charge the transient frontier and staged results before walking. The returned
        // ObjectPage uses its ordinary accounting after the view and this lease drop.
        let mut work = Work(4 * (limit + 1) + MAX_OBJECT_BATCH);
        let frontier =
            work.0 * (2 * size_of::<Frame>() + 2 * size_of::<DirEntry>() + 4 * (NAME_BYTES + 1));
        let results = limit * (size_of::<ObjectInfo>() + KEY_BYTES + MAX_META_BYTES + 128);
        let _memory = match self
            .filesystem
            .reserve_read_plan(frontier + results + 2 * KEY_BYTES)
        {
            Ok(memory) => memory,
            Err(FsError::Storage(Error::ResourceExhausted(_))) => return Ok(None),
            Err(error) => return Err(object_error(error)),
        };
        let mut path = String::with_capacity(KEY_BYTES);
        let Some(root) = open_frame(&view, self.filesystem.root(), &path, lower, &mut work)? else {
            return Ok(None);
        };
        let mut stack = vec![root];
        let mut objects = Vec::with_capacity(limit);
        let mut more = false;
        while let Some(frame) = stack.last_mut() {
            path.truncate(frame.path_len);
            if !frame.exhausted && frame.next.is_none() {
                if !work.step() {
                    return Ok(None);
                }
                frame.next = view
                    .next_entry(frame.inode, &frame.position.name, frame.position.exclusive)
                    .map_err(object_error)?;
                if frame
                    .next
                    .as_ref()
                    .is_some_and(|entry| !valid_name(&entry.name))
                {
                    return Err(Error::Corruption(
                        "invalid filesystem directory name".into(),
                    ));
                }
                frame.exhausted = frame.next.is_none();
            }
            if let Some(entry) = frame.deferred.pop_if(|entry| {
                frame
                    .next
                    .as_ref()
                    .is_none_or(|next| directory_before(&entry.name, &next.name))
            }) {
                if push_directory(&mut path, &entry.name, prefix, after) {
                    let Some(child) = open_frame(&view, entry.inode, &path, lower, &mut work)?
                    else {
                        return Ok(None);
                    };
                    stack.push(child);
                }
                continue;
            }
            let Some(entry) = frame.next.take() else {
                stack.pop();
                continue;
            };
            frame.position.name.clear();
            frame.position.name.push_str(&entry.name);
            frame.position.exclusive = true;
            if path.len() + entry.name.len() > KEY_BYTES {
                continue;
            }
            path.push_str(&entry.name);
            // Earlier virtual directory names have already been visited above.
            if !path.starts_with(prefix) && path.as_str() > prefix {
                break;
            }
            if !work.step() {
                return Ok(None);
            }
            let Some(node) = entry_node(&view, entry.inode)? else {
                continue;
            };
            match node.kind() {
                FileKind::Directory => frame.deferred.push(entry),
                FileKind::File => {
                    if !path.starts_with(prefix) || path.as_str() <= after {
                        continue;
                    }
                    if objects.len() == limit {
                        more = true;
                        break;
                    }
                    if !work.step() {
                        return Ok(None);
                    }
                    let (attrs, hash, metadata) = node.metadata().map_err(object_error)?;
                    objects.push(self.describe(&path, &attrs, hash, metadata)?);
                }
                _ => {}
            }
        }
        let next_cursor = if more {
            objects.last().map(|object| object.key.clone())
        } else {
            None
        };
        Ok(Some(ObjectPage {
            objects,
            next_cursor,
        }))
    }
}

fn open_frame<M: NamespacePort, B: BlobPort>(
    view: &NativeListing<'_, M, B>,
    inode: u64,
    path: &str,
    lower: &str,
    work: &mut Work,
) -> Result<Option<Frame>> {
    let start = lower
        .strip_prefix(path)
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    if start.len() > NAME_BYTES {
        return Ok(None);
    }
    let mut frame = Frame {
        inode,
        path_len: path.len(),
        position: Position {
            name: start.to_owned(),
            exclusive: false,
        },
        next: None,
        deferred: Vec::new(),
        exhausted: false,
    };
    // Inclusive raw seek would skip directories whose short name is below the
    // bound but whose virtual name plus slash is above it. Skip char probes when
    // the directory inode tracks zero child subdirectories (`SF-87`).
    let has_probes = start
        .char_indices()
        .skip(1)
        .any(|(end, next)| next < '/' && valid_name(&start[..end]));
    if !has_probes {
        return Ok(Some(frame));
    }
    if view.node(inode).map_err(object_error)?.subdir_count() == 0 {
        return Ok(Some(frame));
    }
    for (end, next) in start.char_indices().skip(1) {
        let name = &start[..end];
        if next >= '/' || !valid_name(name) {
            continue;
        }
        if !work.step() {
            return Ok(None);
        }
        let Some(entry) = view.probe_entry(inode, name).map_err(object_error)? else {
            continue;
        };
        if !work.step() {
            return Ok(None);
        }
        if entry_node(view, entry.inode)?.is_some_and(|node| node.kind() == FileKind::Directory) {
            frame.deferred.push(entry);
        }
    }
    Ok(Some(frame))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !matches!(name, "." | "..") && !name.contains(['/', '\0'])
}

fn entry_node<'a, M: NamespacePort, B: BlobPort>(
    view: &'a NativeListing<'_, M, B>,
    inode: u64,
) -> Result<Option<NativeListingNode<'a>>> {
    match view.node(inode) {
        Ok(node) => Ok(Some(node)),
        Err(FsError::Stale | FsError::NotFound) => Ok(None),
        Err(error) => Err(object_error(error)),
    }
}

fn directory_before(directory: &str, raw: &str) -> bool {
    match raw.strip_prefix(directory) {
        Some(suffix) => suffix.as_bytes().first().is_some_and(|&next| next > b'/'),
        None => directory < raw,
    }
}

fn push_directory(path: &mut String, name: &str, prefix: &str, after: &str) -> bool {
    // No valid descendant can fit when even its parent slash would fill the key.
    if path.len() + name.len() + 1 >= KEY_BYTES {
        return false;
    }
    path.push_str(name);
    path.push('/');
    (path.starts_with(prefix) || prefix.starts_with(path.as_str()))
        && (after < path.as_str() || after.starts_with(path.as_str()))
}
