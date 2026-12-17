#![forbid(unsafe_code)]
//! Virtual POSIX directory/inode tree construction for `O(1)` zero-copy projections.

use super::keys::{self, ProjectedInodeRef};
use contracts::{
    files::ROOT_INODE,
    unified_view::{
        MountProjectionSpec, ProjectedChunkSpan, ProjectedInodeKind, ProjectionId,
        normalize_relative_path,
    },
};
use model::{Error, Result};
use std::collections::HashMap;

/// Compact `O(1)`-per-node tree entry storing only `(parent_inode, name)` without
/// duplicating ancestor path prefixes; full paths are materialized lazily at encoding boundaries.
pub(super) struct TreeNode {
    pub inode: u64,
    pub parent_inode: u64,
    pub name: String,
    pub kind: ProjectedInodeKind,
    pub size_bytes: u64,
    pub mode: u32,
    pub mtime_secs: u64,
    pub spans: Vec<ProjectedChunkSpan>,
}

pub(super) struct BuiltTree {
    pub nodes: Vec<TreeNode>,
    pub dentries: Vec<(u64, String, u64)>,
    pub file_count: u64,
    pub dir_count: u64,
    pub total_bytes: u64,
    pub next_inode: u64,
}

impl BuiltTree {
    /// Lazily materializes the full POSIX path of `self.nodes[node_idx]` into `out`
    /// by walking `(parent_inode, name)` links in `O(depth)` time using caller-owned scratch.
    pub(super) fn materialize_path_into<'a>(
        &'a self,
        node_idx: usize,
        segments: &mut Vec<&'a str>,
        out: &mut String,
    ) {
        segments.clear();
        out.clear();
        let mut cur = node_idx;
        while cur > 0 {
            let node = &self.nodes[cur];
            segments.push(node.name.as_str());
            cur = usize::try_from(node.parent_inode.saturating_sub(ROOT_INODE)).unwrap_or(0);
        }
        if segments.is_empty() {
            out.push('/');
            return;
        }
        let total_len: usize = segments.iter().map(|s| 1 + s.len()).sum();
        out.reserve(total_len);
        for seg in segments.iter().rev() {
            out.push('/');
            out.push_str(seg);
        }
    }

}

pub(super) enum KvValue {
    Bytes(Vec<u8>),
    U64Be([u8; 8]),
}

impl KvValue {
    pub(super) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Bytes(bytes) => bytes,
            Self::U64Be(bytes) => bytes,
        }
    }
}

struct TreeBuilderState {
    nodes: Vec<TreeNode>,
    dentries: Vec<(u64, String, u64)>,
    dir_map: HashMap<u64, HashMap<String, u64>>,
    next_inode: u64,
    dir_count: u64,
    file_count: u64,
    total_bytes: u64,
    dir_mode: u32,
    file_mode: u32,
    now_secs: u64,
}

impl TreeBuilderState {
    fn new(spec: &MountProjectionSpec, now_secs: u64) -> Self {
        let (dir_mode, file_mode) = if spec.mode.is_read_only() {
            (0o555, 0o444)
        } else {
            (0o755, 0o644)
        };
        let root = TreeNode {
            inode: ROOT_INODE,
            parent_inode: ROOT_INODE,
            name: "/".to_owned(),
            kind: ProjectedInodeKind::Directory,
            size_bytes: 0,
            mode: dir_mode,
            mtime_secs: now_secs,
            spans: Vec::new(),
        };
        Self {
            nodes: vec![root],
            dentries: Vec::new(),
            dir_map: HashMap::new(),
            next_inode: ROOT_INODE + 1,
            dir_count: 1,
            file_count: 0,
            total_bytes: 0,
            dir_mode,
            file_mode,
            now_secs,
        }
    }

    fn alloc_inode(&mut self) -> Result<u64> {
        let id = self.next_inode;
        self.next_inode = self
            .next_inode
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("projected inode space exhausted".into()))?;
        Ok(id)
    }

    fn ensure_dir_chain(&mut self, dir_segments: &[String]) -> Result<u64> {
        let mut parent = ROOT_INODE;
        for seg in dir_segments {
            if let Some(&existing_dir) = self
                .dir_map
                .get(&parent)
                .and_then(|children| children.get(seg.as_str()))
            {
                parent = existing_dir;
                continue;
            }
            let dir_id = self.alloc_inode()?;
            self.dir_map
                .entry(parent)
                .or_default()
                .insert(seg.clone(), dir_id);
            self.dentries.push((parent, seg.clone(), dir_id));
            self.nodes.push(TreeNode {
                inode: dir_id,
                parent_inode: parent,
                name: seg.clone(),
                kind: ProjectedInodeKind::Directory,
                size_bytes: 0,
                mode: self.dir_mode,
                mtime_secs: self.now_secs,
                spans: Vec::new(),
            });
            self.dir_count += 1;
            parent = dir_id;
        }
        Ok(parent)
    }

    fn add_file(
        &mut self,
        parent: u64,
        file_name: &str,
        size_bytes: u64,
        spans: Vec<ProjectedChunkSpan>,
    ) -> Result<()> {
        let file_id = self.alloc_inode()?;
        self.dentries.push((parent, file_name.to_owned(), file_id));
        self.nodes.push(TreeNode {
            inode: file_id,
            parent_inode: parent,
            name: file_name.to_owned(),
            kind: ProjectedInodeKind::File,
            size_bytes,
            mode: self.file_mode,
            mtime_secs: self.now_secs,
            spans,
        });
        self.file_count += 1;
        self.total_bytes =
            self.total_bytes
                .checked_add(size_bytes)
                .ok_or(Error::InvalidArgument(
                    "projection total_bytes overflow".into(),
                ))?;
        Ok(())
    }

    fn finish(self) -> BuiltTree {
        BuiltTree {
            nodes: self.nodes,
            dentries: self.dentries,
            file_count: self.file_count,
            dir_count: self.dir_count,
            total_bytes: self.total_bytes,
            next_inode: self.next_inode,
        }
    }
}

pub(super) fn build_virtual_tree(spec: &MountProjectionSpec, now_secs: u64) -> Result<BuiltTree> {
    let mut state = TreeBuilderState::new(spec, now_secs);
    for entry in &spec.entries {
        let segments = normalize_relative_path(&entry.logical_path)?;
        let parent = state.ensure_dir_chain(&segments[..segments.len() - 1])?;
        let file_name = &segments[segments.len() - 1];
        state.add_file(parent, file_name, entry.size_bytes, entry.chunks.clone())?;
    }
    Ok(state.finish())
}

/// Maximum staged encoded KV payload bytes per projection commit batch so deep trees never
/// materialize `Theta(D^2)` full-path bytes in RAM before WAL commits begin.
pub(super) const MAX_STAGED_KV_BATCH_BYTES: usize = 256 * 1024;

/// Streaming encoder that lazily materializes [`BuiltTree`] KV records one bounded commit
/// batch at a time using reusable path scratch buffers.
pub(super) struct TreeKvBatchEncoder<'a> {
    projection_id: &'a ProjectionId,
    incarnation: u128,
    built: &'a BuiltTree,
    node_idx: usize,
    dentry_idx: usize,
    emitted_next_inode: bool,
    segments: Vec<&'a str>,
    path_buf: String,
    pending: Option<(Vec<u8>, KvValue)>,
}

impl<'a> TreeKvBatchEncoder<'a> {
    pub(super) fn new(
        projection_id: &'a ProjectionId,
        incarnation: u128,
        built: &'a BuiltTree,
    ) -> Self {
        Self {
            projection_id,
            incarnation,
            built,
            node_idx: 0,
            dentry_idx: 0,
            emitted_next_inode: false,
            segments: Vec::new(),
            path_buf: String::new(),
            pending: None,
        }
    }

    pub(super) fn is_done(&self) -> bool {
        self.pending.is_none() && self.emitted_next_inode
    }

    fn encode_next(&mut self) -> Result<Option<(Vec<u8>, KvValue)>> {
        if self.node_idx < self.built.nodes.len() {
            let idx = self.node_idx;
            self.node_idx += 1;
            let node = &self.built.nodes[idx];
            self.built
                .materialize_path_into(idx, &mut self.segments, &mut self.path_buf);
            let inode_ref = ProjectedInodeRef {
                inode: node.inode,
                parent_inode: node.parent_inode,
                name: &node.name,
                full_path: &self.path_buf,
                kind: node.kind,
                size_bytes: node.size_bytes,
                mode: node.mode,
                mtime_secs: node.mtime_secs,
                spans: &node.spans,
            };
            return Ok(Some((
                keys::proj_inode_key(self.projection_id, self.incarnation, node.inode),
                KvValue::Bytes(keys::encode_inode_ref(&inode_ref)?),
            )));
        }
        if self.dentry_idx < self.built.dentries.len() {
            let (parent, name, child) = &self.built.dentries[self.dentry_idx];
            self.dentry_idx += 1;
            return Ok(Some((
                keys::proj_dentry_key(self.projection_id, self.incarnation, *parent, name)?,
                KvValue::U64Be(child.to_be_bytes()),
            )));
        }
        if !self.emitted_next_inode {
            self.emitted_next_inode = true;
            return Ok(Some((
                keys::proj_next_inode_key(self.projection_id, self.incarnation),
                KvValue::U64Be(self.built.next_inode.to_be_bytes()),
            )));
        }
        Ok(None)
    }

    /// Populates `batch` with the next bounded slice of encoded KV records, clearing previous
    /// staged entries first so at most one commit batch lives in memory at a time.
    /// Returns the total encoded key+value byte size staged in `batch`.
    pub(super) fn next_batch(
        &mut self,
        max_ops: usize,
        max_bytes: usize,
        batch: &mut Vec<(Vec<u8>, KvValue)>,
    ) -> Result<usize> {
        batch.clear();
        let op_cap = max_ops.max(1);
        let byte_cap = max_bytes.max(1);
        let mut batch_bytes = 0usize;
        while batch.len() < op_cap {
            let entry = match self.pending.take() {
                Some(entry) => entry,
                None => match self.encode_next()? {
                    Some(entry) => entry,
                    None => break,
                },
            };
            let entry_bytes = entry.0.len() + entry.1.as_slice().len();
            if !batch.is_empty() && batch_bytes.saturating_add(entry_bytes) > byte_cap {
                self.pending = Some(entry);
                break;
            }
            batch_bytes = batch_bytes.saturating_add(entry_bytes);
            batch.push(entry);
        }
        Ok(batch_bytes)
    }
}
