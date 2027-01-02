use crate::FileKind;
use auth::user::storage::Node;
use dav_server::fs::*;
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug)]
pub(super) struct Metadata {
    size: u64,
    modified_unix_seconds: i64,
    kind: FileKind,
    mode: u32,
    binding_id: Arc<str>,
    version: Arc<str>,
}

impl Metadata {
    pub(super) fn from_node(node: &Node, binding_id: Arc<str>) -> Self {
        Self {
            size: node.size,
            modified_unix_seconds: node.modified_unix_seconds,
            kind: FileKind::of(node),
            mode: node.mode,
            binding_id,
            version: Arc::from(node.version.as_str()),
        }
    }

    pub(super) fn empty_file(binding_id: Arc<str>) -> Self {
        Self {
            size: 0,
            modified_unix_seconds: 0,
            kind: FileKind::File,
            mode: 0o644,
            binding_id,
            version: Arc::from(""),
        }
    }
}

impl DavMetaData for Metadata {
    fn len(&self) -> u64 {
        self.size
    }
    fn modified(&self) -> FsResult<SystemTime> {
        Ok(UNIX_EPOCH + Duration::from_secs(self.modified_unix_seconds.max(0) as u64))
    }
    fn is_dir(&self) -> bool {
        self.kind.is_dir()
    }
    fn is_symlink(&self) -> bool {
        self.kind.is_symlink()
    }
    fn etag(&self) -> Option<String> {
        let mut etag = String::with_capacity(self.binding_id.len() + 1 + self.version.len());
        etag.push_str(&self.binding_id);
        etag.push('-');
        etag.push_str(&self.version);
        Some(etag)
    }
    fn executable(&self) -> FsResult<bool> {
        Ok(self.mode & 0o111 != 0)
    }
}

#[derive(Debug)]
pub(super) struct Entry {
    name: String,
    metadata: Metadata,
}

impl Entry {
    pub(super) fn from_node(node: Node, binding_id: Arc<str>) -> Self {
        let metadata = Metadata::from_node(&node, binding_id);
        Self {
            name: node.name,
            metadata,
        }
    }
}

impl DavDirEntry for Entry {
    fn name(&self) -> Vec<u8> {
        self.name.as_bytes().to_vec()
    }
    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        Box::pin(async move { Ok(Box::new(self.metadata.clone()) as Box<dyn DavMetaData>) })
    }
}

#[test]
fn projection_contract_and_snapshot() {
    use futures_util::FutureExt;
    let mk = |name: &str, kind: &str, mtime: i64, mode: u32| Node {
        name: name.into(),
        kind: kind.into(),
        size: 7,
        modified_unix_seconds: mtime,
        mode,
        uid: 1,
        gid: 2,
        version: "v1".into(),
    };
    for (name, kind, mtime, mode, want, flags, secs) in [
        ("a", "file", 9, 0o644, b"a" as &[u8], 0u8, 9u64),
        ("한", "file", -86_400, 0o755, b"\xed\x95\x9c", 4, 0),
        ("d", "directory", 0, 0o750, b"d", 5, 0),
    ] {
        let mut n = mk(name, kind, mtime, mode);
        let e = Entry::from_node(n.clone(), "b1".into());
        n.version = "v2".into();
        let v2 = Metadata::from_node(&n, "b1".into()).etag();
        assert_eq!((e.name().as_slice(), v2.as_deref()), (want, Some("b1-v2")));
        for m in [0, 1].map(|_| e.metadata().now_or_never().unwrap().unwrap()) {
            let f = m.is_dir() as u8 + 2 * m.is_symlink() as u8 + 4 * m.executable().unwrap() as u8;
            let ts = UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!((m.len(), f, m.modified().unwrap()), (7, flags, ts));
            assert_eq!(m.etag().as_deref(), Some("b1-v1"));
        }
    }
    for (dir, pfx) in [("", ""), ("a/b", "a/b/")] {
        let mut buf = FileKind::Directory.resource_path(dir);
        let (plen, mut checks, mut names) = (buf.len(), Vec::new(), Vec::new());
        for page in [
            "long.txt/file x/directory 한글/file s/symlink bad\n/file deny/file",
            "deny-d/directory o/other",
            "ok/file sub/directory",
        ] {
            let v: Vec<_> = page
                .split(' ')
                .map(|r| r.split_once('/').map(|(n, k)| mk(n, k, 0, 0o644)).unwrap())
                .collect();
            let mut it = v.into_iter();
            while let Some(n) = super::take_visible(&mut it, &mut buf, plen, |p, a| {
                checks.push(format!("{p}:{a}"));
                !p.ends_with("deny") && !p.ends_with("deny-d/")
            }) {
                names.push(Entry::from_node(n, "b1".into()).name());
            }
            assert_eq!(buf, pfx);
        }
        let want: Vec<_> = "long.txt:get x/:list 한글:get deny:get deny-d/:list ok:get sub/:list"
            .split(' ')
            .map(|s| format!("{pfx}{s}"))
            .collect();
        let vis = [b"long.txt" as &[u8], b"x", "한글".as_bytes(), b"ok", b"sub"];
        assert_eq!((checks, names), (want, vis.map(<[u8]>::to_vec).to_vec()));
    }
}
