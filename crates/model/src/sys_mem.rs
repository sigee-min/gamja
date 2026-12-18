//! Host and container cgroup v1/v2 memory detection (strictly `#![forbid(unsafe_code)]`).

#[cfg(any(target_os = "linux", test))]
pub(crate) use linux::*;
#[cfg(any(target_os = "linux", test))]
use std::path::{Path, PathBuf};

/// Detected host and container cgroup memory snapshot.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SystemMemory {
    /// Effective total memory in bytes (`min(host_total, cgroup_limit)` when constrained).
    pub total_bytes: u64,
    /// Effective available memory in bytes (`min(host_available, cgroup_headroom)` when constrained).
    pub available_bytes: u64,
    /// Host total physical RAM (`MemTotal` on Linux, `hw.memsize` on macOS).
    pub host_total_bytes: Option<u64>,
    /// Host available memory (`MemAvailable` falling back to `MemTotal` on Linux).
    pub host_available_bytes: Option<u64>,
    /// Effective finite Linux cgroup v2 (`memory.max`) or v1 (`memory.limit_in_bytes`) limit.
    pub cgroup_limit_bytes: Option<u64>,
    /// Current Linux cgroup v2 (`memory.current`) or v1 (`memory.usage_in_bytes`) usage.
    pub cgroup_current_bytes: Option<u64>,
}

impl SystemMemory {
    /// Construct a [`SystemMemory`] snapshot from detected host and cgroup readings,
    /// computing consistent `total_bytes` and `available_bytes`.
    pub fn from_parts(
        host_total_bytes: Option<u64>,
        host_available_bytes: Option<u64>,
        cgroup_limit_bytes: Option<u64>,
        cgroup_current_bytes: Option<u64>,
    ) -> Self {
        let cgroup_available_bytes =
            cgroup_limit_bytes.map(|limit| limit.saturating_sub(cgroup_current_bytes.unwrap_or(0)));
        Self::from_parts_with_cgroup_available(
            host_total_bytes,
            host_available_bytes,
            cgroup_limit_bytes,
            cgroup_current_bytes,
            cgroup_available_bytes,
        )
    }

    fn from_parts_with_cgroup_available(
        host_total_bytes: Option<u64>,
        host_available_bytes: Option<u64>,
        cgroup_limit_bytes: Option<u64>,
        cgroup_current_bytes: Option<u64>,
        cgroup_available_bytes: Option<u64>,
    ) -> Self {
        let host_avail = host_available_bytes.or(host_total_bytes);
        let total_bytes = host_total_bytes
            .or(host_avail)
            .into_iter()
            .chain(cgroup_limit_bytes)
            .min()
            .unwrap_or(0);
        let raw_available = host_avail
            .into_iter()
            .chain(cgroup_available_bytes)
            .min()
            .unwrap_or(0);
        Self {
            total_bytes,
            available_bytes: raw_available.min(total_bytes),
            host_total_bytes,
            host_available_bytes: host_avail,
            cgroup_limit_bytes,
            cgroup_current_bytes,
        }
    }
}

/// Probe host physical memory and active Linux cgroup v1/v2 memory limits.
pub fn detect() -> SystemMemory {
    #[cfg(target_os = "linux")]
    {
        detect_linux()
    }
    #[cfg(target_os = "macos")]
    {
        let total = detect_macos_memsize();
        SystemMemory::from_parts(total, total, None, None)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        SystemMemory::default()
    }
}

#[cfg(any(target_os = "linux", test))]
mod linux {
    use super::SystemMemory;
    use std::borrow::Cow;
    use std::path::{Component, Path, PathBuf};

    /// Linux cgroup v1 reports sentinel values near `i64::MAX` when no limit is configured.
    const CGROUP_V1_UNLIMITED_THRESHOLD: u64 = 1u64 << 60;
    const MAX_PROC_SYS_BYTES: usize = 64 * 1024;

    /// Parse a finite Linux cgroup v2 `memory.max` value. The token `max` means unlimited.
    pub(crate) fn parse_cgroup_v2_memory_max(content: &str) -> Option<u64> {
        content.trim().parse().ok()
    }

    /// Parse Linux cgroup v1 `memory.limit_in_bytes` content, ignoring unlimited sentinels (`>= 1 << 60`).
    pub(crate) fn parse_cgroup_v1_memory_limit(content: &str) -> Option<u64> {
        content
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|&bytes| bytes > 0 && bytes < CGROUP_V1_UNLIMITED_THRESHOLD)
    }

    /// Parse Linux cgroup `memory.current` / `memory.usage_in_bytes` content.
    pub(crate) fn parse_cgroup_usage_bytes(content: &str) -> Option<u64> {
        content.trim().parse().ok()
    }

    /// Parse Linux `/proc/meminfo`, returning `(MemTotal, MemAvailable.or(MemTotal))` in bytes.
    pub(crate) fn parse_proc_meminfo(content: &str) -> (Option<u64>, Option<u64>) {
        let (mut total, mut available) = (None, None);
        for line in content.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                available = parse_meminfo_bytes(rest);
            } else if let Some(rest) = line.strip_prefix("MemTotal:") {
                total = parse_meminfo_bytes(rest);
            }
        }
        (total, available.or(total))
    }

    fn parse_meminfo_bytes(rest: &str) -> Option<u64> {
        let mut parts = rest.split_whitespace();
        let value = parts.next()?.parse::<u64>().ok().filter(|&v| v > 0)?;
        let multiplier = match parts.next() {
            None | Some("kB" | "KB" | "KiB") => 1024u64,
            Some("B") => 1,
            Some("mB" | "MB" | "MiB") => 1024 * 1024,
            Some("gB" | "GB" | "GiB") => 1024 * 1024 * 1024,
            Some(_) => return None,
        };
        value.checked_mul(multiplier)
    }

    /// Validate that a Linux cgroup or mount path is absolute, NUL-free, and free of `.`/`..` traversal.
    fn is_safe_cgroup_path(path: &str) -> bool {
        path.starts_with('/')
            && !path.contains('\0')
            && !path.split('/').any(|seg| matches!(seg, "." | ".."))
            && Path::new(path)
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
    }

    /// Extract the unified cgroup v2 relative path (`0::<path>`) from `/proc/self/cgroup`.
    pub(crate) fn parse_cgroup_v2_relative_path(proc_self_cgroup: &str) -> Option<&str> {
        proc_self_cgroup.lines().find_map(|line| {
            line.strip_prefix("0::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
    }

    /// Extract the cgroup v1 `memory` controller path from `/proc/self/cgroup`.
    ///
    /// Handles single (`4:memory:/...`) and co-mounted (`4:cpu,memory:/...`) v1 entries,
    /// ignores unified v2 (`0::/...`) lines, and rejects unsafe or non-absolute paths.
    pub(crate) fn parse_cgroup_v1_memory_path(proc_self_cgroup: &str) -> Option<&str> {
        for line in proc_self_cgroup.lines() {
            let mut parts = line.splitn(3, ':');
            let (Some(id), Some(ctrls), Some(path)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            let (id, ctrls, path) = (id.trim(), ctrls.trim(), path.trim());
            if !id.is_empty() && id != "0" && ctrls.split(',').any(|c| c == "memory") {
                return is_safe_cgroup_path(path).then_some(path);
            }
        }
        None
    }

    /// Parse `hierarchical_memory_limit` from a cgroup v1 `memory.stat` file.
    pub(crate) fn parse_cgroup_v1_hierarchical_memory_limit(content: &str) -> Option<u64> {
        for line in content.lines() {
            let mut parts = line.split_ascii_whitespace();
            if parts.next() == Some("hierarchical_memory_limit") {
                return parts.next().and_then(parse_cgroup_v1_memory_limit);
            }
        }
        None
    }

    /// Parsed cgroup v1 `memory` mount entry from `/proc/self/mountinfo`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct CgroupV1Mount {
        pub(crate) root: String,
        pub(crate) mount_point: PathBuf,
    }

    /// Decode the 4 octal escapes emitted by Linux `proc_mountinfo` (`mangle_path`).
    fn unescape_mountinfo_field(raw: &str) -> Cow<'_, str> {
        if !raw.contains('\\') {
            return Cow::Borrowed(raw);
        }
        let mut out = String::with_capacity(raw.len());
        let mut rest = raw;
        while let Some(idx) = rest.find('\\') {
            out.push_str(&rest[..idx]);
            let after = &rest[idx..];
            let (ch, skip) = match after.get(..4) {
                Some("\\040") => (' ', 4),
                Some("\\011") => ('\t', 4),
                Some("\\012") => ('\n', 4),
                Some("\\134") => ('\\', 4),
                _ => ('\\', 1),
            };
            out.push(ch);
            rest = &after[skip..];
        }
        out.push_str(rest);
        Cow::Owned(out)
    }

    /// Parse all valid cgroup v1 `memory` controller mounts from `/proc/self/mountinfo`.
    pub(crate) fn parse_cgroup_v1_memory_mounts(mountinfo: &str) -> Vec<CgroupV1Mount> {
        mountinfo
            .lines()
            .filter_map(|line| {
                let mut f = line.split_ascii_whitespace();
                let (raw_root, raw_mp, _) = (f.nth(3)?, f.next()?, f.next()?);
                f.by_ref().any(|tok| tok == "-").then_some(())?;
                let (fs_type, _, super_opts) = (f.next()?, f.next()?, f.next()?);
                if fs_type != "cgroup" || !super_opts.split(',').any(|o| o == "memory") {
                    return None;
                }
                let (root, mp) = (
                    unescape_mountinfo_field(raw_root),
                    unescape_mountinfo_field(raw_mp),
                );
                (is_safe_cgroup_path(&root) && is_safe_cgroup_path(&mp)).then(|| CgroupV1Mount {
                    root: root.into_owned(),
                    mount_point: PathBuf::from(mp.as_ref()),
                })
            })
            .collect()
    }

    /// Strip a cgroup v1 mount `root` prefix from a `/proc/self/cgroup` `cgroup_path`,
    /// returning the relative subpath under `mount_point` without duplicating prefixes.
    fn strip_cgroup_mount_root<'a>(mount_root: &str, cgroup_path: &'a str) -> Option<&'a str> {
        let trimmed_root = mount_root.trim_end_matches('/');
        if trimmed_root.is_empty() {
            return Some(cgroup_path.trim_start_matches('/'));
        }
        if cgroup_path == trimmed_root || cgroup_path == "/" {
            return Some("");
        }
        cgroup_path
            .strip_prefix(trimmed_root)
            .and_then(|rest| rest.strip_prefix('/'))
    }

    /// Resolved cgroup memory reading combining hierarchy-wide limit/headroom with child usage telemetry.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(crate) struct CgroupMemoryReading {
        /// Effective minimum finite limit across the cgroup hierarchy.
        pub(crate) limit_bytes: Option<u64>,
        /// Current usage of the process's own cgroup.
        pub(crate) current_bytes: Option<u64>,
        /// Tightest available headroom (`min(level_limit - level_usage)`) across constrained levels.
        pub(crate) available_bytes: Option<u64>,
    }

    /// Resolve all matching cgroup v1 memory mount point and relative subpath candidates for `cgroup_path`.
    pub(crate) fn resolve_cgroup_v1_mount_candidates<'a>(
        cgroup_path: &'a str,
        mountinfo: Option<&str>,
        default_mount_root: &Path,
    ) -> Vec<(PathBuf, &'a str)> {
        if !is_safe_cgroup_path(cgroup_path) {
            return Vec::new();
        }
        if let Some(mounts) = mountinfo
            .map(parse_cgroup_v1_memory_mounts)
            .filter(|m| !m.is_empty())
        {
            return mounts
                .into_iter()
                .filter_map(|m| {
                    strip_cgroup_mount_root(&m.root, cgroup_path).map(|rel| (m.mount_point, rel))
                })
                .collect();
        }
        vec![(
            default_mount_root.to_path_buf(),
            cgroup_path.trim_start_matches('/'),
        )]
    }

    fn read_proc(path: &Path) -> Option<String> {
        crate::fs::read_text(path, MAX_PROC_SYS_BYTES).ok()
    }

    fn read_u64(dir: &Path, file: &str, parse: fn(&str) -> Option<u64>) -> Option<u64> {
        read_proc(&dir.join(file)).as_deref().and_then(parse)
    }

    fn tighten_min(slot: &mut Option<u64>, val: u64) {
        *slot = Some(slot.map_or(val, |prev| prev.min(val)));
    }

    impl CgroupMemoryReading {
        fn apply_limit(&mut self, limit: u64, usage: u64) {
            tighten_min(&mut self.limit_bytes, limit);
            tighten_min(&mut self.available_bytes, limit.saturating_sub(usage));
        }

        fn merge(&mut self, other: Self) {
            if let Some(limit) = other.limit_bytes {
                tighten_min(&mut self.limit_bytes, limit);
            }
            if let Some(avail) = other.available_bytes {
                tighten_min(&mut self.available_bytes, avail);
            }
            if let Some(current) = other.current_bytes {
                self.current_bytes = Some(self.current_bytes.map_or(current, |p| p.max(current)));
            }
        }
    }

    fn build_dir_chain(mut current: PathBuf, rel_path: &str, strict: bool) -> Option<Vec<PathBuf>> {
        let mut dirs = vec![current.clone()];
        for component in Path::new(rel_path).components() {
            match component {
                Component::Normal(part) => {
                    current.push(part);
                    dirs.push(current.clone());
                }
                _ if strict => return None,
                _ => {}
            }
        }
        Some(dirs)
    }

    fn walk_cgroup_hierarchy(
        dirs: &[PathBuf],
        limit_file: &str,
        usage_file: &str,
        parse_limit: fn(&str) -> Option<u64>,
    ) -> CgroupMemoryReading {
        let mut reading = CgroupMemoryReading::default();
        let mut max_descendant_usage = 0u64;

        for (idx, dir) in dirs.iter().rev().enumerate() {
            let level_usage = read_u64(dir, usage_file, parse_cgroup_usage_bytes);
            if idx == 0 {
                reading.current_bytes = level_usage;
            }
            if let Some(limit) = read_u64(dir, limit_file, parse_limit) {
                // Each read is a separate sample. Fall back to descendant usage only when
                // this level's usage is unavailable.
                reading.apply_limit(limit, level_usage.unwrap_or(max_descendant_usage));
            }
            if let Some(usage) = level_usage {
                max_descendant_usage = max_descendant_usage.max(usage);
            }
        }
        reading
    }

    /// Resolve effective Linux cgroup v2 memory reading under `v2_root`.
    pub(super) fn detect_cgroup_v2_memory(
        v2_root: &Path,
        proc_self_cgroup: Option<&str>,
    ) -> CgroupMemoryReading {
        let rel = proc_self_cgroup
            .and_then(parse_cgroup_v2_relative_path)
            .map(|r| r.trim_start_matches('/'))
            .unwrap_or("");
        let dirs = build_dir_chain(v2_root.to_path_buf(), rel, false).unwrap_or_default();
        walk_cgroup_hierarchy(
            &dirs,
            "memory.max",
            "memory.current",
            parse_cgroup_v2_memory_max,
        )
    }

    /// Resolve effective Linux cgroup v1 memory reading for the current process.
    ///
    /// Evaluates all accessible matching `/proc/self/mountinfo` candidates, walking from the process
    /// directory up through every ancestor to each mount root to retain the tightest finite
    /// `memory.limit_in_bytes` and tightest per-level headroom (using known descendant usage as a
    /// conservative lower bound whenever an ancestor usage read fails), plus `memory.stat`'s
    /// `hierarchical_memory_limit`. Fails closed with empty readings if no finite limit is found.
    pub(crate) fn detect_cgroup_v1_memory(
        proc_self_cgroup: &str,
        proc_self_mountinfo: Option<&str>,
        default_mount_root: &Path,
    ) -> CgroupMemoryReading {
        let Some(cgroup_path) = parse_cgroup_v1_memory_path(proc_self_cgroup) else {
            return CgroupMemoryReading::default();
        };
        let mut merged = CgroupMemoryReading::default();
        for (mount_point, rel_path) in
            resolve_cgroup_v1_mount_candidates(cgroup_path, proc_self_mountinfo, default_mount_root)
        {
            let Some(dirs) = build_dir_chain(mount_point, rel_path, true) else {
                continue;
            };
            let Some(target_dir) = dirs.last().filter(|d| d.is_dir()) else {
                continue;
            };
            let mut reading = walk_cgroup_hierarchy(
                &dirs,
                "memory.limit_in_bytes",
                "memory.usage_in_bytes",
                parse_cgroup_v1_memory_limit,
            );
            if let Some(hier_limit) = read_u64(
                target_dir,
                "memory.stat",
                parse_cgroup_v1_hierarchical_memory_limit,
            ) {
                reading.apply_limit(hier_limit, reading.current_bytes.unwrap_or(0));
            }
            merged.merge(reading);
        }

        let Some(limit) = merged.limit_bytes else {
            return CgroupMemoryReading::default();
        };
        let bound = limit.saturating_sub(merged.current_bytes.unwrap_or(0));
        CgroupMemoryReading {
            limit_bytes: Some(limit),
            current_bytes: merged.current_bytes,
            available_bytes: Some(
                merged
                    .available_bytes
                    .map_or(bound, |a| a.min(bound))
                    .min(limit),
            ),
        }
    }

    /// Filesystem paths probed during Linux host and cgroup memory detection.
    pub(crate) struct LinuxSysMemPaths<'a> {
        pub(crate) proc_self_cgroup: &'a Path,
        pub(crate) proc_self_mountinfo: &'a Path,
        pub(crate) proc_meminfo: &'a Path,
        pub(crate) cgroup_v2_root: &'a Path,
        pub(crate) default_v1_memory_root: &'a Path,
    }

    pub(crate) fn detect_linux_with_paths(paths: &LinuxSysMemPaths<'_>) -> SystemMemory {
        let proc_cg = read_proc(paths.proc_self_cgroup);
        let mut cg = detect_cgroup_v2_memory(paths.cgroup_v2_root, proc_cg.as_deref());

        if cg.limit_bytes.is_none()
            && let Some(proc_cg) = proc_cg.as_deref()
        {
            let mountinfo = read_proc(paths.proc_self_mountinfo);
            let v1 = detect_cgroup_v1_memory(
                proc_cg,
                mountinfo.as_deref(),
                paths.default_v1_memory_root,
            );
            if v1.limit_bytes.is_some() {
                cg = v1;
            }
        }

        let (host_total, host_available) = read_proc(paths.proc_meminfo)
            .as_deref()
            .map_or((None, None), parse_proc_meminfo);

        SystemMemory::from_parts_with_cgroup_available(
            host_total,
            host_available,
            cg.limit_bytes,
            cg.current_bytes,
            cg.available_bytes,
        )
    }

    #[cfg(target_os = "linux")]
    pub(super) fn detect_linux() -> SystemMemory {
        detect_linux_with_paths(&LinuxSysMemPaths {
            proc_self_cgroup: Path::new("/proc/self/cgroup"),
            proc_self_mountinfo: Path::new("/proc/self/mountinfo"),
            proc_meminfo: Path::new("/proc/meminfo"),
            cgroup_v2_root: Path::new("/sys/fs/cgroup"),
            default_v1_memory_root: Path::new("/sys/fs/cgroup/memory"),
        })
    }
}

#[cfg(target_os = "macos")]
fn detect_macos_memsize() -> Option<u64> {
    let out = std::process::Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    std::str::from_utf8(&out.stdout)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
        .filter(|&bytes| bytes > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;
    const UNLIMITED_V1: &str = "9223372036854771712\n";

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "gamja-sys-mem-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create tempdir");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                std::fs::create_dir_all(parent).expect("create parent dirs");
            }
            crate::fs::atomic_write(&full, content.as_bytes(), None).expect("write fixture file");
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parsers_handle_cgroup_v1_v2_and_proc_meminfo() {
        assert_eq!(parse_cgroup_v2_memory_max("max\n"), None);
        assert_eq!(parse_cgroup_v2_memory_max("0\n"), Some(0));
        assert_eq!(parse_cgroup_v2_memory_max("536870912\n"), Some(512 * MIB));
        assert_eq!(parse_cgroup_v1_memory_limit(UNLIMITED_V1), None);
        assert_eq!(parse_cgroup_v1_memory_limit("268435456\n"), Some(256 * MIB));
        assert_eq!(parse_cgroup_usage_bytes("134217728\n"), Some(128 * MIB));
        assert_eq!(
            parse_cgroup_v2_relative_path("0::/kubepods.slice/pod123\n"),
            Some("/kubepods.slice/pod123")
        );
        assert_eq!(
            parse_cgroup_v2_relative_path("1:memory:/docker/abc\n"),
            None
        );
        assert_eq!(
            parse_proc_meminfo("MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n"),
            (Some(16_384_000 * 1024), Some(8_192_000 * 1024))
        );
        assert_eq!(
            parse_proc_meminfo("MemTotal: 4194304 kB\n"),
            (Some(4 * GIB), Some(4 * GIB))
        );
        assert_eq!(parse_proc_meminfo("Buffers: 100 kB\n"), (None, None));
    }

    #[test]
    fn parse_cgroup_v1_memory_path_handles_controllers_and_rejects_unsafe_paths() {
        // Single memory controller and trailing newlines.
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:/kubepods/burstable/pod123\r\n"),
            Some("/kubepods/burstable/pod123")
        );
        // Co-mounted controllers (cpu,memory / memory,cpu / blkio,memory,cpuset).
        assert_eq!(
            parse_cgroup_v1_memory_path(
                "0::/kubepods.slice/pod123\n4:cpu,memory:/kubepods/burstable/pod123\n"
            ),
            Some("/kubepods/burstable/pod123")
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("2:memory,cpu:/docker/abc\n"),
            Some("/docker/abc")
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("3:blkio,memory,cpuset:/pod:42\n"),
            Some("/pod:42")
        );
        // Root membership.
        assert_eq!(parse_cgroup_v1_memory_path("11:memory:/\n"), Some("/"));
        // Malformed earlier lines do not prevent finding a valid memory line.
        assert_eq!(
            parse_cgroup_v1_memory_path("\nmalformed\n4:memory:/valid/path\n"),
            Some("/valid/path")
        );
        // v2-only or missing memory controller ignored.
        assert_eq!(
            parse_cgroup_v1_memory_path("0::/kubepods.slice/pod123\n"),
            None
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("1:cpu:/a\n2:memory_extra:/b\n3:name=memory:/c\n"),
            None
        );
        // Unsafe paths rejected fail-closed.
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:/kubepods/../etc\n"),
            None
        );
        assert_eq!(parse_cgroup_v1_memory_path("4:memory:/..\n"), None);
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:/kubepods/./pod\n"),
            None
        );
        assert_eq!(
            parse_cgroup_v1_memory_path("4:memory:kubepods/pod123\n"),
            None
        );
        assert_eq!(parse_cgroup_v1_memory_path("4:memory:\n"), None);
    }

    #[test]
    fn parse_and_resolve_cgroup_v1_mountinfo_strips_container_root_prefix() {
        let mountinfo = "\
29 24 0:26 / /sys/fs/cgroup/cpu rw,nosuid,nodev,noexec,relatime shared:7 - cgroup cgroup rw,cpu
30 24 0:27 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:8 - cgroup2 cgroup2 rw
31 24 0:28 /docker/abc /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:9 master:2 - cgroup cgroup rw,cpu,memory
32 24 0:29 /unsafe/../root /sys/fs/cgroup/bad rw - cgroup cgroup rw,memory
malformed line without separator
";
        let mounts = parse_cgroup_v1_memory_mounts(mountinfo);
        assert_eq!(
            mounts,
            vec![CgroupV1Mount {
                root: "/docker/abc".to_owned(),
                mount_point: PathBuf::from("/sys/fs/cgroup/memory"),
            }]
        );

        let default_root = Path::new("/sys/fs/cgroup/memory");
        // Container child path strips mount root prefix without duplication.
        assert_eq!(
            resolve_cgroup_v1_mount_candidates("/docker/abc/child", Some(mountinfo), default_root),
            vec![(PathBuf::from("/sys/fs/cgroup/memory"), "child")]
        );
        // Exact match with mount root resolves to mount point root.
        assert_eq!(
            resolve_cgroup_v1_mount_candidates("/docker/abc", Some(mountinfo), default_root),
            vec![(PathBuf::from("/sys/fs/cgroup/memory"), "")]
        );
        // Cgroup-namespaced `/` resolves to mount point root.
        assert_eq!(
            resolve_cgroup_v1_mount_candidates("/", Some(mountinfo), default_root),
            vec![(PathBuf::from("/sys/fs/cgroup/memory"), "")]
        );
        // Boundary safety: `/docker/abcdef` does NOT match mount root `/docker/abc`.
        assert!(
            resolve_cgroup_v1_mount_candidates("/docker/abcdef", Some(mountinfo), default_root)
                .is_empty()
        );
        // Path outside the mounted subtree fails closed.
        assert!(
            resolve_cgroup_v1_mount_candidates("/other/pod", Some(mountinfo), default_root)
                .is_empty()
        );
        // Missing mountinfo falls back to default mount root with `/`.
        assert_eq!(
            resolve_cgroup_v1_mount_candidates("/kubepods/pod1", None, default_root),
            vec![(PathBuf::from("/sys/fs/cgroup/memory"), "kubepods/pod1")]
        );
        // Octal-escaped space in mount point is decoded cleanly.
        let escaped_mi = "31 24 0:28 / /mnt/cg\\040mem rw - cgroup cgroup rw,memory\n";
        assert_eq!(
            resolve_cgroup_v1_mount_candidates("/pod1", Some(escaped_mi), default_root),
            vec![(PathBuf::from("/mnt/cg mem"), "pod1")]
        );
    }

    #[test]
    fn detect_cgroup_v1_unlimited_root_with_finite_child_returns_child_limit_and_usage() {
        let dir = TempDir::new("v1-child");
        let mount = dir.path().join("memory");
        dir.write("memory/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write("memory/memory.usage_in_bytes", &format!("{}\n", 8 * GIB));
        dir.write(
            "memory/kubepods/burstable/pod123/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "memory/kubepods/burstable/pod123/memory.usage_in_bytes",
            &format!("{}\n", 128 * MIB),
        );

        let proc_cg = "4:cpu,memory:/kubepods/burstable/pod123\n";
        let reading = detect_cgroup_v1_memory(proc_cg, None, &mount);
        assert_eq!(reading.limit_bytes, Some(512 * MIB));
        assert_eq!(reading.current_bytes, Some(128 * MIB));
        assert_eq!(reading.available_bytes, Some(384 * MIB));
    }

    #[test]
    fn detect_cgroup_v1_walks_nested_ancestors_and_takes_minimum_finite_limit() {
        // Case 1: unlimited root -> finite parent (2 GiB) -> tighter child (512 MiB) => 512 MiB.
        let dir = TempDir::new("v1-nested-tighter-child");
        let mount = dir.path().join("memory");
        dir.write("memory/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "memory/parent/memory.limit_in_bytes",
            &format!("{}\n", 2 * GIB),
        );
        dir.write(
            "memory/parent/memory.usage_in_bytes",
            &format!("{}\n", 64 * MIB),
        );
        dir.write(
            "memory/parent/child/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "memory/parent/child/memory.usage_in_bytes",
            &format!("{}\n", 64 * MIB),
        );

        let proc_cg = "4:memory:/parent/child\n";
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, None, &mount),
            CgroupMemoryReading {
                limit_bytes: Some(512 * MIB),
                current_bytes: Some(64 * MIB),
                available_bytes: Some(448 * MIB),
            }
        );

        // Case 2: restrictive parent (512 MiB) < finite child (2 GiB) => 512 MiB.
        dir.write(
            "memory/parent/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "memory/parent/child/memory.limit_in_bytes",
            &format!("{}\n", 2 * GIB),
        );
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, None, &mount),
            CgroupMemoryReading {
                limit_bytes: Some(512 * MIB),
                current_bytes: Some(64 * MIB),
                available_bytes: Some(448 * MIB),
            }
        );

        // Case 3: restrictive parent (512 MiB) + unlimited child => 512 MiB.
        dir.write("memory/parent/child/memory.limit_in_bytes", UNLIMITED_V1);
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, None, &mount),
            CgroupMemoryReading {
                limit_bytes: Some(512 * MIB),
                current_bytes: Some(64 * MIB),
                available_bytes: Some(448 * MIB),
            }
        );
    }

    #[test]
    fn detect_cgroup_v1_falls_through_to_next_matching_mount_when_first_is_inaccessible() {
        let dir = TempDir::new("v1-mount-fallback");
        let missing_mount = dir.path().join("overmounted_missing");
        let empty_mount = dir.path().join("overmounted_empty");
        std::fs::create_dir_all(empty_mount.join("child")).expect("create empty overmount");
        let live_mount = dir.path().join("live_memory");
        dir.write("live_memory/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "live_memory/child/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "live_memory/child/memory.usage_in_bytes",
            &format!("{}\n", 128 * MIB),
        );

        let mountinfo = format!(
            "31 24 0:28 /docker/abc {} rw - cgroup cgroup rw,memory\n\
             32 24 0:28 /docker/abc {} rw - cgroup cgroup rw,memory\n\
             33 24 0:28 /docker/abc {} rw - cgroup cgroup rw,memory\n",
            missing_mount.display(),
            empty_mount.display(),
            live_mount.display(),
        );
        let unused_default = dir.path().join("unused_default");
        let reading = detect_cgroup_v1_memory(
            "4:memory:/docker/abc/child\n",
            Some(&mountinfo),
            &unused_default,
        );
        assert_eq!(
            reading,
            CgroupMemoryReading {
                limit_bytes: Some(512 * MIB),
                current_bytes: Some(128 * MIB),
                available_bytes: Some(384 * MIB),
            }
        );
    }

    #[test]
    fn detect_cgroup_v1_honors_mountinfo_prefix_stripping_and_hierarchical_memory_limit() {
        let dir = TempDir::new("v1-mountinfo-hier");
        let mount = dir.path().join("cg_mem");
        dir.write("cg_mem/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write("cg_mem/child/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "cg_mem/child/memory.usage_in_bytes",
            &format!("{}\n", 96 * MIB),
        );
        dir.write(
            "cg_mem/child/memory.stat",
            &format!(
                "cache 4096\nhierarchical_memory_limit {}\nrss 8192\n",
                384 * MIB
            ),
        );

        let mountinfo = format!(
            "31 24 0:28 /docker/abc {} rw,nosuid - cgroup cgroup rw,memory\n",
            mount.display()
        );
        let proc_cg = "4:memory:/docker/abc/child\n";
        let unused_default = dir.path().join("unused_default");
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, Some(&mountinfo), &unused_default),
            CgroupMemoryReading {
                limit_bytes: Some(384 * MIB),
                current_bytes: Some(96 * MIB),
                available_bytes: Some(288 * MIB),
            }
        );

        // Unlimited sentinel in memory.stat is ignored when all limits are unlimited.
        dir.write(
            "cg_mem/child/memory.stat",
            &format!("hierarchical_memory_limit {UNLIMITED_V1}"),
        );
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, Some(&mountinfo), &unused_default),
            CgroupMemoryReading::default()
        );
    }

    #[test]
    fn detect_cgroup_v1_fails_closed_on_missing_child_dir_and_unparseable_files() {
        let dir = TempDir::new("v1-missing-child");
        let mount = dir.path().join("memory");
        // Even if root has a finite limit, a missing child directory must fail closed.
        dir.write("memory/memory.limit_in_bytes", &format!("{}\n", 4 * GIB));
        dir.write("memory/memory.usage_in_bytes", &format!("{}\n", GIB));

        let proc_cg = "4:memory:/kubepods/missing-pod\n";
        assert_eq!(
            detect_cgroup_v1_memory(proc_cg, None, &mount),
            CgroupMemoryReading::default()
        );

        // Existing child with unparseable limit fails closed; valid ancestor limit + unparseable child usage
        // reports ancestor limit/headroom with `None` child telemetry.
        dir.write(
            "memory/kubepods/bad-pod/memory.limit_in_bytes",
            "not-a-number\n",
        );
        dir.write("memory/kubepods/bad-pod/memory.usage_in_bytes", "garbage\n");
        assert_eq!(
            detect_cgroup_v1_memory("4:memory:/kubepods/bad-pod\n", None, &mount),
            CgroupMemoryReading {
                limit_bytes: Some(4 * GIB),
                current_bytes: None,
                available_bytes: Some(3 * GIB),
            }
        );

        // If root is also unlimited and child limit is unparseable, returns empty reading.
        dir.write("memory/memory.limit_in_bytes", UNLIMITED_V1);
        assert_eq!(
            detect_cgroup_v1_memory("4:memory:/kubepods/bad-pod\n", None, &mount),
            CgroupMemoryReading::default()
        );
    }

    #[test]
    fn detect_linux_with_paths_uses_tightest_v2_headroom() {
        let dir = TempDir::new("linux-v2-headroom");
        dir.write("proc/meminfo", "MemTotal: 64 GiB\nMemAvailable: 32 GiB\n");
        dir.write("proc/cgroup", "0::/parent/child\n");
        dir.write("cgroup/parent/memory.max", &GIB.to_string());
        dir.write("cgroup/parent/memory.current", &(900 * MIB).to_string());
        dir.write("cgroup/parent/child/memory.max", "max\n");
        dir.write(
            "cgroup/parent/child/memory.current",
            &(100 * MIB).to_string(),
        );

        let paths = LinuxSysMemPaths {
            proc_self_cgroup: &dir.path().join("proc/cgroup"),
            proc_self_mountinfo: &dir.path().join("proc/mountinfo"),
            proc_meminfo: &dir.path().join("proc/meminfo"),
            cgroup_v2_root: &dir.path().join("cgroup"),
            default_v1_memory_root: &dir.path().join("unused_v1"),
        };
        let parent_bound = detect_linux_with_paths(&paths);
        assert_eq!(parent_bound.cgroup_limit_bytes, Some(GIB));
        assert_eq!(parent_bound.cgroup_current_bytes, Some(100 * MIB));
        assert_eq!(parent_bound.total_bytes, GIB);
        assert_eq!(parent_bound.available_bytes, 124 * MIB);

        dir.write("cgroup/parent/child/memory.max", &(512 * MIB).to_string());
        let parent_bound = detect_linux_with_paths(&paths);
        assert_eq!(parent_bound.cgroup_limit_bytes, Some(512 * MIB));
        assert_eq!(parent_bound.available_bytes, 124 * MIB);

        dir.write("cgroup/parent/child/memory.max", &(200 * MIB).to_string());
        let child_bound = detect_linux_with_paths(&paths);
        assert_eq!(child_bound.cgroup_limit_bytes, Some(200 * MIB));
        assert_eq!(child_bound.available_bytes, 100 * MIB);

        dir.write("proc/meminfo", "MemTotal: 64 GiB\nMemAvailable: 64 MiB\n");
        let host_bound = detect_linux_with_paths(&paths);
        assert_eq!(host_bound.host_total_bytes, Some(64 * GIB));
        assert_eq!(host_bound.host_available_bytes, Some(64 * MIB));
        assert_eq!(host_bound.available_bytes, 64 * MIB);

        dir.write("cgroup/parent/memory.max", "0\n");
        let zero_bound = detect_linux_with_paths(&paths);
        assert_eq!(zero_bound.cgroup_limit_bytes, Some(0));
        assert_eq!(zero_bound.total_bytes, 0);
        assert_eq!(zero_bound.available_bytes, 0);
    }

    #[test]
    fn detect_cgroup_v2_uses_readable_ancestor_usage_after_reclaim() {
        let dir = TempDir::new("v2-reclaimed-usage");
        dir.write("parent/memory.max", &GIB.to_string());
        dir.write("parent/child/memory.max", "max\n");
        dir.write("parent/child/memory.current", &(300 * MIB).to_string());
        // Usage can fall between the child and parent reads during the walk.
        dir.write("parent/memory.current", &(200 * MIB).to_string());

        assert_eq!(
            detect_cgroup_v2_memory(dir.path(), Some("0::/parent/child\n")),
            CgroupMemoryReading {
                limit_bytes: Some(GIB),
                current_bytes: Some(300 * MIB),
                available_bytes: Some(824 * MIB),
            }
        );
    }

    #[test]
    fn detect_linux_with_paths_caps_available_bytes_by_tightest_ancestor_headroom() {
        let dir = TempDir::new("linux-v1-shared-parent");
        let v2_root = dir.path().join("cgroup_v2");
        let v1_mount = dir.path().join("cgroup_v1_mem");
        dir.write(
            "proc/meminfo",
            "MemTotal: 67108864 kB\nMemAvailable: 33554432 kB\n",
        );
        dir.write("proc/cgroup", "4:memory:/parent/child\n");
        dir.write("cgroup_v1_mem/memory.limit_in_bytes", UNLIMITED_V1);
        // Shared parent: 1 GiB (1024 MiB) limit with 900 MiB used by siblings => 124 MiB headroom.
        dir.write(
            "cgroup_v1_mem/parent/memory.limit_in_bytes",
            &format!("{}\n", GIB),
        );
        dir.write(
            "cgroup_v1_mem/parent/memory.usage_in_bytes",
            &format!("{}\n", 900 * MIB),
        );
        // Child: 2 GiB limit with only 50 MiB used.
        dir.write(
            "cgroup_v1_mem/parent/child/memory.limit_in_bytes",
            &format!("{}\n", 2 * GIB),
        );
        dir.write(
            "cgroup_v1_mem/parent/child/memory.usage_in_bytes",
            &format!("{}\n", 50 * MIB),
        );

        let paths = LinuxSysMemPaths {
            proc_self_cgroup: &dir.path().join("proc/cgroup"),
            proc_self_mountinfo: &dir.path().join("proc/mountinfo"),
            proc_meminfo: &dir.path().join("proc/meminfo"),
            cgroup_v2_root: &v2_root,
            default_v1_memory_root: &v1_mount,
        };
        let mem = detect_linux_with_paths(&paths);
        assert_eq!(mem.cgroup_limit_bytes, Some(GIB));
        assert_eq!(mem.cgroup_current_bytes, Some(50 * MIB));
        assert_eq!(mem.total_bytes, GIB);
        assert_eq!(mem.available_bytes, 124 * MIB);

        // Same result when child itself has no finite limit.
        dir.write(
            "cgroup_v1_mem/parent/child/memory.limit_in_bytes",
            UNLIMITED_V1,
        );
        let mem_unlimited_child = detect_linux_with_paths(&paths);
        assert_eq!(mem_unlimited_child.cgroup_limit_bytes, Some(GIB));
        assert_eq!(mem_unlimited_child.cgroup_current_bytes, Some(50 * MIB));
        assert_eq!(mem_unlimited_child.total_bytes, GIB);
        assert_eq!(mem_unlimited_child.available_bytes, 124 * MIB);
    }

    #[test]
    fn detect_cgroup_v1_merges_partial_mounts_across_both_orderings() {
        // (a) First mount has usage-only (no finite limit), second mount exposes the finite limit.
        let dir = TempDir::new("v1-partial-mounts");
        let usage_only_mount = dir.path().join("usage_only");
        dir.write(
            "usage_only/child/memory.usage_in_bytes",
            &format!("{}\n", 128 * MIB),
        );
        let limit_mount = dir.path().join("limit_mount");
        dir.write("limit_mount/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "limit_mount/child/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        let mountinfo_a = format!(
            "31 24 0:28 /docker/abc {} rw - cgroup cgroup rw,memory\n\
             32 24 0:28 /docker/abc {} rw - cgroup cgroup rw,memory\n",
            usage_only_mount.display(),
            limit_mount.display(),
        );
        let unused_default = dir.path().join("unused_default");
        assert_eq!(
            detect_cgroup_v1_memory(
                "4:memory:/docker/abc/child\n",
                Some(&mountinfo_a),
                &unused_default
            ),
            CgroupMemoryReading {
                limit_bytes: Some(512 * MIB),
                current_bytes: Some(128 * MIB),
                available_bytes: Some(384 * MIB),
            }
        );

        // (b) First mount is a narrow subtree mount (child + hierarchical limit, no parent usage),
        // second mount is a broader mount exposing the nearly full shared parent usage.
        let subtree_mount = dir.path().join("subtree");
        dir.write("subtree/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write("subtree/memory.usage_in_bytes", &format!("{}\n", 50 * MIB));
        dir.write(
            "subtree/memory.stat",
            &format!("hierarchical_memory_limit {}\n", GIB),
        );

        let broad_mount = dir.path().join("broad");
        dir.write("broad/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write("broad/parent/memory.limit_in_bytes", &format!("{}\n", GIB));
        dir.write(
            "broad/parent/memory.usage_in_bytes",
            &format!("{}\n", 900 * MIB),
        );
        dir.write("broad/parent/child/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "broad/parent/child/memory.usage_in_bytes",
            &format!("{}\n", 50 * MIB),
        );

        let mountinfo_b = format!(
            "41 24 0:28 /parent/child {} rw - cgroup cgroup rw,memory\n\
             42 24 0:28 / {} rw - cgroup cgroup rw,memory\n",
            subtree_mount.display(),
            broad_mount.display(),
        );
        assert_eq!(
            detect_cgroup_v1_memory(
                "4:memory:/parent/child\n",
                Some(&mountinfo_b),
                &unused_default
            ),
            CgroupMemoryReading {
                limit_bytes: Some(GIB),
                current_bytes: Some(50 * MIB),
                available_bytes: Some(124 * MIB),
            }
        );
    }

    #[test]
    fn detect_linux_with_paths_preserves_child_usage_when_ancestor_usage_unreadable() {
        // cgroup v1: finite parent limit (1 GiB), missing parent usage, unlimited child, child usage 200 MiB.
        let dir_v1 = TempDir::new("v1-missing-parent-usage");
        let v2_empty = dir_v1.path().join("cgroup_v2_empty");
        let v1_mount = dir_v1.path().join("cgroup_v1_mem");
        dir_v1.write(
            "proc/meminfo",
            "MemTotal: 67108864 kB\nMemAvailable: 33554432 kB\n",
        );
        dir_v1.write("proc/cgroup", "4:memory:/parent/child\n");
        dir_v1.write("cgroup_v1_mem/memory.limit_in_bytes", UNLIMITED_V1);
        dir_v1.write(
            "cgroup_v1_mem/parent/memory.limit_in_bytes",
            &format!("{}\n", GIB),
        );
        // Intentionally omit `cgroup_v1_mem/parent/memory.usage_in_bytes`.
        dir_v1.write(
            "cgroup_v1_mem/parent/child/memory.limit_in_bytes",
            UNLIMITED_V1,
        );
        dir_v1.write(
            "cgroup_v1_mem/parent/child/memory.usage_in_bytes",
            &format!("{}\n", 200 * MIB),
        );

        let mem_v1 = detect_linux_with_paths(&LinuxSysMemPaths {
            proc_self_cgroup: &dir_v1.path().join("proc/cgroup"),
            proc_self_mountinfo: &dir_v1.path().join("proc/mountinfo"),
            proc_meminfo: &dir_v1.path().join("proc/meminfo"),
            cgroup_v2_root: &v2_empty,
            default_v1_memory_root: &v1_mount,
        });
        assert_eq!(mem_v1.cgroup_limit_bytes, Some(GIB));
        assert_eq!(mem_v1.cgroup_current_bytes, Some(200 * MIB));
        assert_eq!(mem_v1.total_bytes, GIB);
        assert_eq!(mem_v1.available_bytes, 824 * MIB);

        // cgroup v2: identical invariant when parent `memory.current` is missing/unreadable.
        let dir_v2 = TempDir::new("v2-missing-parent-usage");
        let v2_root = dir_v2.path().join("cgroup_v2");
        let v1_empty = dir_v2.path().join("cgroup_v1_empty");
        dir_v2.write(
            "proc/meminfo",
            "MemTotal: 67108864 kB\nMemAvailable: 33554432 kB\n",
        );
        dir_v2.write("proc/cgroup", "0::/parent/child\n");
        dir_v2.write("cgroup_v2/memory.max", "max\n");
        dir_v2.write("cgroup_v2/parent/memory.max", &format!("{}\n", GIB));
        // Intentionally omit `cgroup_v2/parent/memory.current`.
        dir_v2.write("cgroup_v2/parent/child/memory.max", "max\n");
        dir_v2.write(
            "cgroup_v2/parent/child/memory.current",
            &format!("{}\n", 200 * MIB),
        );

        let mem_v2 = detect_linux_with_paths(&LinuxSysMemPaths {
            proc_self_cgroup: &dir_v2.path().join("proc/cgroup"),
            proc_self_mountinfo: &dir_v2.path().join("proc/mountinfo"),
            proc_meminfo: &dir_v2.path().join("proc/meminfo"),
            cgroup_v2_root: &v2_root,
            default_v1_memory_root: &v1_empty,
        });
        assert_eq!(mem_v2.cgroup_limit_bytes, Some(GIB));
        assert_eq!(mem_v2.cgroup_current_bytes, Some(200 * MIB));
        assert_eq!(mem_v2.total_bytes, GIB);
        assert_eq!(mem_v2.available_bytes, 824 * MIB);
    }

    #[test]
    fn detect_linux_with_paths_resolves_v1_child_limit_into_system_memory() {
        let dir = TempDir::new("linux-v1-e2e");
        let v2_root = dir.path().join("cgroup_v2");
        let v1_mount = dir.path().join("cgroup_v1_mem");
        dir.write(
            "proc/meminfo",
            "MemTotal: 67108864 kB\nMemAvailable: 33554432 kB\n",
        );
        dir.write(
            "proc/cgroup",
            "1:name=systemd:/docker/abc\n4:memory:/docker/abc/worker\n",
        );
        dir.write(
            "proc/mountinfo",
            &format!(
                "31 24 0:28 /docker/abc {} rw - cgroup cgroup rw,memory\n",
                v1_mount.display()
            ),
        );
        dir.write("cgroup_v1_mem/memory.limit_in_bytes", UNLIMITED_V1);
        dir.write(
            "cgroup_v1_mem/worker/memory.limit_in_bytes",
            &format!("{}\n", 512 * MIB),
        );
        dir.write(
            "cgroup_v1_mem/worker/memory.usage_in_bytes",
            &format!("{}\n", 128 * MIB),
        );

        let mem = detect_linux_with_paths(&LinuxSysMemPaths {
            proc_self_cgroup: &dir.path().join("proc/cgroup"),
            proc_self_mountinfo: &dir.path().join("proc/mountinfo"),
            proc_meminfo: &dir.path().join("proc/meminfo"),
            cgroup_v2_root: &v2_root,
            default_v1_memory_root: &v1_mount,
        });
        assert_eq!(mem.host_total_bytes, Some(64 * GIB));
        assert_eq!(mem.host_available_bytes, Some(32 * GIB));
        assert_eq!(mem.cgroup_limit_bytes, Some(512 * MIB));
        assert_eq!(mem.cgroup_current_bytes, Some(128 * MIB));
        assert_eq!(mem.total_bytes, 512 * MIB);
        assert_eq!(mem.available_bytes, 384 * MIB);
    }

    #[test]
    fn from_parts_clamps_total_and_available_by_cgroup_and_host() {
        let host_only = SystemMemory::from_parts(Some(16 * GIB), Some(10 * GIB), None, None);
        assert_eq!(host_only.total_bytes, 16 * GIB);
        assert_eq!(host_only.available_bytes, 10 * GIB);

        let cg_bounded =
            SystemMemory::from_parts(Some(64 * GIB), Some(40 * GIB), Some(4 * GIB), Some(GIB));
        assert_eq!(cg_bounded.total_bytes, 4 * GIB);
        assert_eq!(cg_bounded.available_bytes, 3 * GIB);

        let host_tight = SystemMemory::from_parts(
            Some(64 * GIB),
            Some(512 * MIB),
            Some(4 * GIB),
            Some(256 * MIB),
        );
        assert_eq!(host_tight.total_bytes, 4 * GIB);
        assert_eq!(host_tight.available_bytes, 512 * MIB);

        let empty = SystemMemory::from_parts(None, None, None, None);
        assert_eq!(empty.total_bytes, 0);
        assert_eq!(empty.available_bytes, 0);
    }

    #[test]
    fn detect_returns_nonzero_host_memory_on_supported_unix() {
        let mem = detect();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert!(mem.available_bytes <= mem.total_bytes);
            assert!(mem.host_total_bytes.is_some_and(|total| total > 0));
        }
        let _ = mem;
    }
}
