//! Host and container cgroup v1/v2 memory detection (strictly `#![forbid(unsafe_code)]`).

#[cfg(target_os = "linux")]
pub(crate) use linux::*;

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

#[cfg(target_os = "linux")]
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
