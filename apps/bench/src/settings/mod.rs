use crate::Result;
use serde::Serialize;
use std::{env, ffi::OsString, path::PathBuf};

pub const MAX_ITERATIONS: usize = 100_000;
pub const USAGE: &str = "Usage: gamja-bench <NEW-directory> [--iterations N] [--bytes N] [--groups N]\n  [--range-bytes N] [--seed N] [--cache-bytes N] [--capacity-bytes N] [--json] [--vector-bench] [--kv-bench] [--suite] [--filter all|vector|storage|table|s3|branch]\n\nSerial closed-loop native storage API benchmark (or ANN/Hybrid/MaxSim with --vector-bench, KV hotpath with --kv-bench, full runtime hot-path suite with --suite) over a NEW regular sparse image.\nExisting paths are always refused. Real block devices, network and production SLOs are not measured.";

#[derive(Clone, Debug, Serialize)]
pub struct Settings {
    pub capacity_bytes: u64,
    pub iterations: usize,
    pub object_bytes: u64,
    pub unique_groups: usize,
    pub range_bytes: u64,
    pub seed: u64,
    pub metadata_cache_bytes: usize,
    pub max_errors: usize,
    pub concurrency: usize,
    pub rss_sample_interval_ms: u64,
}
pub struct Args {
    pub directory: PathBuf,
    pub settings: Settings,
    pub json: bool,
    pub vector_bench: bool,
    pub kv_bench: bool,
    pub suite_bench: bool,
    pub suite_filter: String,
}

pub fn arguments() -> Result<Option<Args>> {
    parse(env::args_os().skip(1).collect())
}
fn number<T: std::str::FromStr>(value: &OsString) -> Result<T> {
    value
        .to_str()
        .ok_or("numeric option must be UTF-8")?
        .parse()
        .map_err(|_| "invalid numeric option".into())
}
fn parse(arguments: Vec<OsString>) -> Result<Option<Args>> {
    if arguments.len() == 1 && (arguments[0] == "--help" || arguments[0] == "-h") {
        return Ok(None);
    }
    let directory = arguments.first().ok_or(USAGE)?;
    if directory.to_str().is_some_and(|s| s.starts_with('-')) {
        return Err(USAGE.into());
    }
    let mut iterations = 100;
    let mut object_bytes = 1024 * 1024;
    let mut groups = None;
    let mut range = None;
    let mut seed = 1;
    let mut metadata_cache_bytes = 4 * 1024 * 1024;
    let mut json = false;
    let mut vector_bench = false;
    let mut kv_bench = false;
    let mut suite_bench = false;
    let mut suite_filter = "all".to_owned();
    let mut capacity_bytes = None;
    let mut options = arguments.iter().skip(1);
    let mut seen = std::collections::BTreeSet::new();
    while let Some(argument) = options.next() {
        let option = argument.to_str().ok_or("option must be UTF-8")?;
        if !seen.insert(option) {
            return Err("duplicate option".into());
        }
        let mut value = || options.next().ok_or("option needs a value");
        match option {
            "--json" => json = true,
            "--vector-bench" => vector_bench = true,
            "--kv-bench" => kv_bench = true,
            "--suite" => suite_bench = true,
            "--capacity-bytes" => capacity_bytes = Some(number(value()?)?),
            "--iterations" => iterations = number(value()?)?,
            "--bytes" => object_bytes = number(value()?)?,
            "--groups" => groups = Some(number(value()?)?),
            "--range-bytes" => range = Some(number(value()?)?),
            "--seed" => seed = number(value()?)?,
            "--cache-bytes" => metadata_cache_bytes = number(value()?)?,
            "--filter" => {
                let raw = value()?.to_str().ok_or("filter must be UTF-8")?;
                if !matches!(
                    raw,
                    "all" | "vector" | "storage" | "table" | "s3" | "branch"
                ) {
                    return Err(
                        "filter must be one of: all, vector, storage, table, s3, branch".into(),
                    );
                }
                suite_filter = raw.to_owned();
            }
            _ => return Err(USAGE.into()),
        }
    }
    let settings = Settings {
        capacity_bytes: capacity_bytes.unwrap_or(1024 * 1024 * 1024),
        iterations,
        object_bytes,
        unique_groups: groups.unwrap_or(iterations),
        range_bytes: range.unwrap_or(object_bytes.min(4096)),
        seed,
        metadata_cache_bytes,
        max_errors: 16,
        concurrency: 1,
        rss_sample_interval_ms: 100,
    };
    let mode_count = usize::from(vector_bench) + usize::from(kv_bench) + usize::from(suite_bench);
    if mode_count > 1 {
        return Err("--vector-bench, --kv-bench, and --suite are mutually exclusive".into());
    }
    settings.validate()?;
    Ok(Some(Args {
        directory: PathBuf::from(directory),
        settings,
        json,
        vector_bench,
        kv_bench,
        suite_bench,
        suite_filter,
    }))
}
impl Settings {
    pub fn native_limits(&self) -> Result<volume::Limits> {
        let limits = volume::Limits {
            cache_bytes: self.metadata_cache_bytes,
            ..volume::Limits::default()
        };
        limits.validate()?;
        Ok(limits)
    }
    pub fn validate(&self) -> Result<()> {
        if !(256 * 1024 * 1024..=1024u64.pow(4)).contains(&self.capacity_bytes)
            || !self
                .capacity_bytes
                .is_multiple_of(volume::PAGE_BYTES as u64)
        {
            return Err("native capacity must be page-aligned and 256MiB..=1TiB".into());
        }
        self.native_limits()?;
        if self.iterations == 0 || self.iterations > MAX_ITERATIONS {
            return Err("iterations must be 1..=100000".into());
        }
        if self.object_bytes == 0 || self.object_bytes > 1024 * 1024 * 1024 {
            return Err("object bytes must be 1..=1 GiB".into());
        }
        if self
            .object_bytes
            .checked_mul(self.iterations as u64)
            .is_none_or(|size| size > 1024u64.pow(4))
        {
            return Err("total logical writes must not exceed 1 TiB".into());
        }
        if self.unique_groups == 0 || self.unique_groups > self.iterations {
            return Err("groups must be 1..=iterations".into());
        }
        if self.range_bytes == 0 || self.range_bytes > self.object_bytes {
            return Err("range bytes must be 1..=object bytes".into());
        }
        if self.metadata_cache_bytes < 64 * 1024 || self.metadata_cache_bytes > 256 * 1024 * 1024 {
            return Err("metadata cache must be 64 KiB..=256 MiB".into());
        }
        Ok(())
    }
}
