//! Explicit offline CLI entry point for signed-zero vector key inventory, rebuild, and verification (#3642).
//!
//! No operation in this binary runs automatically on startup, reads, or writes.
#![forbid(unsafe_code)]

use contracts::slab::{CompactReport, ExtentPtr, SlabPort};
use model::{Error, Result, cdc::Sketch};
use rdb::maintenance::vector_key_rebuild::{
    CatalogPin, DEFAULT_MAX_MAPPINGS_PER_SCOPE, ExitCode, InspectionMode, InventoryReport,
    MaintenanceError, RebuildConfig, inventory_image, rebuild_store, verify_store,
};
use std::{
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode as ProcessExitCode,
};

struct InlineOnlySlab;

impl InlineOnlySlab {
    fn unsupported<T>() -> Result<T> {
        Err(Error::conflict(
            "external slab port required for TOAST or vector directory extents",
        ))
    }
}

impl SlabPort for InlineOnlySlab {
    fn put(&self, _data: &[u8]) -> Result<ExtentPtr> {
        Self::unsupported()
    }

    fn put_batch(&self, _chunks: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        Self::unsupported()
    }

    fn put_stream(&self, _input: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        Self::unsupported()
    }

    fn put_aligned(&self, _raw: &[u8], _frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        Self::unsupported()
    }

    fn pin(&self, _ptr: &ExtentPtr) -> Result<ExtentPtr> {
        Self::unsupported()
    }

    fn get(&self, _ptr: &ExtentPtr) -> Result<bytes::Bytes> {
        Self::unsupported()
    }

    fn get_batch(&self, _ptrs: &[ExtentPtr]) -> Result<Vec<bytes::Bytes>> {
        Self::unsupported()
    }

    fn release(&self, _ptr: &ExtentPtr) -> Result<()> {
        Self::unsupported()
    }

    fn compact(&self) -> Result<CompactReport> {
        Self::unsupported()
    }
}

fn usage() {
    eprintln!(
        "usage:\n  \
         rdb_vector_key_rebuild inventory --source <img_path> --catalog <pin_path> [--report <path>] [--mode legacy|certified]\n  \
         rdb_vector_key_rebuild rebuild   --source <img_path> --catalog <pin_path> --inventory <inv_path> --dest <new_img_path> [--report <path>] [--capacity-bytes <n>]\n  \
         rdb_vector_key_rebuild verify    --dest <img_path> --catalog <pin_path>"
    );
}

fn take_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn run(args: &[String]) -> std::result::Result<(), MaintenanceError> {
    let cmd = args.first().map(String::as_str).unwrap_or("inventory");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    let slab = InlineOnlySlab;

    match cmd {
        "inventory" => {
            let source = require_path(rest, "--source")?;
            let catalog_path = require_path(rest, "--catalog")?;
            let mode = match take_arg(rest, "--mode").as_deref() {
                None | Some("legacy") => InspectionMode::SourceLegacy,
                Some("certified") => InspectionMode::CertifiedTarget,
                Some(other) => {
                    return Err(MaintenanceError::new(
                        ExitCode::InvalidInput,
                        format!("unknown --mode value: {other}"),
                    ));
                }
            };
            let pin = CatalogPin::read_from_file(&catalog_path)?;
            let report = inventory_image(&source, &pin, &slab, mode)?;
            if let Some(out) = take_arg(rest, "--report") {
                report.write_to_file_checked(Path::new(&out), &[&source, &catalog_path])?;
            }
            print!("{}", report.format_sealed());
            Ok(())
        }
        "rebuild" => {
            let source = require_path(rest, "--source")?;
            let catalog_path = require_path(rest, "--catalog")?;
            let inventory_path = require_path(rest, "--inventory")?;
            let dest = require_path(rest, "--dest")?;
            let expected_pin = InventoryReport::read_source_pin(&inventory_path)?;
            let catalog_pin = CatalogPin::read_from_file(&catalog_path)?;
            let mut cfg = RebuildConfig::new(source, dest, expected_pin);
            cfg.catalog_path = Some(catalog_path);
            cfg.inventory_path = Some(inventory_path);
            cfg.report_path = take_arg(rest, "--report").map(PathBuf::from);
            if let Some(raw_cap) = take_arg(rest, "--capacity-bytes") {
                cfg.dest_capacity_bytes = Some(raw_cap.parse::<u64>().map_err(|_| {
                    MaintenanceError::new(
                        ExitCode::InvalidInput,
                        format!("invalid --capacity-bytes: {raw_cap}"),
                    )
                })?);
            }
            let result = rebuild_store(&cfg, &catalog_pin, &slab, None)?;
            print!("{}", result.verify_report.format_sealed());
            eprintln!(
                "rows_rewritten={} index_entries_rewritten={} vector_indexes_rebuilt={} peak_scratch_bytes={} elapsed_ms={}",
                result.rows_rewritten,
                result.index_entries_rewritten,
                result.vector_indexes_rebuilt,
                result.peak_scratch_bytes,
                result.elapsed_ms,
            );
            Ok(())
        }
        "verify" => {
            let dest = require_path(rest, "--dest")?;
            let catalog_path = require_path(rest, "--catalog")?;
            let pin = CatalogPin::read_from_file(&catalog_path)?;
            let report = verify_store(&dest, &pin, &slab, DEFAULT_MAX_MAPPINGS_PER_SCOPE)?;
            print!("{}", report.format_sealed());
            Ok(())
        }
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => Err(MaintenanceError::new(
            ExitCode::InvalidInput,
            format!("unknown subcommand: {other}"),
        )),
    }
}

fn require_path(args: &[String], flag: &str) -> std::result::Result<PathBuf, MaintenanceError> {
    take_arg(args, flag).map(PathBuf::from).ok_or_else(|| {
        MaintenanceError::new(
            ExitCode::MissingInput,
            format!("missing required flag {flag}"),
        )
    })
}

fn main() -> ProcessExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ProcessExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            if err.code == ExitCode::InvalidInput || err.code == ExitCode::MissingInput {
                usage();
            }
            ProcessExitCode::from(err.code.as_u8())
        }
    }
}
