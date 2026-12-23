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
use std::{io::Read, path::PathBuf, process::ExitCode as ProcessExitCode};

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

/// One subcommand's flags: the required names, then the optional ones.
type Spec<const R: usize, const O: usize> = ([&'static str; R], [&'static str; O]);

const INVENTORY: Spec<2, 2> = (["--source", "--catalog"], ["--report", "--mode"]);
const REBUILD: Spec<4, 2> = (
    ["--source", "--catalog", "--inventory", "--dest"],
    ["--report", "--capacity-bytes"],
);
const VERIFY: Spec<2, 0> = (["--dest", "--catalog"], []);

enum Command {
    Inventory {
        source: PathBuf,
        catalog_path: PathBuf,
        report_path: Option<PathBuf>,
        mode: InspectionMode,
    },
    Rebuild {
        source: PathBuf,
        catalog_path: PathBuf,
        inventory_path: PathBuf,
        dest: PathBuf,
        report_path: Option<PathBuf>,
        capacity_bytes: Option<u64>,
    },
    Verify {
        dest: PathBuf,
        catalog_path: PathBuf,
    },
    Help,
}

fn parse_flags<'a, const R: usize, const O: usize>(
    cmd: &str,
    args: &'a [String],
    spec: &Spec<R, O>,
) -> std::result::Result<([&'a str; R], [Option<&'a str>; O]), MaintenanceError> {
    let (mut required, mut optional) = ([None; R], [None; O]);
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut slots = (spec.0.iter().zip(&mut required)).chain(spec.1.iter().zip(&mut optional));
        let Some((_, slot)) = slots.find(|(name, _)| **name == *arg) else {
            let specs = [
                &INVENTORY.0[..],
                &INVENTORY.1,
                &REBUILD.0,
                &REBUILD.1,
                &VERIFY.0,
                &VERIFY.1,
            ];
            let known = specs.iter().any(|names| names.contains(&arg.as_str()));
            let message = if known {
                format!("flag {arg} is not valid for {cmd}")
            } else if arg.starts_with('-') {
                format!("unknown flag: {arg}")
            } else {
                format!("unexpected argument: {arg}")
            };
            return Err(MaintenanceError::new(ExitCode::InvalidInput, message));
        };
        if slot.is_some() {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("duplicate flag {arg}"),
            ));
        }
        let Some(value) = iter.next() else {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("missing value for flag {arg}"),
            ));
        };
        if value.is_empty() || value.starts_with('-') {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("missing value for flag {arg} (got {value})"),
            ));
        }
        *slot = Some(value.as_str());
    }
    let mut values = [""; R];
    for ((value, slot), name) in values.iter_mut().zip(required).zip(spec.0) {
        *value = slot.ok_or_else(|| {
            MaintenanceError::new(
                ExitCode::MissingInput,
                format!("missing required flag {name}"),
            )
        })?;
    }
    Ok((values, optional))
}

fn parse_command(args: &[String]) -> std::result::Result<Command, MaintenanceError> {
    let cmd = args.first().map(String::as_str).unwrap_or("inventory");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match cmd {
        "inventory" => {
            let ([source, catalog], [report, mode]) = parse_flags(cmd, rest, &INVENTORY)?;
            let mode = match mode {
                None | Some("legacy") => InspectionMode::SourceLegacy,
                Some("certified") => InspectionMode::CertifiedTarget,
                Some(other) => {
                    return Err(MaintenanceError::new(
                        ExitCode::InvalidInput,
                        format!("unknown --mode value: {other}"),
                    ));
                }
            };
            Ok(Command::Inventory {
                source: source.into(),
                catalog_path: catalog.into(),
                report_path: report.map(PathBuf::from),
                mode,
            })
        }
        "rebuild" => {
            let ([source, catalog, inventory, dest], [report, capacity]) =
                parse_flags(cmd, rest, &REBUILD)?;
            let capacity_bytes = match capacity {
                None => None,
                Some(raw_cap) => Some(raw_cap.parse::<u64>().map_err(|_| {
                    MaintenanceError::new(
                        ExitCode::InvalidInput,
                        format!("invalid --capacity-bytes: {raw_cap}"),
                    )
                })?),
            };
            Ok(Command::Rebuild {
                source: source.into(),
                catalog_path: catalog.into(),
                inventory_path: inventory.into(),
                dest: dest.into(),
                report_path: report.map(PathBuf::from),
                capacity_bytes,
            })
        }
        "verify" => {
            let ([dest, catalog], []) = parse_flags(cmd, rest, &VERIFY)?;
            Ok(Command::Verify {
                dest: dest.into(),
                catalog_path: catalog.into(),
            })
        }
        "-h" | "--help" | "help" => {
            if let Some(extra) = rest.first() {
                return Err(MaintenanceError::new(
                    ExitCode::InvalidInput,
                    format!("unexpected argument: {extra}"),
                ));
            }
            Ok(Command::Help)
        }
        other => Err(MaintenanceError::new(
            ExitCode::InvalidInput,
            format!("unknown subcommand: {other}"),
        )),
    }
}

fn run(args: &[String]) -> std::result::Result<(), MaintenanceError> {
    let command = parse_command(args)?;
    let slab = InlineOnlySlab;

    match command {
        Command::Inventory {
            source,
            catalog_path,
            report_path,
            mode,
        } => {
            let pin = CatalogPin::read_from_file(&catalog_path)?;
            let report = inventory_image(&source, &pin, &slab, mode)?;
            if let Some(out) = report_path {
                report.write_to_file_checked(&out, &[&source, &catalog_path])?;
            }
            print!("{}", report.format_sealed());
            Ok(())
        }
        Command::Rebuild {
            source,
            catalog_path,
            inventory_path,
            dest,
            report_path,
            capacity_bytes,
        } => {
            let expected_pin = InventoryReport::read_source_pin(&inventory_path)?;
            let catalog_pin = CatalogPin::read_from_file(&catalog_path)?;
            let mut cfg = RebuildConfig::new(source, dest, expected_pin);
            cfg.catalog_path = Some(catalog_path);
            cfg.inventory_path = Some(inventory_path);
            cfg.report_path = report_path;
            cfg.dest_capacity_bytes = capacity_bytes;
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
        Command::Verify { dest, catalog_path } => {
            let pin = CatalogPin::read_from_file(&catalog_path)?;
            let report = verify_store(&dest, &pin, &slab, DEFAULT_MAX_MAPPINGS_PER_SCOPE)?;
            print!("{}", report.format_sealed());
            Ok(())
        }
        Command::Help => {
            usage();
            Ok(())
        }
    }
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
