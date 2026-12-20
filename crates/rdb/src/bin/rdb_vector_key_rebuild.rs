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
use std::{collections::BTreeMap, io::Read, path::PathBuf, process::ExitCode as ProcessExitCode};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Flag {
    Source,
    Catalog,
    Inventory,
    Dest,
    Report,
    Mode,
    CapacityBytes,
}

impl Flag {
    const fn name(self) -> &'static str {
        match self {
            Self::Source => "--source",
            Self::Catalog => "--catalog",
            Self::Inventory => "--inventory",
            Self::Dest => "--dest",
            Self::Report => "--report",
            Self::Mode => "--mode",
            Self::CapacityBytes => "--capacity-bytes",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "--source" => Some(Self::Source),
            "--catalog" => Some(Self::Catalog),
            "--inventory" => Some(Self::Inventory),
            "--dest" => Some(Self::Dest),
            "--report" => Some(Self::Report),
            "--mode" => Some(Self::Mode),
            "--capacity-bytes" => Some(Self::CapacityBytes),
            _ => None,
        }
    }
}

const INVENTORY_FLAGS: &[(Flag, bool)] = &[
    (Flag::Source, true),
    (Flag::Catalog, true),
    (Flag::Report, false),
    (Flag::Mode, false),
];
const REBUILD_FLAGS: &[(Flag, bool)] = &[
    (Flag::Source, true),
    (Flag::Catalog, true),
    (Flag::Inventory, true),
    (Flag::Dest, true),
    (Flag::Report, false),
    (Flag::CapacityBytes, false),
];
const VERIFY_FLAGS: &[(Flag, bool)] = &[(Flag::Dest, true), (Flag::Catalog, true)];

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

fn parse_flags<'a>(
    cmd: &str,
    args: &'a [String],
    spec: &[(Flag, bool)],
) -> std::result::Result<BTreeMap<Flag, &'a str>, MaintenanceError> {
    let mut values = BTreeMap::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let Some(flag) = Flag::parse(arg) else {
            let kind = if arg.starts_with('-') {
                "unknown flag"
            } else {
                "unexpected argument"
            };
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("{kind}: {arg}"),
            ));
        };
        if !spec.iter().any(|(allowed, _)| *allowed == flag) {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("flag {} is not valid for {cmd}", flag.name()),
            ));
        }
        if values.contains_key(&flag) {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("duplicate flag {}", flag.name()),
            ));
        }
        let Some(value) = iter.next() else {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("missing value for flag {}", flag.name()),
            ));
        };
        if value.is_empty() || value.starts_with('-') {
            return Err(MaintenanceError::new(
                ExitCode::InvalidInput,
                format!("missing value for flag {} (got {value})", flag.name()),
            ));
        }
        values.insert(flag, value.as_str());
    }
    for (flag, required) in spec {
        if *required && !values.contains_key(flag) {
            return Err(MaintenanceError::new(
                ExitCode::MissingInput,
                format!("missing required flag {}", flag.name()),
            ));
        }
    }
    Ok(values)
}

fn require_path(
    flags: &BTreeMap<Flag, &str>,
    flag: Flag,
) -> std::result::Result<PathBuf, MaintenanceError> {
    flags.get(&flag).map(PathBuf::from).ok_or_else(|| {
        MaintenanceError::new(
            ExitCode::MissingInput,
            format!("missing required flag {}", flag.name()),
        )
    })
}

fn parse_command(args: &[String]) -> std::result::Result<Command, MaintenanceError> {
    let cmd = args.first().map(String::as_str).unwrap_or("inventory");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match cmd {
        "inventory" => {
            let flags = parse_flags(cmd, rest, INVENTORY_FLAGS)?;
            let mode = match flags.get(&Flag::Mode).copied() {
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
                source: require_path(&flags, Flag::Source)?,
                catalog_path: require_path(&flags, Flag::Catalog)?,
                report_path: flags.get(&Flag::Report).map(PathBuf::from),
                mode,
            })
        }
        "rebuild" => {
            let flags = parse_flags(cmd, rest, REBUILD_FLAGS)?;
            let capacity_bytes = match flags.get(&Flag::CapacityBytes).copied() {
                None => None,
                Some(raw_cap) => Some(raw_cap.parse::<u64>().map_err(|_| {
                    MaintenanceError::new(
                        ExitCode::InvalidInput,
                        format!("invalid --capacity-bytes: {raw_cap}"),
                    )
                })?),
            };
            Ok(Command::Rebuild {
                source: require_path(&flags, Flag::Source)?,
                catalog_path: require_path(&flags, Flag::Catalog)?,
                inventory_path: require_path(&flags, Flag::Inventory)?,
                dest: require_path(&flags, Flag::Dest)?,
                report_path: flags.get(&Flag::Report).map(PathBuf::from),
                capacity_bytes,
            })
        }
        "verify" => {
            let flags = parse_flags(cmd, rest, VERIFY_FLAGS)?;
            Ok(Command::Verify {
                dest: require_path(&flags, Flag::Dest)?,
                catalog_path: require_path(&flags, Flag::Catalog)?,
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
