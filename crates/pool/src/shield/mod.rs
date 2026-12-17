#![forbid(unsafe_code)]
//! Zero-ms lock-free ransomware burst detector consuming existing FastCDC/Zstd ratios.

pub use contracts::shield::{
    PRECOMPRESSED_EXTENSIONS, ShieldDetector, is_precompressed_format, is_ransom_note_key,
    is_ransomware_extension,
};
