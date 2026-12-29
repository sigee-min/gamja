#[cfg(any(feature = "user-ui", feature = "admin-ui"))]
use contracts::console::ConsoleAsset;

#[cfg(feature = "user-ui")]
include!(concat!(env!("OUT_DIR"), "/user_assets.rs"));

#[cfg(feature = "admin-ui")]
include!(concat!(env!("OUT_DIR"), "/admin_assets.rs"));
