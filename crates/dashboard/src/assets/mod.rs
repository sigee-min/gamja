#[cfg(any(feature = "user-ui", feature = "admin-ui"))]
use auth::http::console::ConsoleAsset;

#[cfg(feature = "user-ui")]
include!(concat!(env!("OUT_DIR"), "/user_dist_assets.rs"));

#[cfg(feature = "admin-ui")]
include!(concat!(env!("OUT_DIR"), "/admin_dist_assets.rs"));

#[cfg(any(feature = "user-ui", feature = "admin-ui"))]
fn get_shared_asset(path: &str) -> Option<ConsoleAsset> {
    match path {
        "/console/404" => Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/not-found.html"),
        }),
        "/console/assets/favicon.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/favicon.svg"),
        }),
        "/console/assets/brand/logo.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/logo.svg"),
        }),
        "/console/assets/brand/logo-inverse.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/logo-inverse.svg"),
        }),
        "/console/assets/brand/mark.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/mark.svg"),
        }),
        "/console/assets/brand/mark-inverse.svg" => Some(ConsoleAsset {
            content_type: "image/svg+xml",
            bytes: include_bytes!("../../ui/brand/mark-inverse.svg"),
        }),
        _ => None,
    }
}

/// Returns an embedded asset from the User Portal frontend bundle (`ui/dist-user/`).
#[cfg(feature = "user-ui")]
pub fn get_user_asset(path: &str) -> Option<ConsoleAsset> {
    if path == "/console/" {
        return Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/dist-user/index.html"),
        });
    }
    get_shared_asset(path).or_else(|| get_user_dist_asset(path))
}

/// Returns an embedded asset from the Admin Console frontend bundle (`ui/dist-admin/`).
#[cfg(feature = "admin-ui")]
pub fn get_admin_asset(path: &str) -> Option<ConsoleAsset> {
    if path == "/console/" {
        return Some(ConsoleAsset {
            content_type: "text/html; charset=utf-8",
            bytes: include_bytes!("../../ui/dist-admin/index.html"),
        });
    }
    get_shared_asset(path).or_else(|| get_admin_dist_asset(path))
}

