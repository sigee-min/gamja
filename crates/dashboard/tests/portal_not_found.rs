//! The embedded 404 page of each binary refers only to URLs that the same binary serves.

use auth::http::console::ConsoleAsset;

/// Mount of one binary and its bundle lookup.
type Variant = (&'static str, fn(&str) -> Option<ConsoleAsset>);

const VARIANTS: &[Variant] = &[
    #[cfg(feature = "user-ui")]
    ("/console/user/", dashboard::assets::get_user_asset),
    #[cfg(feature = "admin-ui")]
    ("/console/", dashboard::assets::get_admin_asset),
];

#[test]
fn not_found_page_stays_below_the_mount_of_its_binary() {
    for (mount, lookup) in VARIANTS {
        let page = lookup("/console/404").expect("404 page");
        assert_eq!(page.content_type, "text/html; charset=utf-8");
        let html = std::str::from_utf8(page.bytes).unwrap();
        let mut served = Vec::new();
        for attribute in html.split([' ', '\n']) {
            let Some(url) = attribute
                .strip_prefix("href=\"")
                .or_else(|| attribute.strip_prefix("src=\""))
            else {
                continue;
            };
            let url = url.split('"').next().unwrap();
            // The console maps `<mount><rest>` to the bundle path `/console/<rest>`.
            let (rest, fragment) = url
                .strip_prefix(mount)
                .map(|rest| rest.split_once('#').unwrap_or((rest, "")))
                .unwrap_or_else(|| panic!("{url} is outside {mount}"));
            let asset = lookup(&format!("/console/{rest}"))
                .unwrap_or_else(|| panic!("{mount} does not serve {url}"));
            served.push((rest, fragment, asset.content_type));
        }
        let (html, css, svg) = (
            "text/html; charset=utf-8",
            "text/css; charset=utf-8",
            "image/svg+xml",
        );
        assert_eq!(
            served,
            [
                ("assets/favicon.svg", "", svg),
                ("assets/console.css", "", css),
                ("", "", html),
                ("assets/brand/logo.svg", "", svg),
                ("assets/brand/mark.svg", "", svg),
                ("", "/overview", html),
            ],
            "{mount}"
        );
    }
}
