#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "integration/support/mod.rs"]
mod support;

#[path = "integration/ecr.rs"]
mod ecr;
#[path = "integration/conformance/manifests.rs"]
mod manifests;
#[path = "integration/parallel.rs"]
mod parallel;
#[path = "integration/conformance/uploads.rs"]
mod uploads;
