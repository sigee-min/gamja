//! Registry metadata boundaries. Bodies/layers remain in the content store and are never enumerated in RAM.
use model::Result;
use serde::Serialize;
use std::collections::BTreeMap;

/// Old gateways may have passed the catalog guard before migration.
/// Reject writes to public layer keys while allowing migration reads and deletes.
pub fn check_object_write(key: &str) -> Result<()> {
    if key
        .strip_prefix("r/")
        .and_then(|path| path.split_once('/'))
        .is_some_and(|(_, suffix)| suffix.starts_with("blobs/"))
    {
        return Err(model::Error::conflict(
            "public registry layer writes are fenced",
        ));
    }
    Ok(())
}

#[derive(Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}
#[derive(Serialize)]
pub struct Image {
    pub reference: String,
    pub digest: String,
    pub revision: String,
    pub media_type: String,
    pub manifest_bytes: u64,
}
#[derive(Serialize)]
pub struct Descriptor {
    pub digest: String,
    pub media_type: String,
    pub size: u64,
}
#[derive(Serialize)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}
#[derive(Serialize)]
pub struct Manifest {
    pub image: Image,
    pub image_bytes: Option<u64>,
    pub created: Option<String>,
    pub platforms: Vec<Platform>,
    pub layers: Vec<Descriptor>,
    pub descriptors_truncated: bool,
    pub artifact_type: Option<String>,
    pub subject: Option<String>,
    pub annotations: BTreeMap<String, String>,
    pub manifest_preview: String,
    pub manifest_truncated: bool,
}
/// OCI container-registry metadata catalog port for repositories, image tags, and manifests.
///
/// Exposes cursor-paginated repository and image listings, bounded manifest inspection,
/// repository creation, and revision-checked deletion while keeping layer blobs in the
/// underlying content store rather than RAM. Thread-safe across concurrent callers.
pub trait Registry: Send + Sync {
    fn repositories(&self, prefix: &str, after: Option<&str>, limit: usize)
    -> Result<Page<String>>;
    fn images(
        &self,
        repository: &str,
        manifests: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Page<Image>>;
    fn manifest(&self, repository: &str, reference: &str) -> Result<Manifest>;
    fn create_repository(&self, repository: &str) -> Result<()>;
    fn delete(&self, repository: &str, reference: &str, revision: &str) -> Result<()>;
}
