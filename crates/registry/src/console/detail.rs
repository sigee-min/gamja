use super::*;
use contracts::registry::{Descriptor, Platform};
use serde_json::Value;
fn text(value: &Value, name: &str) -> Option<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| s.len() <= 256)
        .map(str::to_owned)
}
fn preview(state: &State, key: &str, max: usize) -> wire::Result<(Vec<u8>, bool)> {
    let object = state.objects.head_object(state.config.dataset, key)?;
    let length = object.size.min(max as u64);
    let mut bytes = Vec::with_capacity(length as usize);
    state.objects.get_range(&object, 0, length, &mut bytes)?;
    Ok((bytes, object.size > max as u64))
}
fn preview_blob(
    state: &State,
    repo: &str,
    digest: &str,
    max: usize,
) -> wire::Result<(Vec<u8>, bool)> {
    let live = storage::blobs::resolve(state, repo, digest)?;
    let read = live.open(state)?;
    let length = live.size.min(max as u64);
    let mut bytes = Vec::with_capacity(length as usize);
    read.body.copy(0, length, &mut bytes)?;
    Ok((bytes, live.size > length))
}
pub(super) fn read(state: &State, repo: &str, reference: &str) -> wire::Result<(Manifest, u64)> {
    wire::repository(repo)?;
    let _guard = state.lock_repository(repo);
    if !wire::tag(reference) && wire::digest(reference).is_err() {
        return Err(wire::Error::new(
            400,
            "MANIFEST_INVALID",
            "invalid reference",
        ));
    }
    let record = manifest::resolve(state, repo, reference)?;
    let rev = if wire::tag(reference) {
        storage::load_tag(state, repo, reference)?
            .ok_or_else(|| wire::Error::new(404, "MANIFEST_UNKNOWN", "reference changed"))?
            .1
    } else {
        storage::load_manifest(state, repo, reference)?
            .ok_or_else(|| wire::Error::new(404, "MANIFEST_UNKNOWN", "reference changed"))?
            .1
    };
    let image = super::image(reference.into(), record.clone(), rev)?;
    let (bytes, truncated) = preview(state, &record.key, 64 * 1024)?;
    let document = if truncated {
        None
    } else {
        serde_json::from_slice::<Value>(&bytes).ok()
    };
    let mut platforms = Vec::new();
    let mut layers = Vec::new();
    let mut image_bytes = None;
    let mut config_bytes = 0;
    let mut created = None;
    let mut descriptors_truncated = false;
    if let Some(doc) = document {
        if let Some(descriptors) = doc.get("manifests").and_then(Value::as_array) {
            descriptors_truncated = descriptors.len() > 128;
            for descriptor in descriptors.iter().take(128) {
                if let Some(p) = descriptor.get("platform")
                    && let (Some(os), Some(architecture)) = (text(p, "os"), text(p, "architecture"))
                {
                    platforms.push(Platform {
                        os,
                        architecture,
                        variant: text(p, "variant"),
                    });
                }
            }
        }
        config_bytes = doc
            .get("config")
            .and_then(|v| v.get("size"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if let Some(descriptors) = doc.get("layers").and_then(Value::as_array) {
            descriptors_truncated = descriptors.len() > 128;
            image_bytes = descriptors.iter().try_fold(config_bytes, |sum, d| {
                sum.checked_add(d.get("size")?.as_u64()?)
            });
            for d in descriptors.iter().take(128) {
                if let (Some(digest), Some(media_type), Some(size)) = (
                    text(d, "digest"),
                    text(d, "mediaType"),
                    d.get("size").and_then(Value::as_u64),
                ) {
                    layers.push(Descriptor {
                        digest,
                        media_type,
                        size,
                    });
                }
            }
        }
        if let Some(config) = doc.get("config")
            && let Some(digest) = text(config, "digest")
        {
            wire::digest(&digest)?;
            if let Ok((config, false)) = preview_blob(state, repo, &digest, 64 * 1024)
                && let Ok(config) = serde_json::from_slice::<Value>(&config)
            {
                created = text(&config, "created");
                if let (Some(os), Some(architecture)) =
                    (text(&config, "os"), text(&config, "architecture"))
                {
                    platforms.push(Platform {
                        os,
                        architecture,
                        variant: text(&config, "variant"),
                    });
                }
            }
        }
    }
    let manifest = Manifest {
        image,
        image_bytes,
        created,
        platforms,
        layers,
        descriptors_truncated,
        artifact_type: record.artifact_type,
        subject: record.subject,
        annotations: record.annotations,
        manifest_preview: String::from_utf8_lossy(&bytes).into_owned(),
        manifest_truncated: truncated,
    };
    Ok((manifest, config_bytes))
}
