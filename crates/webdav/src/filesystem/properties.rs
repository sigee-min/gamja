use super::*;
use auth::user::storage::{FileProperty, PropertyChange};
use contracts::files::{MAX_PROPERTY_NAME_BYTES, MAX_PROPERTY_NAMESPACE_BYTES};

type PropertyPatch = Vec<(bool, DavProp)>;
type PropertyStatuses = Vec<(http::StatusCode, DavProp)>;

fn preflight_patch(patch: PropertyPatch) -> std::result::Result<PropertyPatch, PropertyStatuses> {
    let invalid = |p: &DavProp| {
        p.namespace.as_deref() == Some("DAV:")
            || p.name.is_empty()
            || p.name.len() > MAX_PROPERTY_NAME_BYTES
            || p.namespace
                .as_ref()
                .is_some_and(|n| n.len() > MAX_PROPERTY_NAMESPACE_BYTES)
    };
    if patch.iter().any(|(_, p)| invalid(p)) {
        return Err(patch
            .into_iter()
            .map(|(_, p)| {
                (
                    if invalid(&p) {
                        http::StatusCode::FORBIDDEN
                    } else {
                        http::StatusCode::FAILED_DEPENDENCY
                    },
                    p,
                )
            })
            .collect());
    }
    Ok(patch)
}

fn split_patch(patch: PropertyPatch) -> (Vec<PropertyChange>, PropertyStatuses) {
    let mut changes = Vec::with_capacity(patch.len());
    let mut statuses = Vec::with_capacity(patch.len());
    for (set, mut p) in patch {
        // Keep XML presence in the response metadata while lending its buffer
        // to the storage patch. This also distinguishes Some(empty) from None.
        let value = p.xml.as_mut().map(std::mem::take).unwrap_or_default();
        changes.push(PropertyChange {
            set,
            property: FileProperty {
                namespace: p.namespace.clone().unwrap_or_default(),
                name: p.name.clone(),
                value,
            },
        });
        statuses.push((http::StatusCode::OK, p));
    }
    (changes, statuses)
}

fn restore_patch_xml(
    changes: Vec<PropertyChange>,
    mut statuses: PropertyStatuses,
) -> PropertyStatuses {
    debug_assert_eq!(changes.len(), statuses.len());
    for (change, (_, p)) in changes.into_iter().zip(&mut statuses) {
        if let Some(xml) = &mut p.xml {
            *xml = change.property.value;
        }
    }
    statuses
}

/// One node's storage result, including failures. The pinned dav-server
/// PROPFIND writer visits each DAV path once, completing all property callbacks
/// for that path before advancing to the next node (including at Depth: 1).
/// Retaining only the current record keeps memory independent of directory size.
pub(super) struct PropertySnapshot {
    path: String,
    result: FsResult<Vec<FileProperty>>,
}

impl Files {
    pub(super) async fn with_properties<T>(
        &self,
        p: &str,
        select: impl FnOnce(&[FileProperty]) -> FsResult<T>,
    ) -> FsResult<T> {
        // Check permissions on every callback, including snapshot hits.
        self.require(p, "get")?;
        // The property read callbacks are only used by PROPFIND. Files and
        // its clones belong to that one request, never to the gateway, so
        // subsequent requests (including after a version change) start fresh.
        // Serialize only this request's property reads, not other requests' I/O.
        let mut snapshot = self.1.lock().await;
        if snapshot.as_ref().is_none_or(|s| s.path != p) {
            *snapshot = None;
            let scope = self.0.clone();
            let path = p.to_owned();
            let result = self
                .0
                .state()
                .work(move || {
                    scope
                        .state()
                        .files
                        .as_properties()
                        .ok_or(model::Error::InvalidArgument(
                            "file properties unsupported".into(),
                        ))?
                        .properties(scope.share(), &path)
                })
                .await
                .map_err(|e| error(&self.0, e));
            *snapshot = Some(PropertySnapshot {
                path: p.to_owned(),
                result,
            });
        }
        let properties = snapshot
            .as_ref()
            .ok_or(FsError::GeneralFailure)?
            .result
            .as_ref()
            .map_err(|e| *e)?;
        select(properties)
    }

    pub(super) async fn patch(
        &self,
        p: &DavPath,
        patch: PropertyPatch,
    ) -> FsResult<PropertyStatuses> {
        let path = path(p)?;
        self.require(&path, "put")?;
        let patch = match preflight_patch(patch) {
            Ok(patch) => patch,
            Err(statuses) => return Ok(statuses),
        };
        // PROPPATCH is dispatched with a fresh Files instance; also discard
        // any property snapshot before a direct adapter mutation.
        *self.1.lock().await = None;
        let (changes, statuses) = split_patch(patch);
        let node = self.node(&path).await?;
        let scope = self.0.clone();
        let (modified, changes) = self
            .0
            .state()
            .work(move || {
                let modified = scope
                    .state()
                    .files
                    .as_properties()
                    .ok_or(model::Error::InvalidArgument(
                        "file properties unsupported".into(),
                    ))?
                    .patch_properties(scope.share(), &path, &node.version, &changes)?;
                Ok((modified, changes))
            })
            .await
            .map_err(|e| error(&self.0, e))?;
        self.0
            .publish_node(modified)
            .map_err(|_| FsError::GeneralFailure)?;
        Ok(restore_patch_xml(changes, statuses))
    }
}

