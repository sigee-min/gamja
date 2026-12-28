//! WebDAV destination resolution (`COPY`/`MOVE`) and striped mutation lock acquisition.

use crate::{
    Context, FileKind, State,
    request::{Destination, body, path},
    response,
};
use model::{Error, Result};
use std::sync::Arc;

pub(super) async fn resolve_destination(
    state: &Arc<State>,
    auth: &Context,
    share: &str,
    path: &str,
    directory: bool,
    header: &str,
) -> Result<std::result::Result<Destination, auth::webdav::Reply>> {
    let dest = if header.starts_with('/') {
        path::decode(header)?
    } else {
        let u = url::Url::parse(header)
            .map_err(|_| Error::InvalidArgument("invalid Destination".into()))?;
        if u.origin().ascii_serialization() != auth.origin
            || !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Ok(Err(response(
                502,
                "Destination must use the same DAV origin",
            )));
        }
        path::decode(u.path())?
    };
    let mount = format!("/dav/{share}/");
    let Some(dest) = dest
        .strip_prefix(&mount)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    else {
        return Ok(Err(response(502, "COPY/MOVE must stay in one share")));
    };
    auth::user::storage::validate_path(&dest)?;
    if !auth.permissions.allows(share, &dest, "put")
        || (directory && !auth.permissions.subtree(share, &dest, &["put", "mkdir"]))
    {
        return Ok(Err(response(403, "destination access denied")));
    }
    let f = state.files.clone();
    let s = share.to_owned();
    let d = dest.clone();
    let existing = state
        .work(move || match f.stat(&s, &d) {
            Ok(n) => Ok(Some(n)),
            Err(Error::NotFound) => Ok(None),
            Err(e) => Err(e),
        })
        .await?;
    let existing_kind = FileKind::of_opt(existing.as_ref());
    if existing_kind.is_some_and(|k| k.is_symlink() || k.is_dir() != directory) {
        return Ok(Err(response(409, "source and destination kinds differ")));
    }
    if existing_kind.is_some_and(FileKind::is_dir)
        && (!auth.permissions.subtree(share, &dest, &["delete"])
            || !auth.permissions.allows(share, &dest, "delete"))
    {
        return Ok(Err(response(
            403,
            "collection overwrite requires destination subtree delete access",
        )));
    }
    if directory && (path.strip_prefix(&dest).is_some_and(|r| r.starts_with('/')) || path == dest) {
        return Ok(Err(response(
            403,
            "destination cannot contain the source collection",
        )));
    }
    Ok(Ok(Destination {
        path: dest,
        existing,
    }))
}

pub(super) async fn acquire_mutation_locks(
    state: &State,
    share: &str,
    path: &str,
    method: &str,
    directory: bool,
    destination: Option<&str>,
) -> body::Mutation {
    let collection = directory && matches!(method, "DELETE" | "COPY" | "MOVE" | "LOCK");
    let tree = if collection {
        body::TreeGuard::Write {
            _guard: state.operations.clone().write_owned().await,
        }
    } else {
        body::TreeGuard::Read {
            _guard: state.operations.clone().read_owned().await,
        }
    };
    let mut indices = vec![crate::stripe_index(share, path)];
    if let Some(target) = destination {
        indices.push(crate::stripe_index(share, target));
    }
    indices.sort_unstable();
    indices.dedup();
    let mut held_paths = Vec::with_capacity(indices.len());
    for index in indices {
        held_paths.push(state.paths[index].clone().lock_owned().await);
    }
    body::Mutation {
        _tree: Some(tree),
        _paths: held_paths,
    }
}
