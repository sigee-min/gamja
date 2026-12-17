//! Direct WebDAV re-export of [`auth::user::remote_files::RemoteFilesStorage`]
//! bridging `CatalogClient` + `FilesClient` into `webdav::Gateway` with zero local
//! `pool`, `filesystem`, or `s3` dependencies.

pub use auth::user::remote_files::RemoteFilesStorage;
