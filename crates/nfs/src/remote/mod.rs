//! Remote NFSv4 filesystem adapter over `contracts::files::FilesPort` and
//! `contracts::containers::Directory`.
//!
//! Bridges any remote (or local) `FilesPort` — such as `transport::FilesClient` talking to
//! `gamja-agent:7000` — into `nfs::FileSystem` with ZERO dependency on `pool`, `filesystem`, or
//! `volume`.

mod export;
mod router;

pub use export::RemoteExport;
pub use router::{RemoteExports, RemoteFilesFactory, RemoteMountRouter};
