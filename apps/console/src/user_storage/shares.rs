//! Console policy configuration and flat type alias over [`auth::user::remote_files::RemoteFilesStorage`].

pub use auth::user::remote_files::FilesPortFactory;

use auth::user::remote_files::{RemoteFilesPolicy, RemoteFilesStorage};
use contracts::containers::Directory as ContainerDirectory;
use std::sync::Arc;

/// Console-specific file-share policy (rejects conditional overwrite target versions).
pub struct ConsoleFilesPolicy;

impl RemoteFilesPolicy for ConsoleFilesPolicy {
    fn allow_conditional_overwrite(&self) -> bool {
        false
    }
}

/// Flat remote POSIX file-share storage adapter for `gamja-console` backed directly by
/// [`auth::user::remote_files::RemoteFilesStorage`] with zero delegation-macro indirection.
pub type RemoteFileShareStorage = RemoteFilesStorage<ConsoleFilesPolicy>;

/// Constructs a [`RemoteFileShareStorage`] configured with [`ConsoleFilesPolicy`].
pub fn new_file_share_storage(
    catalog: Arc<dyn ContainerDirectory>,
    open_files: Arc<FilesPortFactory>,
    public_host: String,
    public_port: u16,
) -> RemoteFileShareStorage {
    RemoteFilesStorage::with_policy(
        catalog,
        open_files,
        public_host,
        public_port,
        ConsoleFilesPolicy,
    )
}
