//! Direct WebDAV re-export of [`auth::user::remote_files::RemoteFilesStorage`]
//! bridging `CatalogClient` + `FilesClient` into `webdav::Gateway` with zero local
//! `pool`, `filesystem`, or `s3` dependencies.

pub use auth::user::remote_files::RemoteFilesStorage;

#[cfg(test)]
mod tests {
    use super::*;
    use auth::user::storage::Storage;
    use contracts::{
        containers::{Container, Kind as ContainerKind},
        test_support::MemCatalog,
    };
    use model::Error;
    use std::sync::{Arc, atomic::AtomicBool};

    fn single_share_catalog() -> Arc<MemCatalog> {
        Arc::new(MemCatalog::read_only(vec![Container {
            kind: ContainerKind::Share,
            name: "docs".into(),
            id: "share-docs".into(),
            dataset: 30,
            revision: 1,
            slot: 1,
            read_only: false,
            creation_token: None,
        }]))
    }

    #[test]
    fn webdav_policy_applies_read_only_and_cross_share_messages() {
        let storage = RemoteFilesStorage::new(
            single_share_catalog(),
            Arc::new(|_| unreachable!("not invoked by shares or cross-share checks")),
            "localhost".into(),
            2049,
            true,
        );
        assert!(storage.shares().unwrap()[0].read_only);
        assert!(storage.as_collection().is_some());
        assert!(storage.as_properties().is_some());
        storage.invalidate_cache();

        let cancel = AtomicBool::new(false);
        let copy_err = storage
            .copy("docs", "a.txt", "1:1:1", "media", "b.txt", &cancel)
            .unwrap_err();
        assert!(matches!(
            copy_err,
            Error::InvalidArgument(std::borrow::Cow::Borrowed(
                "cross-share copy is unsupported"
            ))
        ));
        let move_err = storage.move_item("docs", "a.txt", "1:1:1", "media", "b.txt", &cancel);
        assert!(matches!(
            move_err,
            Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(
                "cross-share move is unsupported"
            )))
        ));
    }
}
