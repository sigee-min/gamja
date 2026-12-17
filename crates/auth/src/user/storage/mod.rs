//! File-share port. Paths are share-relative; native adapters never open host filesystem paths.

mod ports;
mod types;

pub use contracts::{FileProperty, files::PropertyChange};
pub use ports::{CollectionStorage, PropertyStorage, Reader, Storage};
pub use types::{Binding, Collection, Directory, MoveOutcome, Node, Share, validate_path};

