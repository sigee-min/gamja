#[path = "../../src/test_support/store_image.rs"]
mod store_image;

use volume::{Limits, Store, device::Group};

pub(crate) use store_image::{create_store, open_store};

pub fn drain_forward(snap: &volume::Snapshot) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = snap.scan(cursor.as_deref(), 64).unwrap();
        out.extend(page.entries.clone());
        cursor = page.next_cursor.clone();
        if cursor.is_none() {
            break;
        }
    }
    out
}
