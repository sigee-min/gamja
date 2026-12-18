#[path = "../../src/test_support/store_image.rs"]
mod store_image;

use volume::{Limits, PAGE_BYTES, Store, device::Group};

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

pub fn recompute_checksum(page: &mut [u8; PAGE_BYTES]) {
    let mut hash = blake3::Hasher::new();
    hash.update(&page[..16]);
    hash.update(&page[48..]);
    page[16..48].copy_from_slice(hash.finalize().as_bytes());
}

pub fn inline_tag(key: &[u8]) -> u8 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &byte in key {
        h = (h ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    ((h ^ (h >> 31)) >> 56) as u8
}
