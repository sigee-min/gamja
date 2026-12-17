#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub(crate) mod allocation;
mod store_image;

use crate::{
    Limits, Result, Store,
    device::{FaultInjection, Group},
};
use std::{path::Path, sync::Arc};

pub(crate) fn create_store(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Arc<Store> {
    Arc::new(store_image::create_store(&dir.join(name), bytes, limits))
}

pub(crate) fn open_store(dir: &Path, name: &str, limits: Limits) -> Arc<Store> {
    Arc::new(store_image::open_store(dir.join(name), limits))
}

pub(crate) fn approve_store(store: &Store) {
    let backings = store
        .stable_backing_ids()
        .expect("inspect backing ids")
        .expect("image store has stable backing id");
    store
        .approve_backings(&backings)
        .expect("approve store backings");
}

pub(crate) fn create_approved_store(
    dir: &Path,
    name: &str,
    bytes: u64,
    limits: Limits,
) -> Arc<Store> {
    let store = create_store(dir, name, bytes, limits);
    approve_store(&store);
    store
}

pub(crate) fn open_approved_store(dir: &Path, name: &str, limits: Limits) -> Arc<Store> {
    let store = open_store(dir, name, limits);
    approve_store(&store);
    store
}

pub(crate) fn inject_store_fault(store: &Store, fault: Option<FaultInjection>) -> Result<()> {
    let mut tx = store.begin_write()?;
    tx.inject_fault(fault)?;
    tx.abort()
}
