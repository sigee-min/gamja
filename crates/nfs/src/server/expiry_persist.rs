//! Asynchronous per-client lease-expiration persistence queue.
//!
//! Ensures durable deletion of expired NFSv4 client rows (`client/<id_hex>` and lease rows)
//! always executes outside `Shared::state` and `Shared::replays` locks so concurrent
//! NFS `COMPOUND` RPCs are never stalled by table persistence I/O.
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use super::Shared;
use crate::state::PendingExpiryPersist;
use parking_lot::Mutex;
use std::{
    sync::{Arc, mpsc},
    thread::JoinHandle,
};

const MAX_PENDING_PERSIST_BATCHES: usize = 256;

pub(super) enum ExpiryMsg {
    Persist(PendingExpiryPersist),
    Flush(mpsc::SyncSender<()>),
    Stop,
}

#[derive(Default)]
pub(super) struct ExpiryPersister {
    tx: Mutex<Option<mpsc::SyncSender<ExpiryMsg>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl ExpiryPersister {
    pub(super) fn init_channel(&self) -> Option<mpsc::Receiver<ExpiryMsg>> {
        if self.worker.lock().is_some() {
            return None;
        }
        let (tx, rx) = mpsc::sync_channel::<ExpiryMsg>(MAX_PENDING_PERSIST_BATCHES);
        *self.tx.lock() = Some(tx);
        Some(rx)
    }

    pub(super) fn set_worker(&self, handle: JoinHandle<()>) {
        *self.worker.lock() = Some(handle);
    }

    pub(super) fn run_worker(shared: Arc<Shared>, rx: mpsc::Receiver<ExpiryMsg>) {
        while let Ok(msg) = rx.recv() {
            match msg {
                ExpiryMsg::Persist(pending) => persist_or_fence(pending, &shared),
                ExpiryMsg::Flush(ack) => {
                    let _ = ack.send(());
                }
                ExpiryMsg::Stop => break,
            }
        }
    }

    /// Hand off reaped client persistence to the background worker. Must be called AFTER
    /// releasing `Shared::state` so inline fallback (if channel is full/unstarted) never holds it.
    pub(super) fn enqueue(&self, pending: Option<PendingExpiryPersist>, shared: &Shared) {
        let Some(pending) = pending else {
            return;
        };
        let tx = self.tx.lock().clone();
        if let Some(tx) = tx {
            if let Err(
                mpsc::TrySendError::Full(ExpiryMsg::Persist(p))
                | mpsc::TrySendError::Disconnected(ExpiryMsg::Persist(p)),
            ) = tx.try_send(ExpiryMsg::Persist(pending))
            {
                persist_or_fence(p, shared);
            }
            return;
        }
        persist_or_fence(pending, shared);
    }

    pub(super) fn flush(&self) {
        let tx = self.tx.lock().clone();
        if let Some(tx) = tx {
            let (ack_tx, ack_rx) = mpsc::sync_channel(1);
            if tx.send(ExpiryMsg::Flush(ack_tx)).is_ok() {
                let _ = ack_rx.recv();
            }
        }
    }

    pub(super) fn stop(&self) {
        if let Some(tx) = self.tx.lock().take() {
            let _ = tx.send(ExpiryMsg::Stop);
        }
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
    }
}

fn persist_or_fence(pending: PendingExpiryPersist, shared: &Shared) {
    if pending.persist().is_err() {
        let mut state = shared.state.lock();
        state.mark_fenced();
        shared.sync_state_flags(&state);
    }
}
