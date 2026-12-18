//! Wiring for the Linux node plugin and its exclusive host state.
mod attachment;
mod kernel;
mod record;
mod relocation;
mod rpc;
mod target;

use crate::{
    blocking::{KeyedGate, Reply},
    config::{self, Credentials},
    protocol::parse_node_id,
};
use parking_lot::Mutex;
use record::Record;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io,
    path::PathBuf,
    sync::Arc,
};
use tonic::Status;

const MAX_VOLUMES: usize = 32;
const MAX_TARGETS: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerConfig {
    pub socket: PathBuf,
    pub state_directory: PathBuf,
    pub kubelet_root: PathBuf,
    pub node_name: Option<String>,
    pub credentials: Credentials,
}

pub struct Node {
    state: Arc<State>,
    gate: KeyedGate<String>,
    node_id: String,
}

struct State {
    _ownership: File,
    directory: PathBuf,
    kubelet: PathBuf,
    writer: [u8; 16],
    credentials: Credentials,
    // `None` reserves a slot while `kernel.open` is in flight; `Some` is a mounted device.
    devices: Mutex<BTreeMap<String, Option<kernel::Device>>>,
    kernel: Arc<dyn kernel::KernelBackend>,
}

impl Node {
    async fn run<U: Send + 'static>(
        &self,
        key: String,
        call: impl FnOnce(&State) -> Result<U, Status> + Send + 'static,
    ) -> Reply<U> {
        let state = self.state.clone();
        self.gate
            .run(key, "a CSI device change is in progress", move || {
                call(&state)
            })
            .await
    }

    pub fn open(config: WorkerConfig) -> io::Result<Self> {
        let directory = config.state_directory.canonicalize()?;
        kernel::configure()?;
        let kubelet = config.kubelet_root.canonicalize()?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join("node.lock"))?;
        lock.try_lock().map_err(io::Error::other)?;
        let certificate = model::fs::read_bounded(&config.credentials.certificate, 64 * 1024)
            .map_err(io::Error::other)?;
        let writer = pki::peer_writer_identity(&certificate).map_err(io::Error::other)?;
        let name = config
            .node_name
            .or_else(|| std::env::var(model::env::CSI_NODE_NAME).ok())
            .ok_or_else(|| io::Error::other("set CSI node_name or GAMJA_CSI_NODE_NAME"))?;
        let node_id = format!("{name}@{}", config::hex(writer));
        parse_node_id(&node_id).map_err(io::Error::other)?;
        Ok(Self {
            state: Arc::new(State {
                _ownership: lock,
                directory,
                kubelet,
                writer,
                credentials: config.credentials,
                devices: Mutex::new(BTreeMap::new()),
                kernel: Arc::new(kernel::HostKernel),
            }),
            gate: KeyedGate::default_bounded(),
            node_id,
        })
    }
}
