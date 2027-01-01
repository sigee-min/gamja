//! Bounded TCP workers and export policy. AUTH_SYS is for explicitly trusted peers.
mod compound;
mod config;
mod expiry_persist;
mod stable_write;
mod state_io;
mod worker;
pub use config::Config;
use worker::{send_pair, send_record};
mod operations;
mod reads;
mod replay;

use crate::{filesystem::FileSystem, replay_log::ReplayLog, state::State};
pub(super) use model::io::trace::{self as request_trace, Operation, Stage, Trace};
use parking_lot::{Condvar, Mutex};
use std::{
    collections::BTreeMap,
    io,
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const ACCEPT_BACKOFF: Duration = Duration::from_millis(10);

#[derive(Default)]
struct StopWaiter {
    stopped: Mutex<bool>,
    notify: Condvar,
}

impl StopWaiter {
    fn signal(&self) {
        let mut stopped = self.stopped.lock();
        *stopped = true;
        self.notify.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) {
        let mut stopped = self.stopped.lock();
        if *stopped {
            return;
        }
        let _ = self.notify.wait_for(&mut stopped, timeout);
    }
}

struct Shared {
    fs: Arc<dyn FileSystem>,
    config: Config,
    handle_secret: [u8; 32],
    grace_cleared: AtomicBool,
    fenced: AtomicBool,
    state: Mutex<State>,
    stop: AtomicBool,
    stop_waiter: StopWaiter,
    active: AtomicUsize,
    next_connection: AtomicU64,
    connections: Mutex<BTreeMap<u64, TcpStream>>,
    replays: replay::Cache,
    stable_writes: stable_write::Inodes,
    reader: Mutex<Option<reads::Lane>>,
    expiry_persister: expiry_persist::ExpiryPersister,
}
impl Shared {
    fn sync_state_flags(&self, state: &State) {
        if state.ensure_serving().is_err() {
            self.fenced.store(true, Ordering::Release);
        }
        if !state.grace() && !self.grace_cleared.load(Ordering::Relaxed) {
            self.grace_cleared.store(true, Ordering::Release);
        }
    }

    pub(super) fn enqueue_expiry_persist(
        &self,
        pending: Option<crate::state::PendingExpiryPersist>,
    ) {
        self.expiry_persister.enqueue(pending, self);
    }

    fn extra_record_credit(&self) -> Option<Option<contracts::admission::Credit>> {
        match &self.config.node_credits {
            Some(node) => node
                .reserve_available(
                    model::io::Class::Nfs,
                    1,
                    self.config.max_record_bytes + self.config.max_reply_bytes + 4,
                )
                .filter(|(count, _)| *count == 1)
                .map(|(_, credit)| Some(credit)),
            None => Some(None),
        }
    }
}
impl Drop for Shared {
    fn drop(&mut self) {
        for open in self.state.get_mut().opens.values() {
            let _ = self.fs.close(open.inode);
        }
    }
}

pub struct Server {
    listener: TcpListener,
    shared: Arc<Shared>,
}
pub struct RunningServer {
    address: SocketAddr,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<io::Result<()>>>,
}

impl Server {
    pub fn bind(
        address: impl ToSocketAddrs,
        filesystem: Arc<dyn FileSystem>,
        config: Config,
    ) -> io::Result<Self> {
        config.validate()?;
        match filesystem.getattr(filesystem.root()) {
            Ok(_) | Err(crate::wire::NfsError(crate::wire::PERM)) => {}
            Err(err) => return Err(io::Error::other(err)),
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let state = State::load_tables(
            config.tables.clone(),
            filesystem.export_id(),
            config.max_clients,
            config.max_states,
            config.lease,
        )
        .map_err(io::Error::other)?;
        let replays = replay::Cache::new(ReplayLog::new(config.max_replay_bytes));
        let handle_secret = state.secret;
        let grace_cleared = AtomicBool::new(!state.grace());
        Ok(Self {
            listener,
            shared: Arc::new(Shared {
                fs: filesystem,
                config,
                handle_secret,
                grace_cleared,
                fenced: AtomicBool::new(false),
                state: Mutex::new(state),
                stop: AtomicBool::new(false),
                stop_waiter: StopWaiter::default(),
                active: AtomicUsize::new(0),
                next_connection: AtomicU64::new(1),
                connections: Mutex::new(BTreeMap::new()),
                replays,
                stable_writes: stable_write::Inodes::default(),
                reader: Mutex::new(None),
                expiry_persister: expiry_persist::ExpiryPersister::default(),
            }),
        })
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }
    pub fn start(self) -> io::Result<RunningServer> {
        let address = self.local_addr()?;
        let shared = self.shared.clone();
        if let Some(rx) = shared.expiry_persister.init_channel() {
            let shared_worker = shared.clone();
            if let Ok(handle) = thread::Builder::new()
                .name("nfs-expiry-persist".into())
                .stack_size(512 * 1024)
                .spawn(move || expiry_persist::ExpiryPersister::run_worker(shared_worker, rx))
            {
                shared.expiry_persister.set_worker(handle);
            }
        }
        let thread = thread::Builder::new()
            .name("nfs-accept".into())
            .stack_size(512 * 1024)
            .spawn(move || self.serve())?;
        Ok(RunningServer {
            address,
            shared,
            thread: Some(thread),
        })
    }
    fn serve(self) -> io::Result<()> {
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let mut maintenance = Instant::now();
        while !self.shared.stop.load(Ordering::Acquire) {
            if maintenance.elapsed() >= Duration::from_secs(1) {
                let mut pending_expiry = None;
                if let Some(mut state) = self.shared.state.try_lock() {
                    self.shared.sync_state_flags(&state);
                    if state.ensure_serving().is_ok() {
                        if let Ok(pending) = state.reap_expired_in_memory(self.shared.fs.as_ref()) {
                            pending_expiry = pending;
                        }
                        self.shared.sync_state_flags(&state);
                    }
                }
                self.shared.enqueue_expiry_persist(pending_expiry);
                maintenance = Instant::now();
            }
            match self.listener.accept() {
                Ok((stream, peer)) => {
                    if !self.shared.config.allows_peer(peer.ip())
                        || self.shared.active.load(Ordering::Acquire)
                            >= self.shared.config.max_connections
                    {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                    // Accepted sockets inherit nonblocking mode on some platforms.
                    stream.set_nonblocking(false)?;
                    stream.set_read_timeout(Some(self.shared.config.connection_timeout))?;
                    stream.set_write_timeout(Some(self.shared.config.connection_timeout))?;
                    stream.set_nodelay(true)?;
                    let id = self.shared.next_connection.fetch_add(1, Ordering::Relaxed);
                    self.shared
                        .connections
                        .lock()
                        .insert(id, stream.try_clone()?);
                    self.shared.active.fetch_add(1, Ordering::AcqRel);
                    let shared = self.shared.clone();
                    match thread::Builder::new()
                        .name("nfs-client".into())
                        .stack_size(512 * 1024)
                        .spawn(move || {
                            let _ = model::io::with_class(model::io::Class::Nfs, || {
                                worker::connection(stream, peer, &shared)
                            });
                            shared.connections.lock().remove(&id);
                            shared.active.fetch_sub(1, Ordering::AcqRel);
                        }) {
                        Ok(worker) => workers.push(worker),
                        Err(error) => {
                            self.shared.active.fetch_sub(1, Ordering::AcqRel);
                            self.shared.connections.lock().remove(&id);
                            return Err(error);
                        }
                    }
                    workers.retain(|worker| !worker.is_finished());
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    self.shared.stop_waiter.wait_timeout(ACCEPT_BACKOFF);
                }
                Err(error) => return Err(error),
            }
        }
        for worker in workers {
            let _ = worker.join();
        }
        Ok(())
    }
}
impl RunningServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop();
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| io::Error::other("NFS accept worker panicked"))?
        } else {
            Ok(())
        }
    }
    fn stop(&self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.stop_waiter.signal();
        let connections = self.shared.connections.lock();
        for stream in connections.values() {
            let _ = stream.shutdown(Shutdown::Both);
        }
        drop(connections);
        self.shared.expiry_persister.stop();
    }
}
impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
