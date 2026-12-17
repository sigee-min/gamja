//! CSI management of kernel-owned devices. The helper exits after handing off sockets.
use crate::{config::Credentials, kernel_map, protocol::PublishGrant};
use contracts::block::VolumeId;
use model::ExponentialBackoff;
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};

const HELPER: &str = "/usr/local/bin/gamja-kernel-attach";
const MAX_IO_BYTES: u32 = 128 * 1024;

pub(super) struct Device {
    path: PathBuf,
    rdev: u64,
}

pub(super) struct RebindGrants<'a> {
    pub previous: &'a PublishGrant,
    pub next: &'a PublishGrant,
    pub lane: Option<usize>,
}

pub(super) trait KernelBackend: Send + Sync {
    fn open(
        &self,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        credentials: &Credentials,
    ) -> io::Result<Device>;

    fn adopt(
        &self,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        rdev: u64,
    ) -> io::Result<Option<Device>>;

    fn detach(
        &self,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
    ) -> io::Result<()>;

    fn queue(
        &self,
        action: &str,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        lane: Option<usize>,
    ) -> io::Result<()>;

    fn rebind(
        &self,
        root: &Path,
        volume: VolumeId,
        writer: [u8; 16],
        credentials: &Credentials,
        grants: RebindGrants<'_>,
    ) -> io::Result<()>;
}

pub(super) struct HostKernel;

impl KernelBackend for HostKernel {
    fn open(
        &self,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        credentials: &Credentials,
    ) -> io::Result<Device> {
        Device::open(root, volume, grant, writer, credentials)
    }

    fn adopt(
        &self,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        rdev: u64,
    ) -> io::Result<Option<Device>> {
        Device::adopt(root, volume, grant, writer, rdev)
    }

    fn detach(
        &self,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
    ) -> io::Result<()> {
        detach(root, volume, grant, writer)
    }

    fn queue(
        &self,
        action: &str,
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        lane: Option<usize>,
    ) -> io::Result<()> {
        queue(action, root, volume, grant, writer, lane)
    }

    fn rebind(
        &self,
        root: &Path,
        volume: VolumeId,
        writer: [u8; 16],
        credentials: &Credentials,
        grants: RebindGrants<'_>,
    ) -> io::Result<()> {
        rebind(
            root,
            volume,
            grants.previous,
            grants.next,
            writer,
            credentials,
            grants.lane,
        )
    }
}

pub(super) fn configure() -> io::Result<()> {
    let control = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/gamja-block-control")?;
    if control.metadata()?.file_type().is_char_device() && fs::metadata(HELPER)?.is_file() {
        Ok(())
    } else {
        Err(io::Error::other(
            "invalid Gamja kernel control or connection helper",
        ))
    }
}

static EPHEMERAL_SEQ: AtomicU64 = AtomicU64::new(0);

struct EphemeralFile {
    path: PathBuf,
}

impl EphemeralFile {
    fn create(root: &Path, prefix: &str, bytes: &[u8]) -> io::Result<Self> {
        const MAX_ATTEMPTS: usize = 64;
        for attempt in 0..MAX_ATTEMPTS {
            let seq = EPHEMERAL_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = root.join(format!(".{prefix}-{}-{seq}.tmp", std::process::id()));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            match opts.open(&path) {
                Ok(mut file) => {
                    let guard = Self { path };
                    file.write_all(bytes)?;
                    file.flush()?;
                    return Ok(guard);
                }
                Err(error)
                    if error.kind() == io::ErrorKind::AlreadyExists
                        && attempt + 1 < MAX_ATTEMPTS =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted ephemeral file attempts",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn map_file(
    root: &Path,
    volume: VolumeId,
    grant: &PublishGrant,
    writer: [u8; 16],
) -> io::Result<EphemeralFile> {
    let encoded =
        kernel_map::encode(grant, volume, writer, MAX_IO_BYTES).map_err(io::Error::other)?;
    EphemeralFile::create(root, "gamja-map", &encoded)
}

fn token_file(root: &Path) -> io::Result<EphemeralFile> {
    EphemeralFile::create(root, "gamja-tok", b"spiffe-mtls")
}

fn helper_error(operation: &str, output: &Output) -> io::Error {
    io::Error::other(format!(
        "kernel Block {operation} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

const DEVICE_READY_BACKOFF: ExponentialBackoff = ExponentialBackoff::from_millis(2, 20);

fn sleep_device_ready(delay: Duration) {
    // Runs inside `KeyedGate::run`'s `spawn_blocking` pool; wrap in `block_in_place`
    // if ever invoked on a multi-thread Tokio worker so async tasks never stall.
    let do_sleep = || {
        // Blocking device-ready poll backoff inside spawn_blocking/block_in_place.
        #[allow(clippy::disallowed_methods)]
        std::thread::sleep(delay);
    };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(do_sleep);
        }
        _ => do_sleep(),
    }
}

fn wait_for_device_ready_with<F>(deadline: Instant, mut probe: F) -> io::Result<()>
where
    F: FnMut() -> io::Result<bool>,
{
    let mut backoff = DEVICE_READY_BACKOFF;
    loop {
        match probe() {
            Ok(true) => return Ok(()),
            Ok(false) => {
                return Err(io::Error::other("kernel Block path is not a block device"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(error);
                }
                sleep_device_ready(backoff.next_delay().min(remaining));
            }
            Err(error) => return Err(error),
        }
    }
}

fn device_path_from_output(operation: &str, output: Output) -> io::Result<PathBuf> {
    if !output.status.success() {
        return Err(helper_error(operation, &output));
    }
    let minor = std::str::from_utf8(&output.stdout)
        .ok()
        .and_then(|text| text.trim().parse::<u32>().ok())
        .filter(|minor| *minor < super::MAX_VOLUMES as u32)
        .ok_or_else(|| io::Error::other("invalid kernel Block minor"))?;
    Ok(PathBuf::from(format!("/dev/gamja{minor}")))
}

impl Device {
    #[cfg(test)]
    pub(super) fn for_test(path: PathBuf, rdev: u64) -> Self {
        Self { path, rdev }
    }

    pub(super) fn open(
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        credentials: &Credentials,
    ) -> io::Result<Self> {
        let map = map_file(root, volume, grant, writer)?;
        let token_guard = token_file(root)?;
        let output = Command::new(HELPER)
            .arg("open")
            .arg(map.path())
            .args([
                token_guard.path(),
                &credentials.ca,
                &credentials.certificate,
                &credentials.key,
            ])
            .output()?;
        let path = device_path_from_output("open", output)?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut rdev = 0;
        wait_for_device_ready_with(deadline, || {
            let metadata = fs::metadata(&path)?;
            if metadata.file_type().is_block_device() {
                rdev = metadata.rdev();
                Ok(true)
            } else {
                Ok(false)
            }
        })?;
        Ok(Self { path, rdev })
    }

    pub(super) fn adopt(
        root: &Path,
        volume: VolumeId,
        grant: &PublishGrant,
        writer: [u8; 16],
        rdev: u64,
    ) -> io::Result<Option<Self>> {
        let map = map_file(root, volume, grant, writer)?;
        let output = Command::new(HELPER).arg("find").arg(map.path()).output()?;
        if output.status.code() == Some(3) {
            return Ok(None);
        }
        let path = device_path_from_output("find", output)?;
        let metadata = fs::metadata(&path)?;
        if !metadata.file_type().is_block_device() || metadata.rdev() != rdev {
            return Err(io::Error::other(
                "kernel Block grant does not own the staged block device",
            ));
        }
        Ok(Some(Self { path, rdev }))
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }

    pub(super) fn rdev(&self) -> u64 {
        self.rdev
    }
}

pub(super) fn detach(
    root: &Path,
    volume: VolumeId,
    grant: &PublishGrant,
    writer: [u8; 16],
) -> io::Result<()> {
    let map = map_file(root, volume, grant, writer)?;
    let output = Command::new(HELPER)
        .arg("detach-grant")
        .arg(map.path())
        .output()?;
    if output.status.success() || output.status.code() == Some(3) {
        Ok(())
    } else {
        Err(helper_error("detach", &output))
    }
}

pub(super) fn queue(
    action: &str,
    root: &Path,
    volume: VolumeId,
    grant: &PublishGrant,
    writer: [u8; 16],
    lane: Option<usize>,
) -> io::Result<()> {
    let map = map_file(root, volume, grant, writer)?;
    let mut command = Command::new(HELPER);
    if let Some(lane) = lane {
        command
            .arg(format!("{action}-lane"))
            .arg(map.path())
            .arg(lane.to_string());
    } else {
        command.arg(action).arg(map.path());
    }
    let output = command.output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(helper_error(action, &output))
    }
}

pub(super) fn rebind(
    root: &Path,
    volume: VolumeId,
    previous: &PublishGrant,
    next: &PublishGrant,
    writer: [u8; 16],
    credentials: &Credentials,
    lane: Option<usize>,
) -> io::Result<()> {
    let previous = map_file(root, volume, previous, writer)?;
    let next = map_file(root, volume, next, writer)?;
    let token_guard = token_file(root)?;
    let mut command = Command::new(HELPER);
    command
        .arg(if lane.is_some() {
            "rebind-lane"
        } else {
            "rebind"
        })
        .arg(previous.path())
        .arg(next.path())
        .args([
            token_guard.path(),
            &credentials.ca,
            &credentials.certificate,
            &credentials.key,
        ]);
    if let Some(lane) = lane {
        command.arg(lane.to_string());
    }
    let output = command.output()?;
    if output.status.success() {
        Ok(())
    } else {
        Err(helper_error("rebind", &output))
    }
}
