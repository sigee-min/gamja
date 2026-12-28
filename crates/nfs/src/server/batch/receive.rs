//! Preview leaves incompatible records in the socket; leases follow owned allocations.
use super::super::Shared;
use std::{
    io::{self, Read},
    net::TcpStream,
};

pub(super) const RECORD_OVERHEAD: usize = 1024;

pub(in crate::server) fn nonblocking<T>(
    socket: &TcpStream,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    socket.set_nonblocking(true)?;
    let result = operation();
    socket.set_nonblocking(false)?;
    result
}

pub(super) struct Frame {
    pub bytes: Vec<u8>,
    pub _lease: Box<dyn Send>,
    pub credit: Option<contracts::admission::Credit>,
}
impl Frame {
    pub fn body(&self) -> &[u8] {
        &self.bytes[4..]
    }
}
pub(super) trait Input {
    fn has_write(&self, _: usize) -> io::Result<bool> {
        Ok(true)
    }
    fn preview(&mut self, inode: u64, shared: &Shared) -> io::Result<Option<Frame>>;
    fn consume(&mut self, frame: &mut Frame) -> io::Result<()>;
}
pub(super) struct Socket<'a>(pub &'a mut TcpStream);

impl Input for Socket<'_> {
    fn has_write(&self, minimum: usize) -> io::Result<bool> {
        nonblocking(self.0, || {
            let mut marker = [0; 4];
            if self.0.peek(&mut marker).ok() != Some(marker.len()) {
                return Ok(false);
            }
            let marker = u32::from_be_bytes(marker);
            Ok(marker >> 31 == 1 && (marker & 0x7fff_ffff) as usize >= minimum)
        })
    }
    fn preview(&mut self, inode: u64, shared: &Shared) -> io::Result<Option<Frame>> {
        let stream = &*self.0;
        nonblocking(stream, || {
            let mut marker = [0u8; 4];
            if stream.peek(&mut marker).ok() != Some(marker.len()) {
                return Ok(None);
            }
            let marker = u32::from_be_bytes(marker);
            let length = (marker & 0x7fff_ffff) as usize;
            let limit = shared
                .config
                .max_record_bytes
                .min(shared.config.max_io_bytes as usize + 1024);
            if marker >> 31 == 0 || length > limit {
                return Ok(None);
            }
            let wire = length + 4;
            // A short peek would copy bytes that this attempt cannot consume.
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if rustix::io::ioctl_fionread(stream).is_ok_and(|ready| ready < wire as u64) {
                return Ok(None);
            }
            let Some(credit) = shared.extra_record_credits(1) else {
                return Ok(None);
            };
            let Some(Ok(lease)) = shared
                .fs
                .reserve_write_buffer(inode, wire + RECORD_OVERHEAD)
            else {
                return Ok(None);
            };
            let mut bytes = Vec::new();
            if bytes.try_reserve_exact(wire).is_err() || bytes.capacity() > wire {
                return Ok(None);
            }
            bytes.resize(wire, 0);
            if stream.peek(&mut bytes).ok() != Some(wire) {
                return Ok(None);
            }
            Ok(Some(Frame {
                bytes,
                _lease: lease,
                credit,
            }))
        })
    }
    fn consume(&mut self, frame: &mut Frame) -> io::Result<()> {
        self.0.read_exact(&mut frame.bytes)
    }
}
