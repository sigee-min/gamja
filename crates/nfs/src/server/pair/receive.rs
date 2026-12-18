//! A second record is consumed only after a nonblocking peek sees its complete frame.
use super::super::Config;
use std::{
    io::{self, Read},
    net::TcpStream,
};

pub(in crate::server) trait Mode {
    fn nonblocking(&self, enabled: bool) -> io::Result<()>;
}
impl Mode for TcpStream {
    fn nonblocking(&self, enabled: bool) -> io::Result<()> {
        self.set_nonblocking(enabled)
    }
}
pub(in crate::server) fn nonblocking<T>(
    socket: &impl Mode,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    socket.nonblocking(true)?;
    let result = operation();
    socket.nonblocking(false)?;
    result
}

pub(in crate::server) fn available(
    stream: &mut TcpStream,
    first_capacity: usize,
    config: &Config,
) -> io::Result<Option<Vec<u8>>> {
    let single_limit = config
        .max_record_bytes
        .min(config.max_io_bytes as usize + 1024);
    // Two independent buffers retain the same total capacity bound without reallocating the first.
    let limit = 2 * single_limit;
    if first_capacity > limit {
        return Ok(None);
    }
    let received = nonblocking(stream, || {
        let mut marker = [0u8; 4];
        // Partial markers, fragments and socket errors leave the first request on its old path.
        if stream.peek(&mut marker).ok() != Some(marker.len()) {
            return Ok(None);
        }
        let marker = u32::from_be_bytes(marker);
        let length = (marker & 0x7fff_ffff) as usize;
        let wire_len = 4 + length;
        let Some(total) = first_capacity.checked_add(wire_len) else {
            return Ok(None);
        };
        if marker >> 31 == 0 || length > single_limit || total > limit {
            return Ok(None);
        }
        let mut second = Vec::new();
        if second.try_reserve_exact(wire_len).is_err() || second.capacity() > limit - first_capacity
        {
            return Ok(None);
        }
        second.resize(wire_len, 0);
        let available = stream.peek(&mut second).ok() == Some(wire_len);
        if available {
            Ok(Some(second))
        } else {
            Ok(None)
        }
    })?;
    let Some(mut second) = received else {
        return Ok(None);
    };
    // Only this connection worker reads the socket. The complete range was already present.
    stream.read_exact(&mut second)?;
    Ok(Some(second))
}
