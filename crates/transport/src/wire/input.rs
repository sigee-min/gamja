use std::io::{self, Read};

/// Enforces a byte budget without turning an oversized streaming body into a valid EOF.
pub(crate) struct BoundedInput<'a> {
    input: &'a mut dyn Read,
    pub remaining: u64,
    pub exceeded: bool,
    pub hash: Option<&'a mut blake3::Hasher>,
}

impl<'a> BoundedInput<'a> {
    pub fn new(input: &'a mut dyn Read, limit: u64) -> Self {
        Self {
            input,
            remaining: limit,
            exceeded: false,
            hash: None,
        }
    }
}

impl Read for BoundedInput<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            if self.input.read(&mut [0])? != 0 {
                self.exceeded = true;
                return Err(io::Error::new(
                    io::ErrorKind::FileTooLarge,
                    "RPC stream limit exceeded",
                ));
            }
            return Ok(0);
        }
        let maximum = buffer
            .len()
            .min(self.remaining.min(usize::MAX as u64) as usize);
        let count = self.input.read(&mut buffer[..maximum])?;
        self.remaining -= count as u64;
        if let Some(hash) = self.hash.as_deref_mut() {
            hash.update(&buffer[..count]);
        }
        Ok(count)
    }
}
