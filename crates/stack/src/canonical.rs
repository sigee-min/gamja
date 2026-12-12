//! Shared canonical JSON for stack wire bytes and content digests.
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::io;

pub(crate) fn normalized<T: Serialize>(value: &T) -> serde_json::Result<serde_json::Value> {
    let mut value = serde_json::to_value(value)?;
    value.sort_all_objects();
    Ok(value)
}

#[derive(Default)]
struct HashWriter(Sha256);

impl io::Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn digest<T: Serialize>(value: &T) -> serde_json::Result<[u8; 32]> {
    let mut writer = HashWriter::default();
    serde_json::to_writer(&mut writer, &normalized(value)?)?;
    Ok(writer.0.finalize().into())
}
