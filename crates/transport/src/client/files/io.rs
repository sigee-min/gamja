use super::{
    FilesClient,
    stream::{WriteGroupPayloadReader, read_files_stream},
};
use crate::wire::files as files_wire;
use contracts::files::{
    EntryCondition, FileAttributes, FileProperty, FilesError, FilesReadIoPort, FilesResult,
    FilesWriteIoPort, WriteGroupError, WriteOp, WriteSlice,
};
use std::io::{Cursor, Read, Write};

impl FilesClient {
    fn upload_write_bytes(
        &self,
        header: &files_wire::WriteHeader,
        input: &[u8],
    ) -> FilesResult<usize> {
        let prefix = files_wire::write_upload_prefix(files_wire::CMD_WRITE, header)
            .map_err(FilesError::from)?;
        let conn = self.connection()?;
        let (response, _, _) = conn
            .upload_bytes(files_wire::PATH_WRITE, prefix, input)
            .map_err(FilesError::from)?;
        let written: u64 = conn
            .decode(response, |d| d.json_response::<FilesResult<u64>>())
            .map_err(FilesError::from)??;
        Ok(written as usize)
    }
}

impl FilesReadIoPort for FilesClient {
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        let mut cursor = Cursor::new(output);
        let copied = self.read_stream(
            inode,
            None,
            offset,
            cursor.get_ref().len() as u64,
            &mut cursor,
        )?;
        Ok(copied as usize)
    }

    fn read_version(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        let mut cursor = Cursor::new(output);
        let copied = self.read_stream(
            inode,
            Some((generation, change)),
            offset,
            cursor.get_ref().len() as u64,
            &mut cursor,
        )?;
        Ok(copied as usize)
    }

    fn read_stream(
        &self,
        inode: u64,
        version: Option<(u64, u64)>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> FilesResult<u64> {
        let conn = self.connection()?;
        read_files_stream(&conn, inode, version, offset, length, output)
    }
}

impl FilesWriteIoPort for FilesClient {
    fn commit(&self, inode: u64, offset: u64, count: u32) -> FilesResult<()> {
        self.call_json(files_wire::CMD_COMMIT, &(inode, offset, count))
    }

    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        if input.len() > files_wire::MAX_SINGLE_WRITE_BYTES {
            return Err(FilesError::resource("files write exceeds single RPC limit"));
        }
        self.upload_write_bytes(
            &files_wire::WriteHeader::Write {
                inode,
                offset,
                length: input.len(),
            },
            input,
        )
    }

    fn write_checked(
        &self,
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        if input.len() > files_wire::MAX_SINGLE_WRITE_BYTES {
            return Err(FilesError::resource(
                "files write_checked exceeds single RPC limit",
            ));
        }
        self.upload_write_bytes(
            &files_wire::WriteHeader::WriteChecked {
                inode,
                generation,
                change,
                offset,
                length: input.len(),
            },
            input,
        )
    }

    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        condition: EntryCondition,
        application_metadata: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        files_wire::validate_replace_header(application_metadata, properties)
            .map_err(FilesError::from)?;
        let prefix = files_wire::write_upload_prefix(
            files_wire::CMD_WRITE,
            &files_wire::WriteHeader::ReplaceFile {
                parent,
                name: name.to_owned(),
                condition,
                application_metadata: application_metadata.to_vec(),
                properties: properties.map(|p| p.to_vec()),
            },
        )
        .map_err(FilesError::from)?;
        let conn = self.connection()?;
        let (response, _, _) = conn
            .upload(files_wire::PATH_WRITE, prefix, input)
            .map_err(FilesError::from)?;
        conn.decode(response, |d| {
            d.json_response::<FilesResult<FileAttributes>>()
        })
        .map_err(FilesError::from)?
    }

    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        WriteSlice::with_ops(ops, |slices| self.write_group_slices(slices))
    }

    fn write_group_slices(
        &self,
        ops: &[WriteSlice<'_>],
    ) -> std::result::Result<Vec<usize>, WriteGroupError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        WriteSlice::check_len(ops.len())?;
        let mut headers = Vec::with_capacity(ops.len());
        let mut total_payload = 0usize;
        for op in ops {
            total_payload = total_payload.checked_add(op.data.len()).ok_or_else(|| {
                WriteGroupError::Failed {
                    error: FilesError::invalid("write_group payload overflow"),
                }
            })?;
            headers.push(files_wire::WriteGroupItemHeader {
                inode: op.inode,
                offset: op.offset,
                length: op.data.len(),
                precondition: op.precondition.cloned(),
            });
        }
        let conn = self
            .connection()
            .map_err(|error| WriteGroupError::Failed { error })?;
        if total_payload > files_wire::MAX_WRITE_GROUP_BYTES
            || total_payload as u64 > conn.max_stream_bytes()
        {
            return Err(WriteGroupError::Failed {
                error: FilesError::resource("write_group exceeds client byte bound"),
            });
        }
        let prefix = files_wire::write_upload_prefix(files_wire::CMD_WRITE_GROUP, &headers)
            .map_err(|e| WriteGroupError::Failed {
                error: FilesError::from(e),
            })?;
        let total_len =
            prefix
                .len()
                .checked_add(total_payload)
                .ok_or_else(|| WriteGroupError::Failed {
                    error: FilesError::invalid("write_group content-length overflow"),
                })?;
        let mut body = Cursor::new(prefix).chain(WriteGroupPayloadReader {
            ops,
            index: 0,
            offset: 0,
        });
        let response = conn
            .post_reader(files_wire::PATH_WRITE, &mut body, Some(total_len))
            .map_err(|e| WriteGroupError::Failed {
                error: FilesError::from(e),
            })?;
        conn.decode(response, |d| {
            d.json_response::<std::result::Result<Vec<usize>, WriteGroupError>>()
        })
        .map_err(|e| WriteGroupError::Failed {
            error: FilesError::from(e),
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientConfig;
    use contracts::files::MAX_WRITE_GROUP_OPS;

    #[test]
    fn write_group_empty_and_oversize_reject_before_io() {
        let client = FilesClient::with_config(
            ClientConfig::new("127.0.0.1:1".parse().unwrap(), "t".repeat(32)),
            None,
        )
        .unwrap();
        let ops: Vec<WriteOp> = (0..=MAX_WRITE_GROUP_OPS)
            .map(|i| WriteOp {
                inode: 1,
                offset: i as u64 * 19,
                data: vec![i as u8; 4],
                precondition: None,
            })
            .collect();
        let slices: Vec<_> = ops
            .iter()
            .map(|op| WriteSlice {
                inode: op.inode,
                offset: op.offset,
                data: &op.data,
                precondition: op.precondition.as_ref(),
            })
            .collect();
        assert!(client.write_group(&[]).unwrap().is_empty());
        assert!(client.write_group_slices(&[]).unwrap().is_empty());
        assert!(matches!(
            client.write_group(&ops).unwrap_err(),
            WriteGroupError::Failed {
                error: FilesError::Invalid { .. }
            }
        ));
        assert!(matches!(
            client.write_group_slices(&slices).unwrap_err(),
            WriteGroupError::Failed {
                error: FilesError::Invalid { .. }
            }
        ));
    }
}
