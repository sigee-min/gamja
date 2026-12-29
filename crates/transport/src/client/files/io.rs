use super::{FilesClient, stream::read_files_stream};
use crate::wire::files as files_wire;
use contracts::files::{
    EntryCondition, FileAttributes, FileProperty, FilesError, FilesReadIoPort, FilesResult,
    FilesWriteIoPort,
};
use std::io::{Cursor, Read, Write};

impl FilesClient {
    fn upload_write_bytes(
        &self,
        header: &files_wire::WriteHeader,
        input: &[u8],
    ) -> FilesResult<usize> {
        let prefix = files_wire::write_upload_prefix(header).map_err(FilesError::from)?;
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
        let prefix = files_wire::write_upload_prefix(&files_wire::WriteHeader::ReplaceFile {
            parent,
            name: name.to_owned(),
            condition,
            application_metadata: application_metadata.to_vec(),
            properties: properties.map(|p| p.to_vec()),
        })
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
}
