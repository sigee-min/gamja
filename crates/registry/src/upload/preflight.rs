use super::*;

fn range_error(bytes: u64) -> Error {
    let mut error = Error::new(
        416,
        "BLOB_UPLOAD_INVALID",
        "upload range does not match current offset",
    );
    error.range = Some(format!("0-{}", bytes.saturating_sub(1)));
    error
}

pub(super) const MAX_PARTS: u32 = 4096;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Admission {
    Append(u64),
    FinishOnly,
}

impl Upload {
    /// Run before receiving and again with the actual length under the upload lock.
    pub(crate) fn admit(
        &self,
        digest: Option<&str>,
        range: Option<&str>,
        length: Option<u64>,
        request_limit: u64,
        blob_limit: u64,
    ) -> Result<Admission> {
        if let Some(digest) = digest
            && matches!(self.close(digest)?, Close::Resume | Close::Replay)
        {
            return if length.unwrap_or_default() == 0 {
                Ok(Admission::FinishOnly)
            } else {
                Err(Error::unknown())
            };
        }
        self.validate_append(range, length, blob_limit)?;
        let limit = if self.parts >= MAX_PARTS {
            0
        } else {
            request_limit.min(blob_limit.saturating_sub(self.bytes))
        };
        if length.is_some_and(|len| len > limit) {
            return Err(size_error());
        }
        Ok(Admission::Append(limit))
    }

    pub(super) fn validate_append(
        &self,
        range: Option<&str>,
        length: Option<u64>,
        max_blob_bytes: u64,
    ) -> Result<()> {
        self.phase.append(false)?;
        validate(self.bytes, self.parts, range, length, max_blob_bytes)
    }
}

fn size_error() -> Error {
    Error::new(
        413,
        "SIZE_INVALID",
        "upload exceeds configured blob/part limit",
    )
}

pub(crate) fn validate_start(
    range: Option<&str>,
    length: Option<u64>,
    max_blob_bytes: u64,
) -> Result<()> {
    validate(0, 0, range, length, max_blob_bytes)
}
fn validate(
    offset: u64,
    parts: u32,
    range: Option<&str>,
    length: Option<u64>,
    max_blob_bytes: u64,
) -> Result<()> {
    let range_length = if let Some(range) = range {
        let (start, end) = range.split_once('-').ok_or_else(|| range_error(offset))?;
        let start = start.parse::<u64>().map_err(|_| range_error(offset))?;
        let end = end.parse::<u64>().map_err(|_| range_error(offset))?;
        let bytes = end
            .checked_sub(start)
            .and_then(|bytes| bytes.checked_add(1))
            .ok_or_else(|| range_error(offset))?;
        if start != offset || length.is_some_and(|length| length != bytes) {
            return Err(range_error(offset));
        }
        Some(bytes)
    } else {
        None
    };
    if let Some(bytes) = length.or(range_length)
        && bytes > 0
        && (parts >= MAX_PARTS
            || offset
                .checked_add(bytes)
                .is_none_or(|size| size > max_blob_bytes))
    {
        return Err(size_error());
    }
    Ok(())
}
