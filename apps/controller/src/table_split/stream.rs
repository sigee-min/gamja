use super::*;

pub(super) fn stream_range_snapshot(
    source_client: &TableClient,
    target: &TableClient,
    table_id: contracts::table::TableId,
    op_id: u64,
    start_pk: &[u8],
    end_pk: Option<&[u8]>,
    check: impl Fn() -> std::result::Result<(), ProposeError>,
) -> std::result::Result<(), ProposeError> {
    let mut after_key: Option<Vec<u8>> = None;
    loop {
        check()?;
        let (page, next) = source_client.export_range_snapshot_page(
            table_id,
            start_pk,
            end_pk,
            after_key.as_deref(),
            SPLIT_PAGE_BYTES,
        )?;
        check()?;
        target.import_range_snapshot(&page, op_id)?;
        match next {
            Some(cursor) => after_key = Some(cursor),
            None => return Ok(()),
        }
    }
}
