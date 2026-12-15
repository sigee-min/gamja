//! Binary wire helpers for `PollCdcResp`, `TableStreamRecord`, and `StreamGeneration`.

use super::{Reader, Writer};
use crate::table::{
    dto::{CdcEventKind, MAX_CDC_POLL_LIMIT, PollCdcResp, TableStreamRecord},
    partition::PartitionId,
    schema::{MAX_STREAM_GENERATIONS, StreamGeneration, StreamViewType, TableId},
};
use model::{Error, Result};

const fn cdc_event_kind_tag(kind: CdcEventKind) -> u8 {
    match kind {
        CdcEventKind::Insert => 0,
        CdcEventKind::Modify => 1,
        CdcEventKind::Remove => 2,
    }
}

fn cdc_event_kind_from_tag(tag: u8) -> Result<CdcEventKind> {
    match tag {
        0 => Ok(CdcEventKind::Insert),
        1 => Ok(CdcEventKind::Modify),
        2 => Ok(CdcEventKind::Remove),
        _ => Err(Error::corruption("unknown CDC event kind tag")),
    }
}

/// Returns the exact encoded wire length of one `TableStreamRecord` in `PollCdcResp`.
pub fn encoded_cdc_record_wire_bytes(rec: &TableStreamRecord) -> Result<usize> {
    let mut buf = Vec::new();
    let mut w = Writer {
        buf: &mut buf,
        max_item_bytes: crate::table::item::MAX_PLATFORM_ITEM_BYTES,
    };
    w.write_cdc_record(rec)?;
    Ok(buf.len())
}

impl Writer<'_> {
    pub(crate) fn write_cdc_record(&mut self, rec: &TableStreamRecord) -> Result<()> {
        self.u64(rec.table_id.0);
        self.u64(rec.partition_id.0);
        self.u64(rec.sequence);
        self.u64(rec.timestamp_ms);
        self.u8(cdc_event_kind_tag(rec.kind));
        self.write_key(&rec.key)?;
        self.opt(rec.old_image.as_ref(), Self::write_item)?;
        self.opt(rec.new_image.as_ref(), Self::write_item)
    }

    pub(crate) fn write_poll_cdc_body(&mut self, r: &PollCdcResp) -> Result<()> {
        self.vec(&r.records, Self::write_cdc_record)?;
        self.u64(r.high_watermark);
        self.vec(&r.stream_generations, |w, g| {
            g.validate()?;
            w.u64(g.label_ms);
            w.u8(g.view_type.to_tag());
            w.bool(g.enabled);
            w.u64(g.activation_seq);
            w.opt(g.closure_seq.as_ref(), |w, seq| {
                w.u64(*seq);
                Ok(())
            })
        })?;
        Ok(())
    }
}

impl Reader<'_> {
    fn read_cdc_record(&mut self) -> Result<TableStreamRecord> {
        Ok(TableStreamRecord {
            table_id: TableId(self.u64()?),
            partition_id: PartitionId(self.u64()?),
            sequence: self.u64()?,
            timestamp_ms: self.u64()?,
            kind: cdc_event_kind_from_tag(self.u8()?)?,
            key: self.read_key()?,
            old_image: self.opt(Self::read_item)?,
            new_image: self.opt(Self::read_item)?,
        })
    }

    pub(crate) fn read_poll_cdc_body(&mut self) -> Result<PollCdcResp> {
        let records = self.vec(MAX_CDC_POLL_LIMIT, Self::read_cdc_record)?;
        let high_watermark = self.u64()?;
        let stream_generations = self.vec(MAX_STREAM_GENERATIONS, |r| {
            let g = StreamGeneration {
                label_ms: r.u64()?,
                view_type: StreamViewType::from_tag(r.u8()?)?,
                enabled: r.bool()?,
                activation_seq: r.u64()?,
                closure_seq: r.opt(Self::u64)?,
            };
            g.validate()?;
            Ok(g)
        })?;
        Ok(PollCdcResp {
            records,
            high_watermark,
            stream_generations,
        })
    }
}
