use super::*;
use contracts::{
    frames::FrameSink,
    shard::{ReadBody, ReadReply},
    table::{DeleteItemReq, ReturnValues},
};
use std::io::Write;

fn readers(stage: &Stage) -> String {
    format!("read-{}", stage.nonce)
}

// Range-only services resolve the key again when the producer starts. Pin
// the exact generation transactionally before handing a body to that producer.
// Abandoned opens expire after the HTTP deadline, including on gateway crash.
struct Pinned {
    body: Box<dyn ReadBody>,
    tables: RegistryTables,
    release: DeleteItemReq,
}

impl Pinned {
    fn finish(
        tables: RegistryTables,
        release: DeleteItemReq,
        result: model::Result<()>,
    ) -> model::Result<()> {
        // Called only by a blocking producer. Never issue a Drop RPC.
        let _ = tables.client.tables().delete_item(&release);
        result
    }
}
impl ReadBody for Pinned {
    fn copy(self: Box<Self>, offset: u64, length: u64, out: &mut dyn Write) -> model::Result<()> {
        Self::finish(
            self.tables,
            self.release,
            self.body.copy(offset, length, out),
        )
    }
    fn supports_frames(&self) -> bool {
        self.body.supports_frames()
    }
    fn frames(
        self: Box<Self>,
        offset: u64,
        length: u64,
        out: &mut dyn FrameSink,
    ) -> model::Result<()> {
        Self::finish(
            self.tables,
            self.release,
            self.body.frames(offset, length, out),
        )
    }
}
impl Resolved {
    pub(crate) fn open(&self, state: &State) -> Result<ReadReply> {
        if !self.binding.stage.segmented() && state.objects.shard().is_some() {
            return Ok(contracts::shard::read(
                &state.objects,
                contracts::shard::ReadRequest {
                    dataset: state.config.dataset,
                    key: &self.object.key,
                    expected_version: Some(self.object.version),
                },
            )?);
        }
        if !self.binding.stage.segmented()
            && let Some(read) = state
                .objects
                .open_read(state.config.dataset, &self.object.key)
        {
            let read = read?;
            if read.object.version != self.object.version
                || read.object.key != self.object.key
                || read.object.dataset_id != state.config.dataset
                || read.object.size != self.object.size
            {
                return Err(Error::missing_blob());
            }
            return Ok(read);
        }
        let stage = &self.binding.stage;
        let table_id = state.tables.uploads()?;
        let expires = now()
            .saturating_add(state.config.request_timeout.as_secs())
            .saturating_add(2);
        let key = format!("{}/{expires:020}/{}", readers(stage), wire::id()?);
        let mut item = upload_item(&key, &self.rev.0)?;
        item.insert("ttl_secs".into(), AttributeValue::N(expires.to_string()));
        state.tables.transact_upload(vec![
            Action::ConditionCheck {
                table_id,
                key: upload_key(&stage.address()),
                condition: rev_cond(self.rev),
            },
            Action::Put {
                table_id,
                item,
                condition: Some(absent_cond()),
            },
        ])?;
        let mut read = contracts::shard::range_reply(&state.objects, self.object.clone());
        if stage.segmented() {
            read.body = Box::new(segments::Segments::new(state, stage, self.object.clone()));
        }
        read.body = Box::new(Pinned {
            body: read.body,
            tables: state.tables.clone(),
            release: DeleteItemReq {
                table_id,
                key: upload_key(&key),
                condition: None,
                return_values: ReturnValues::None,
            },
        });
        Ok(read)
    }
}

// No new pin can commit after the binding has been detached.
pub(super) fn active(state: &State, stage: &Stage) -> Result<bool> {
    let page = state.tables.client.tables().query(&QueryReq {
        table_id: state.tables.uploads()?,
        index_name: None,
        key_condition: KeyCondition {
            expression: "record_kind = :k AND item_key > :a".into(),
            expr_attr_names: BTreeMap::new(),
            expr_attr_values: BTreeMap::from([
                (":k".into(), AttributeValue::S(readers(stage))),
                (":a".into(), AttributeValue::S(format!("{:020}/", now()))),
            ]),
        },
        filter: None,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
        consistent_read: true,
        scan_index_forward: true,
        limit: 1,
        exclusive_start_key: None,
    })?;
    Ok(!page.items.is_empty())
}
