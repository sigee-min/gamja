#![forbid(unsafe_code)]

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::not_found,
};
use crate::{FunctionResult, ports::Page, record::EventInvokeConfigRecord};

impl PlatformFunctionMetadataStore {
    pub(crate) async fn put_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let meta = (record.qualifier.clone(), record.revision_id.clone());
        self.put_child_cas(
            self.event_invoke_configs.clone(),
            key,
            meta,
            record,
            Some(None),
            |table, old| {
                Ok(match old {
                    Some(old) => old.cas(&old.record.revision_id),
                    None => table.existence(false),
                })
            },
        )
        .await
    }

    pub(crate) async fn get_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<EventInvokeConfigRecord>> {
        let key = FunctionKey::new(namespace, function_name).event_invoke_config(self, qualifier);
        self.read_record(self.event_invoke_configs.clone(), key)
            .await
    }

    pub(crate) async fn update_event_invoke_config(
        &self,
        record: EventInvokeConfigRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let meta = (record.qualifier.clone(), record.revision_id.clone());
        let qualifier = record.qualifier.clone();
        let expected = expected_revision_id.to_owned();
        self.put_child_cas(
            self.event_invoke_configs.clone(),
            key,
            meta,
            record,
            None,
            move |_, old| {
                let old = old.ok_or_else(|| not_found("EventInvokeConfig", &qualifier))?;
                old.record.check_revision(&expected)?;
                Ok(old.cas(&expected))
            },
        )
        .await
    }

    pub(crate) async fn delete_event_invoke_config(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<()> {
        self.delete_child_cas::<EventInvokeConfigRecord>(
            self.event_invoke_configs.clone(),
            namespace,
            function_name,
            "EventInvokeConfig",
            qualifier,
            |record| Ok(record.revision_id.clone()),
        )
        .await
    }

    pub(crate) async fn list_event_invoke_configs(
        &self,
        namespace: &str,
        function_name: &str,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<EventInvokeConfigRecord>> {
        let key = FunctionKey::new(namespace, function_name);
        let marker = marker.map(str::to_owned);
        self.list_children(self.event_invoke_configs.clone(), key, marker, max_items)
            .await
    }
}
