use super::*;
#[async_trait]
impl EventSourceMappingStore for PlatformFunctionMetadataStore {
    async fn create_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
    ) -> FunctionResult<EventSourceMappingRecord> {
        self.blocking(move |store| store.create_esm_sync(&record))
            .await
    }

    async fn get_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        self.blocking(move |store| Ok(store.read_esm_row(&ns, &uuid)?.map(|r| r.row.record)))
            .await
    }

    async fn update_event_source_mapping(
        &self,
        record: EventSourceMappingRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| store.update_esm_sync(&record, &expected))
            .await
    }

    async fn delete_event_source_mapping(
        &self,
        namespace: &str,
        uuid: &str,
    ) -> FunctionResult<EventSourceMappingRecord> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        self.blocking(move |store| store.delete_esm_sync(&ns, &uuid))
            .await
    }

    async fn list_event_source_mappings(
        &self,
        query: EsmListQuery<'_>,
    ) -> FunctionResult<Page<EventSourceMappingRecord>> {
        let ns = query.namespace.to_owned();
        // Normalize filters once, independently of the stored record's spelling.
        let src = query
            .event_source_arn
            .map(|raw| {
                let arn =
                    parse_arn(raw).map_err(|_| FunctionError::invalid("Invalid EventSourceArn"))?;
                scoped_source_arn(raw, &arn.region, query.namespace)
                    .map(|source| source.to_gamja_arn())
            })
            .transpose()?;
        let fn_arn = query
            .function_arn
            .map(|raw| parse_arn(raw).map(|arn| arn.to_gamja_arn()))
            .transpose()?;
        let fn_name = query.function_name.map(str::to_owned);
        let marker = query.marker.map(str::to_owned);
        let max_items = query.max_items;
        self.blocking(move |store| {
            let owned = EsmListQuery {
                namespace: &ns,
                event_source_arn: src.as_deref(),
                function_arn: fn_arn.as_deref(),
                function_name: fn_name.as_deref(),
                marker: marker.as_deref(),
                max_items,
            };
            store.event_source_mappings.page(
                &store.client,
                &ns,
                marker.as_deref(),
                max_items,
                |r| matches_filter(r, &owned),
            )
        })
        .await
    }

    async fn list_enabled_event_source_mappings(
        &self,
        marker: Option<&str>,
        max_items: usize,
    ) -> FunctionResult<Page<LeasedEventSourceMapping>> {
        let marker = marker.map(str::to_owned);
        self.blocking(move |store| store.list_enabled_esms_sync(marker.as_deref(), max_items))
            .await
    }

    async fn acquire_or_renew_esm_lease(
        &self,
        req: EsmLeaseRequest<'_>,
    ) -> FunctionResult<Option<EventSourceMappingRecord>> {
        let ns = req.namespace.to_owned();
        let uuid = req.uuid.to_owned();
        let owner = req.owner.to_owned();
        let now_ms = req.now_ms;
        let ttl_ms = req.ttl_ms;
        self.blocking(move |store| {
            store.acquire_or_renew_lease_sync(&ns, &uuid, &owner, now_ms, ttl_ms)
        })
        .await
    }

    async fn release_esm_lease(
        &self,
        namespace: &str,
        uuid: &str,
        owner: &str,
    ) -> FunctionResult<()> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        let owner = owner.to_owned();
        self.blocking(move |store| store.release_lease_sync(&ns, &uuid, &owner))
            .await
    }

    async fn update_esm_processing_result(
        &self,
        namespace: &str,
        uuid: &str,
        result: &str,
        now_ms: u64,
    ) -> FunctionResult<()> {
        let ns = namespace.to_owned();
        let uuid = uuid.to_owned();
        let result = result.to_owned();
        self.blocking(move |store| store.update_processing_result_sync(&ns, &uuid, &result, now_ms))
            .await
    }
}
