use super::*;
use crate::blob::ComposedPins;

struct ComposePinGuard<'a> {
    blob: &'a NativeBlob,
    pins: ComposedPins,
    armed: bool,
}

impl<'a> ComposePinGuard<'a> {
    fn new(blob: &'a NativeBlob) -> Self {
        Self {
            blob,
            pins: ComposedPins::default(),
            armed: true,
        }
    }

    fn pins_slot(&mut self) -> &mut ComposedPins {
        &mut self.pins
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for ComposePinGuard<'_> {
    fn drop(&mut self) {
        if self.armed && !self.pins.is_empty() {
            self.blob.release_extents(self.pins.ptrs());
        }
    }
}

fn extract_compose_receipts(sources: &[ObjectInfo]) -> Result<(DatasetId, Vec<PreparedReceipt>)> {
    let first = sources.first().ok_or_else(|| {
        Error::InvalidArgument("native compose requires at least one source".into())
    })?;
    let dataset = first.dataset_id;
    let mut receipts = Vec::with_capacity(sources.len());
    for source in sources {
        if source.dataset_id != dataset {
            return Err(Error::InvalidArgument(
                "native compose sources must share one dataset".into(),
            ));
        }
        let ObjectReference::Blob(receipt) = &source.reference else {
            return Err(Error::InvalidArgument(
                "native compose requires Blob sources".into(),
            ));
        };
        receipts.push(receipt.clone());
    }
    Ok((dataset, receipts))
}

impl contracts::ObjectCloning for SmallObjects {
    fn domain_id(&self) -> [u8; 16] {
        self.blob.store().id()
    }
    fn max_bytes(&self) -> u64 {
        u64::MAX
    }
    fn clone_object(
        &self,
        domain: [u8; 16],
        source: &ObjectInfo,
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        contracts::object_meta::validate_application_metadata(metadata)?;
        let ObjectReference::Blob(receipt) = &source.reference else {
            return Err(Error::InvalidArgument(
                "native clone requires a Blob source".into(),
            ));
        };
        if domain != self.blob.store().id() {
            return Err(Error::InvalidArgument("native clone domain differs".into()));
        }
        for _ in 0..RETRIES {
            let mut prepared = false;
            let result = self.metadata.commit_native_clone(
                domain,
                source,
                target,
                condition,
                metadata,
                |tx| {
                    prepared = true;
                    tx.with_raw_kv(|raw| self.blob.clone_receipt_kv(raw, receipt))
                },
            );
            match result {
                Ok(NativeCommit::Published(object)) => {
                    return ObjectInfo::from_blob(object, metadata.to_vec());
                }
                Ok(NativeCommit::OperationCollision(_)) => {
                    self.blob.allocate_operation(source.dataset_id)?;
                }
                Err(Error::Conflict(_)) if prepared => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "native clone retry limit reached".into(),
        ))
    }

    fn compose_objects(
        &self,
        domain: [u8; 16],
        sources: &[ObjectInfo],
        target: &str,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        contracts::object_meta::validate_application_metadata(metadata)?;
        if domain != self.blob.store().id() {
            return Err(Error::InvalidArgument(
                "native compose domain differs".into(),
            ));
        }
        let (dataset, receipts) = extract_compose_receipts(sources)?;
        for _ in 0..RETRIES {
            let mut guard = ComposePinGuard::new(&self.blob);
            let mut prepared = false;
            let result = self.metadata.commit_native_object(
                domain,
                dataset,
                target,
                condition,
                metadata,
                |tx| {
                    prepared = true;
                    tx.with_raw_kv(|raw| {
                        self.blob
                            .compose_receipts_kv(raw, &receipts, guard.pins_slot())
                    })
                },
            );
            match result {
                Ok(NativeCommit::Published(object)) => {
                    guard.disarm();
                    return ObjectInfo::from_blob(object, metadata.to_vec());
                }
                Ok(NativeCommit::OperationCollision(_)) => {
                    drop(guard);
                    self.blob.allocate_operation(dataset)?;
                }
                Err(error @ Error::OutcomeUnknown(_)) => {
                    guard.disarm();
                    return Err(error);
                }
                Err(Error::Conflict(_)) if prepared => {
                    drop(guard);
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "native compose retry limit reached".into(),
        ))
    }
}

impl ObjectPublication for SmallObjects {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        self.inner.lookup_publication(request)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<model::PutOutcome> {
        self.inner.put_object_once(request, input)
    }

    fn put_composed_once(
        &self,
        request: &PublicationRequest,
        domain: [u8; 16],
        sources: &[ObjectInfo],
    ) -> Result<ObjectInfo> {
        if domain != self.blob.store().id() {
            return Err(Error::InvalidArgument(
                "native compose domain differs".into(),
            ));
        }
        if let Some(existing) = self.lookup_publication(request)? {
            return Ok(existing);
        }
        contracts::object_meta::validate_application_metadata(&request.application_metadata)?;
        let (dataset, receipts) = extract_compose_receipts(sources)?;
        if dataset != request.dataset_id {
            return Err(Error::InvalidArgument(
                "composed publication sources must match request dataset".into(),
            ));
        }
        for _ in 0..RETRIES {
            let mut guard = ComposePinGuard::new(&self.blob);
            let mut prepared = false;
            let result = self
                .metadata
                .commit_native_publication(domain, request, |tx| {
                    prepared = true;
                    tx.with_raw_kv(|raw| {
                        self.blob
                            .compose_receipts_kv(raw, &receipts, guard.pins_slot())
                    })
                });
            match result {
                Ok(NativeCommit::Published(object)) => {
                    guard.disarm();
                    return ObjectInfo::from_blob(object, request.application_metadata.clone());
                }
                Ok(NativeCommit::OperationCollision(_)) => {
                    drop(guard);
                    self.blob.allocate_operation(dataset)?;
                }
                Err(error @ Error::OutcomeUnknown(_)) => {
                    guard.disarm();
                    return Err(error);
                }
                Err(Error::Conflict(_)) if prepared => {
                    drop(guard);
                    continue;
                }
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(
            "native composed publication retry limit reached".into(),
        ))
    }
}
