use super::*;
use crate::blob::ComposedPins;
use contracts::NamespacePort;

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

impl SmallObjects {
    fn check_domain(&self, domain: [u8; 16], msg: &'static str) -> Result<()> {
        if domain != self.blob.store().id() {
            return Err(Error::InvalidArgument(msg.into()));
        }
        Ok(())
    }

    fn commit_native_with_retry(
        &self,
        dataset: DatasetId,
        fallback_meta: Option<&[u8]>,
        retry_exhausted_msg: &'static str,
        mut prepare_kv: impl FnMut(
            &mut dyn volume::kv::RawKv,
            &mut ComposedPins,
        ) -> Result<PreparedReceipt>,
        mut commit: impl FnMut(
            &mut dyn FnMut(&volume::kv::WriteTransaction<'_>) -> Result<PreparedReceipt>,
        ) -> Result<NativeCommit>,
    ) -> Result<ObjectInfo> {
        for _ in 0..RETRIES {
            let mut guard = ComposePinGuard::new(&self.blob);
            let mut prepared = false;
            let result = commit(&mut |tx| {
                prepared = true;
                tx.with_raw_kv(|raw| prepare_kv(raw, &mut guard.pins))
            });
            match result {
                Ok(NativeCommit::Published(object)) => {
                    guard.armed = false;
                    let meta = match fallback_meta {
                        Some(m) if !contracts::object_meta::active_metadata_finalizer() => {
                            m.to_vec()
                        }
                        _ => self
                            .metadata
                            .object_metadata(object.dataset_id, object.receipt.operation_id)?,
                    };
                    return ObjectInfo::from_blob(object, meta);
                }
                Ok(NativeCommit::OperationCollision(_)) => {
                    drop(guard);
                    self.blob.allocate_operation(dataset)?;
                }
                Err(error @ Error::OutcomeUnknown(_)) => {
                    guard.armed = false;
                    return Err(error);
                }
                Err(Error::Conflict(_)) if prepared => continue,
                Err(error) => return Err(error),
            }
        }
        Err(Error::ResourceExhausted(retry_exhausted_msg.into()))
    }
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
        self.check_domain(domain, "native clone domain differs")?;
        self.commit_native_with_retry(
            source.dataset_id,
            Some(metadata),
            "native clone retry limit reached",
            |raw, _| self.blob.clone_receipt_kv(raw, receipt),
            |prepare| {
                self.metadata
                    .commit_native_clone(domain, source, target, condition, metadata, prepare)
            },
        )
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
        self.check_domain(domain, "native compose domain differs")?;
        let (dataset, receipts) = extract_compose_receipts(sources)?;
        self.commit_native_with_retry(
            dataset,
            None,
            "native compose retry limit reached",
            |raw, pins| self.blob.compose_receipts_kv(raw, &receipts, pins),
            |prepare| {
                self.metadata
                    .commit_native_object(domain, dataset, target, condition, metadata, prepare)
            },
        )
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
        self.check_domain(domain, "native compose domain differs")?;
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
        self.commit_native_with_retry(
            dataset,
            None,
            "native composed publication retry limit reached",
            |raw, pins| self.blob.compose_receipts_kv(raw, &receipts, pins),
            |prepare| {
                self.metadata
                    .commit_native_publication(domain, request, prepare)
            },
        )
    }
}
