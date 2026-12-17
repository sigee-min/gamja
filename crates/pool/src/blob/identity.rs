use super::{NativeBlob, WRITER_WAIT, format::Stage, keys};
use contracts::OperationAllocator;
use model::{DatasetId, Error, OperationId, Result};

pub(super) fn counter(tx: &mut dyn volume::kv::RawKv) -> Result<u128> {
    match tx.get(&keys::operation_counter())? {
        Some(value) if value.len() == 16 => model::binary::read_u128_be(value.as_ref()),
        Some(_) => Err(Error::corruption("invalid native operation counter")),
        None => Ok(1),
    }
}
pub(super) fn choose(
    tx: &mut dyn volume::kv::RawKv,
    dataset: DatasetId,
    next: &mut u128,
) -> Result<OperationId> {
    for _ in 0..128 {
        if *next == 0 || *next >= (1u128 << 127) {
            return Err(Error::ResourceExhausted(
                "native operation IDs exhausted".into(),
            ));
        }
        let operation = OperationId((1u128 << 127) | *next);
        *next += 1;
        if let Some(stage) = tx.get(&keys::stage(dataset, operation))? {
            Stage::decode(&stage)?;
            continue;
        }
        // The original Stage may be retired while its immutable body is still shared.
        if let Some(header) = tx.get(&keys::shared_manifest(dataset, operation.into()))? {
            super::format::SharedManifest::decode(&header)?;
            continue;
        }
        if let Some(retired) = tx.get(&super::gc::retired_key(dataset, operation))? {
            super::gc::decode_retired(dataset, operation, &retired)?;
            continue;
        }
        return Ok(operation);
    }
    Err(Error::ResourceExhausted(
        "native operation collision budget exceeded".into(),
    ))
}
impl OperationAllocator for NativeBlob {
    fn allocate_operation(&self, dataset: DatasetId) -> Result<OperationId> {
        let mut tx = self.store().begin_write_wait(WRITER_WAIT)?;
        let mut next = counter(&mut tx)?;
        let operation = choose(&mut tx, dataset, &mut next)?;
        tx.put(&keys::operation_counter(), &next.to_be_bytes())?;
        tx.commit()?;
        Ok(operation)
    }
}

impl NativeBlob {
    pub(crate) fn advance_operation_floor(
        tx: &mut volume::Transaction<'_>,
        operation: OperationId,
    ) -> Result<()> {
        const NATIVE: u128 = 1u128 << 127;
        if operation.0 >= NATIVE {
            let floor = (operation.0 - NATIVE) + 1;
            if floor >= NATIVE {
                return Err(Error::InvalidArgument(
                    "imported native operation exhausts allocator".into(),
                ));
            }
            if counter(tx)? < floor {
                tx.put(&keys::operation_counter(), &floor.to_be_bytes())?;
            }
        }
        Ok(())
    }
}
