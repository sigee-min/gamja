#![forbid(unsafe_code)]
//! Storage coordination through service ports, without direct DB or filesystem access.
//!
//! Calls are synchronous and blocking. Async adapters must execute them on bounded workers.

mod decision;
mod object;
mod read;
mod upload;
mod validation;
pub(crate) use validation::check_condition;

use contracts::{BlobPort, MetadataPort};
use model::{CommittedObject, ObjectInfo, ObjectMutation};
#[derive(Debug)]
pub struct UploadOutcome {
    pub object: CommittedObject,
    pub stored_bytes: u64,
    /// This call's namespace effect as reported by the commit owner; `None` when the commit
    /// reply was lost and the outcome was recovered from the durable decision alone.
    pub mutation: Option<ObjectMutation>,
}

impl UploadOutcome {
    /// Describe the published object, stamping the commit owner's outcome when it is known.
    pub(crate) fn describe(
        self,
        application_metadata: Vec<u8>,
    ) -> model::Result<model::PutOutcome> {
        let object = ObjectInfo::from_blob(self.object, application_metadata)?;
        let info = match self.mutation {
            Some(mutation) => object.with_mutation(mutation),
            None => object,
        };
        Ok(match self.mutation {
            Some(ObjectMutation::Replayed) => model::PutOutcome::Replayed { info },
            _ => model::PutOutcome::Committed {
                info,
                stored_bytes: self.stored_bytes,
            },
        })
    }
}

pub struct Storage<M, B> {
    pub(crate) metadata: M,
    pub(crate) blob: B,
}

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    pub fn new(metadata: M, blob: B) -> Self {
        Self { metadata, blob }
    }
}
