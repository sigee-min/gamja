//! Ask AuthzStore for its conditional writes without exposing the private
//! ownership key/codec or publishing an intermediate Creating/Deleting row.
use auth::authz::{AuthzStore, BucketOwnerRecord, BucketOwnerState};
use contracts::{
    containers::{
        Container,
        ownership::{BucketOwnership, OwnerSource},
    },
    table::*,
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::sync::Arc;

pub struct Ownership;

struct Plan {
    source: OwnerSource,
    row: Mutex<Option<(GetItemReq, GetItemResp)>>,
    writes: Mutex<Vec<Arc<TransactWriteAction>>>,
}

fn invalid() -> Error {
    Error::Corruption("unexpected ownership transaction".into())
}

impl Plan {
    fn open(source: OwnerSource) -> Result<(Arc<Self>, AuthzStore)> {
        let schema = source.schema.clone();
        let plan = Arc::new(Self {
            source,
            row: Mutex::default(),
            writes: Mutex::default(),
        });
        let store = AuthzStore::new(
            PlatformTableClient::new(plan.clone(), schema),
            Default::default(),
        )?;
        Ok((plan, store))
    }

    // The first CAS checks the durable preimage. The second CAS was
    // produced entirely against the private intermediate image.
    fn finish(&self) -> Result<TransactWriteAction> {
        let mut writes = self.writes.lock();
        let last = writes.pop().ok_or_else(invalid)?;
        let [first] = writes.as_slice() else {
            return Err(invalid());
        };
        let TransactWriteAction::Put {
            condition: Some(first),
            ..
        } = first.as_ref()
        else {
            return Err(invalid());
        };
        let mut last = Arc::unwrap_or_clone(last);
        match &mut last {
            TransactWriteAction::Put { condition, .. }
            | TransactWriteAction::Delete { condition, .. } => *condition = Some(first.clone()),
            _ => return Err(invalid()),
        }
        Ok(last)
    }
}

impl BucketOwnership for Ownership {
    fn activate(
        &self,
        source: OwnerSource,
        bucket: &Container,
        account: &str,
    ) -> Result<(String, TransactWriteAction)> {
        let (plan, store) = Plan::open(source)?;
        // The catalog verifies absence at planning and again under its prepare
        // lock. AuthzStore checks the lease on this same cached CAS preimage.
        if let Some(row) = store.get_bucket_owner_record(&bucket.name)?
            && (row.state != BucketOwnerState::Creating
                || row.bucket_id.is_some()
                || row.lease_expires_at_ms.is_none())
        {
            return Err(Error::Conflict("bucket ownership reserved".into()));
        }
        let owner =
            store.record_bucket_owner(&bucket.name, account, &bucket.bucket_instance_id())?;
        Ok((owner.creation_token.ok_or_else(invalid)?, plan.finish()?))
    }

    fn remove(
        &self,
        source: OwnerSource,
        bucket: &Container,
        account: &str,
    ) -> Result<TransactWriteAction> {
        let (plan, store) = Plan::open(source)?;
        let id = bucket.bucket_instance_id();
        let owner = store
            .get_bucket_owner(&bucket.name)?
            .ok_or(Error::NotFound)?;
        if owner.owner_namespace != account
            || owner.bucket_id.as_deref() != Some(&id)
            || owner.creation_token != bucket.creation_token
        {
            return Err(Error::Unauthorized);
        }
        let (generation, attempt) = store
            .mark_bucket_owner_deleting(&bucket.name, &id, bucket.creation_token.as_deref())?
            .ok_or(Error::NotFound)?;
        store.finalize_delete_bucket_owner(&bucket.name, &id, generation, attempt)?;
        plan.finish()
    }
}

/// An ordinary create may have read an empty directory just before a
/// publication committed. Never replace an Active owner in that window.
/// Cache one read so the check and reservation use the same CAS preimage.
pub(super) fn reserve(
    tables: &PlatformTableClient,
    name: &str,
    account: &str,
) -> Result<BucketOwnerRecord> {
    let port = tables.tables().clone();
    let (plan, store) = Plan::open(OwnerSource {
        schema: tables.ensure().clone(),
        read: Arc::new(move |req| port.get_item(req)),
    })?;
    let live = store.get_bucket_owner(name)?.and_then(|r| r.bucket_id);
    let reserved = store.reserve_bucket_owner(name, account, live.as_deref())?;
    let items = std::mem::take(&mut *plan.writes.lock());
    if items.len() != 1 {
        return Err(invalid());
    }
    tables.tables().transact_write(&TransactWriteReq {
        client_request_token: None,
        items,
    })?;
    Ok(reserved)
}

impl TablePort for Plan {
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let mut row = self.row.lock();
        if let Some((first, resp)) = row.as_ref() {
            if first != req {
                return Err(invalid());
            }
            return Ok(resp.clone());
        }
        let resp = (self.source.read)(req)?;
        *row = Some((req.clone(), resp.clone()));
        Ok(resp)
    }

    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        let [action] = req.items.as_slice() else {
            return Err(invalid());
        };
        let mut row = self.row.lock();
        let (read, resp) = row.as_mut().ok_or_else(invalid)?;
        if read.table_id != action.table_id() {
            return Err(invalid());
        }
        resp.item = match action.as_ref() {
            TransactWriteAction::Put {
                item,
                condition: Some(_),
                ..
            } => Some(item.clone()),
            TransactWriteAction::Delete {
                key,
                condition: Some(_),
                ..
            } if *key == read.key => None,
            _ => return Err(invalid()),
        };
        self.writes.lock().push(action.clone());
        Ok(TransactWriteResp { committed_at_ms: 0 })
    }
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        Err(invalid())
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Err(invalid())
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Err(invalid())
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Err(invalid())
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Err(invalid())
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Err(invalid())
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Err(invalid())
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Err(invalid())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Err(invalid())
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Err(invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{containers::Kind, test_support::MemTable};

    #[test]
    fn ownership_plan_preserves_authz_cas_and_blocks_stale_ordinary_create() -> Result<()> {
        let tables = PlatformTableClient::from_unified(Arc::new(MemTable::new()));
        let store = AuthzStore::new(tables.clone(), Default::default())?;
        let source = || {
            let port = tables.tables().clone();
            OwnerSource {
                schema: tables.ensure().clone(),
                read: Arc::new(move |req| port.get_item(req)),
            }
        };
        let apply = |action| {
            tables.tables().transact_write(&TransactWriteReq {
                items: vec![Arc::new(action)],
                client_request_token: None,
            })
        };
        let mut c = Container {
            kind: Kind::Bucket,
            name: "orders".into(),
            id: "orders".into(),
            dataset: 71,
            revision: 8,
            slot: 0,
            read_only: false,
            creation_token: None,
        };
        let (token, create) = Ownership.activate(source(), &c, "acme")?;
        c.creation_token = Some(token);
        assert!(store.get_bucket_owner_record("orders")?.is_none());
        apply(create.clone())?;
        assert!(apply(create).is_err());
        assert!(reserve(&tables, "orders", "racer").is_err());
        assert!(Ownership.remove(source(), &c, "other").is_err());
        let delete = Ownership.remove(source(), &c, "acme")?;
        assert_eq!(
            store.get_bucket_owner("orders")?.unwrap().bucket_id,
            Some(c.bucket_instance_id())
        );
        apply(delete.clone())?;
        assert!(store.get_bucket_owner_record("orders")?.is_none());
        store.record_bucket_owner("orders", "other", "72:10")?;
        assert!(apply(delete).is_err());
        assert_eq!(
            store.get_bucket_owner("orders")?.unwrap().owner_namespace,
            "other"
        );
        Ok(())
    }
}
