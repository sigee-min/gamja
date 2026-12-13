use super::*;
use crate::idp::types::GroupMembership;
use crate::{crypto::StaticAutoUnseal, tests::open_test_vault};
use contracts::{
    authz::{MAX_CLAIM_VALUES_PER_KEY, MAX_PRINCIPAL_TAGS},
    table::{platform_specs::idp_directory_spec, *},
    test_support::MemTable,
};

struct ShortPages {
    rows: MemTable,
    page_size: usize,
    fail_after_first: bool,
}

impl TablePort for ShortPages {
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        if req.index_name.is_some() {
            return self.rows.query(req);
        }
        assert!(req.consistent_read && req.scan_index_forward);
        if self.fail_after_first && req.exclusive_start_key.is_some() {
            return Err(Error::backend_message("injected continuation failure"));
        }
        self.rows.query(&QueryReq {
            limit: req.limit.min(self.page_size),
            ..req.clone()
        })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.rows.get_item(req)
    }
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.rows.put_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.rows.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.rows.delete_item(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.rows.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.rows.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        self.rows.transact_write(req)
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.rows.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.rows.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.rows.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.rows.table_metrics(table_id)
    }
}

async fn directory(page_size: usize, fail_after_first: bool) -> Result<DirectoryService> {
    let fixture = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([9; 32]))).await?;
    let mut dir = fixture.svc.dir.clone();
    let rows = MemTable::new();
    rows.create_table(&idp_directory_spec().to_table_schema(dir.store.ids.idp_directory, 1)?)?;
    dir.store.table = Arc::new(ShortPages {
        rows,
        page_size,
        fail_after_first,
    });
    for user in ["u", "v"] {
        let input =
            serde_json::json!({"tenant":"t","user_id":user,"email":format!("{user}@example.com")});
        dir.create_user(&serde_json::from_value(input).unwrap())?;
    }
    Ok(dir)
}

#[tokio::test]
async fn expired_pages_do_not_consume_the_active_claim_budget() -> Result<()> {
    let dir = directory(64, false).await?;
    for i in 0..256 {
        // Model expired grants awaiting TTL cleanup. New grants require a positive TTL.
        let mem = GroupMembership {
            tenant: "t".into(),
            user_id: "u".into(),
            group_name: format!("expired{i:03}"),
            expires_at_sec: Some(1),
            granted_at_ms: 0,
        };
        dir.store.put_json(
            dir.store.ids.idp_directory,
            "MEMBER#t#u",
            &mem.group_name,
            &mem,
            |item| set_ttl(item, mem.expires_at_sec),
        )?;
    }
    let names: Vec<_> = (0..MAX_CLAIM_VALUES_PER_KEY)
        .map(|i| format!("live{i:03}"))
        .collect();

    for name in ["expired000", "live000", "live255"] {
        dir.create_group(
            "t",
            name,
            BTreeMap::from([("shared".into(), name.into()), (name.into(), "yes".into())]),
        )?;
    }
    for name in &names {
        if !matches!(name.as_str(), "live000" | "live255") {
            dir.create_group("t", name, BTreeMap::new())?;
        }
        dir.add_group_membership("t", "u", name, None)?;
    }
    let (groups, tags) = dir.effective_groups_and_tags("t", "u")?;
    assert_eq!(groups, names);
    assert_eq!(tags["shared"], "live255");
    assert_eq!(tags["live000"], "yes");
    assert!(!tags.contains_key("expired000"));

    dir.create_group("t", "overflow", BTreeMap::new())?;
    dir.add_group_membership("t", "u", "overflow", None)?;
    assert!(matches!(
        dir.effective_groups_and_tags("t", "u"),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[tokio::test]
async fn incomplete_or_corrupt_later_pages_discard_the_prefix() -> Result<()> {
    for fail in [true, false] {
        let dir = directory(1, fail).await?;
        dir.create_group("t", "a", BTreeMap::new())?;
        dir.add_group_membership("t", "u", "a", None)?;
        dir.store.put_json(
            dir.store.ids.idp_directory,
            "MEMBER#t#u",
            "b",
            &false,
            |_| {},
        )?;
        let err = dir.effective_groups_and_tags("t", "u").unwrap_err();
        if fail {
            assert!(matches!(err, Error::Backend(_)));
        } else {
            assert!(matches!(err, Error::Corruption(_)));
        }
    }
    Ok(())
}

#[tokio::test]
async fn merged_tag_count_and_group_value_bytes_are_bounded() -> Result<()> {
    let dir = directory(1, false).await?;
    let tags = (0..MAX_PRINCIPAL_TAGS)
        .map(|i| (format!("tag{i}"), "v".into()))
        .collect();
    dir.create_group("t", "a", tags)?;
    dir.create_group("t", "b", BTreeMap::from([("extra".into(), "v".into())]))?;
    dir.add_group_membership("t", "u", "a", None)?;
    assert_eq!(
        dir.effective_groups_and_tags("t", "u")?.1.len(),
        MAX_PRINCIPAL_TAGS
    );
    dir.add_group_membership("t", "u", "b", None)?;
    assert!(matches!(
        dir.effective_groups_and_tags("t", "u"),
        Err(Error::InvalidArgument(_))
    ));
    for size in [1024, 1025] {
        let name = "x".repeat(size);
        dir.create_group("t", &name, BTreeMap::new())?;
        if size > 1024 {
            // Corrupt the payload directly, bypassing the storage sort-key bound.
            let mem = GroupMembership {
                tenant: "t".into(),
                user_id: "v".into(),
                group_name: name,
                expires_at_sec: None,
                granted_at_ms: 0,
            };
            dir.store
                .put_json(dir.store.ids.idp_directory, "MEMBER#t#v", "a", &mem, |_| {})?;
        } else {
            dir.add_group_membership("t", "v", &name, None)?;
        }
        assert_eq!(
            dir.effective_groups_and_tags("t", "v").is_ok(),
            size == 1024
        );
    }
    Ok(())
}
