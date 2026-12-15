//! Typed stack DDL never enters the SQL executor. Database deletion closes
//! the parent first and reserves its exact preimage across reclaim pages.
use super::{
    ops::{build_database_item, build_role_item, build_schema_item},
    *,
};
use contracts::{
    rdb::scram::ScramVerifier,
    stack_rpc::{
        self,
        mutation::{Action, Kind, MutationContext, ServiceReply},
        rdb::{Admission, Binding, Plan, Request},
    },
    table::{
        EnsurePlatformTableSpec, Item, TablePort, TransactWriteAction as Write, platform_specs::*,
    },
};
use model::{
    Result,
    crypto::{ct_eq_32, hmac_sha256},
};

pub struct Publication<'a, T> {
    pub port: &'a T,
    pub context: &'a MutationContext,
    pub region: &'a str,
    pub cluster: &'a str,
    pub admin: &'a str,
}

pub enum Outcome {
    Read(ServiceReply),
    Publish(String, Vec<Write>),
    DropDatabase(Box<DatabaseDrop>),
}

pub struct DatabaseDrop {
    pub incarnation: String,
    pub(crate) db: DatabaseMeta,
    pub(crate) close: Option<Vec<Write>>,
    pub(crate) guards: Vec<Write>,
    pub(crate) finish: Vec<Write>,
}

const DROP: &str = "stack_drop";

pub(super) fn require_open(row: &Item) -> Result<()> {
    if row.contains_key(DROP) {
        return Err(Error::conflict("database deletion in progress"));
    }
    Ok(())
}

pub(super) fn key(pk: &str, sk: Option<&str>) -> TableKey {
    TableKey {
        pk: KeyScalar::String(pk.into()),
        sk: sk.map(|s| KeyScalar::String(s.into())),
    }
}

fn payload(row: &Item) -> Result<&[u8]> {
    match row.get("payload") {
        Some(AttributeValue::B(b)) => Ok(b),
        _ => Err(Error::Unauthorized),
    }
}

pub(super) fn condition(row: Option<&Item>, pk: &str) -> Result<ConditionExpr> {
    let mut values = BTreeMap::new();
    let expression = if let Some(r) = row {
        values.insert(":old".into(), AttributeValue::B(payload(r)?.to_vec()));
        if let Some(binding) = r.get("stack_binding") {
            values.insert(":binding".into(), binding.clone());
            "payload = :old AND stack_binding = :binding"
        } else {
            "payload = :old AND attribute_not_exists(stack_binding)"
        }
    } else {
        &format!("attribute_not_exists({pk})")
    };
    let expression = if let Some(v) = row.and_then(|r| r.get(DROP)) {
        values.insert(":drop".into(), v.clone());
        format!("{expression} AND stack_drop = :drop")
    } else {
        format!("{expression} AND attribute_not_exists(stack_drop)")
    };
    Ok(ConditionExpr {
        expression,
        expr_attr_values: values,
        expr_attr_names: Default::default(),
    })
}

fn record(row: &Item) -> Result<CatalogRecord> {
    decode_item_record(row).map_err(|_| Error::Unauthorized)
}

fn binding(row: &Item) -> Result<Binding> {
    let Some(AttributeValue::B(bytes)) = row.get("stack_binding") else {
        return Err(Error::Unauthorized);
    };
    stack_rpc::decode(bytes)
}

fn bind(item: &mut Item, stamp: &mut Binding) -> Result<()> {
    stamp.revision = stamp.revision.checked_add(1).ok_or(Error::Unauthorized)?;
    item.insert(
        "stack_binding".into(),
        AttributeValue::B(stack_rpc::encode(stamp)?),
    );
    Ok(())
}

impl RdbCatalog {
    // Read the uncached primary rows on every retry. Each removed page is
    // itself the durable child cursor; the parent remains closed throughout.
    pub(crate) fn drop_children(&self, id: u32) -> Result<Vec<Write>> {
        let tables = self.ensure_tables().map_err(Error::backend)?;
        let pk = id.to_string();
        let mut deletes = Vec::new();
        for (table_id, sort) in [
            (tables.indexes, "index_key"),
            (tables.tables, "table_key"),
            (tables.schemas, "schema_name"),
            (tables.snapshots, "snapshot_id"),
        ] {
            let page = self.client.tables().query_settled(&Self::partition(
                table_id,
                "db_id",
                &pk,
                16 - deletes.len(),
            ))?;
            if page.items.is_empty() && page.last_evaluated_key.is_some() {
                return Err(Error::conflict("incomplete database child scan"));
            }
            for row in page.items {
                let Some(AttributeValue::S(sk)) = row.get(sort) else {
                    return Err(Error::Unauthorized);
                };
                deletes.push(Write::Delete {
                    table_id,
                    key: key(&pk, Some(sk)),
                    condition: Some(condition(Some(&row), "db_id")?),
                });
            }
            if deletes.len() == 16 || page.last_evaluated_key.is_some() {
                break;
            }
        }
        Ok(deletes)
    }

    /// Ordinary DDL shares the stack writer's payload and incarnation CAS.
    pub(super) fn put_catalog_object(
        &self,
        table: TableId,
        cluster: &str,
        name: &str,
        mut item: Item,
    ) -> RdbResult<()> {
        let old = self.get_raw(table, cluster, Some(&name.to_ascii_lowercase()))?;
        let update = || -> Result<()> {
            if let Some(row) = old.as_ref().filter(|r| r.contains_key("stack_binding")) {
                require_open(row)?;
                let mut stamp = binding(row)?;
                match (record(row)?, record(&item)?) {
                    (CatalogRecord::Database(a), CatalogRecord::Database(b))
                        if a.db_id == b.db_id => {}
                    (CatalogRecord::Role(a), CatalogRecord::Role(b))
                        if a.role_oid == b.role_oid =>
                    {
                        if a.scram_verifier != b.scram_verifier {
                            stamp.applied = None;
                        }
                    }
                    _ => return Err(Error::conflict("RDB target changed")),
                }
                bind(&mut item, &mut stamp)?;
            }
            self.put_raw_conditional(table, item, Some(condition(old.as_ref(), "cluster_id")?))
        };
        update().map_err(RdbError::from_model_error)
    }
}

struct Authority {
    cluster: ClusterMeta,
    cluster_id: TableId,
    cluster_row: Item,
    admin_check: Write,
    verifier: ScramVerifier,
    nonce: [u8; 32],
}

impl<T: TablePort + contracts::table::PartitionDirectoryPort> Publication<'_, T> {
    fn table(&self, spec: EnsurePlatformTableSpec) -> Result<TableId> {
        let schema = self
            .port
            .get_table_schema_by_name(&contracts::table::TableName::parse(&spec.name)?)?;
        if !spec.matches_existing(&schema) {
            return Err(Error::Unauthorized);
        }
        Ok(schema.id)
    }
    fn get(&self, table_id: TableId, sk: Option<&str>) -> Result<Option<Item>> {
        Ok(self
            .port
            .get_settled_item(&GetItemReq {
                table_id,
                key: key(self.cluster, sk),
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: Default::default(),
            })?
            .item)
    }
    fn authority(&self) -> Result<Authority> {
        let cluster_id = self.table(rdb_clusters_spec())?;
        let cluster_row = self.get(cluster_id, None)?.ok_or(Error::Unauthorized)?;
        let CatalogRecord::Cluster(cluster) = record(&cluster_row)? else {
            return Err(Error::Unauthorized);
        };
        let roles = self.table(rdb_roles_spec())?;
        let admin = self
            .get(roles, Some(self.admin))?
            .ok_or(Error::Unauthorized)?;
        let CatalogRecord::Role(role) = record(&admin)? else {
            return Err(Error::Unauthorized);
        };
        if self.cluster
            != self
                .context
                .dependencies
                .get("cluster")
                .ok_or(Error::Unauthorized)?
            || cluster.cluster_id != self.cluster
            || role.cluster_id != self.cluster
            || role.name != self.admin
            || !role.can_login
            || !role.is_superuser
            || self.admin == self.context.name && self.context.kind == Kind::RdbRole
        {
            return Err(Error::Unauthorized);
        }
        let verifier =
            ScramVerifier::parse(role.scram_verifier.as_deref().ok_or(Error::Unauthorized)?)
                .map_err(|_| Error::Unauthorized)?;
        let nonce = model::ChunkId::from_bytes(&stack_rpc::encode(&(
            self.context,
            self.region,
            payload(&cluster_row)?,
            payload(&admin)?,
        ))?)
        .0;
        Ok(Authority {
            cluster,
            cluster_id,
            cluster_row,
            admin_check: Write::ConditionCheck {
                table_id: roles,
                key: key(self.cluster, Some(self.admin)),
                condition: condition(Some(&admin), "cluster_id")?,
            },
            verifier,
            nonce,
        })
    }
    pub fn challenge(&self) -> Result<ServiceReply> {
        let a = self.authority()?;
        Ok(ServiceReply::RdbChallenge {
            salt: a.verifier.salt_b64,
            iterations: a.verifier.iterations,
            nonce: a.nonce,
        })
    }
    fn stamp(&self, row: &Item, logical: Option<&str>) -> Result<Binding> {
        let stamp = binding(row)?;
        let c = self.context;
        if stamp.account != c.target.account
            || stamp.stack != c.target.stack
            || stamp.region != self.region
            || logical.is_some_and(|s| stamp.logical != s)
        {
            return Err(Error::Unauthorized);
        }
        Ok(stamp)
    }

    pub fn plan(&self, input: &Admission, prior: Option<String>) -> Result<Outcome> {
        let c = self.context;
        let req = Request::parse(c, &input.body)?;
        let mut a = self.authority()?;
        if !ct_eq_32(&input.proof, &hmac_sha256(&a.verifier.server_key, &a.nonce)) {
            return Err(Error::Unauthorized);
        }
        let role = c.kind == Kind::RdbRole;
        let table_id = self.table(if role {
            rdb_roles_spec()
        } else {
            rdb_databases_spec()
        })?;
        let read = |id, revision, applied, catalog| {
            Ok(Outcome::Read(ServiceReply::RdbState {
                catalog,
                incarnation: id,
                revision,
                applied,
            }))
        };
        let observe = matches!(req.plan, Plan::Observe { .. });
        if !observe {
            if c.action == Action::Recover && prior.is_none() {
                return Ok(Outcome::Read(ServiceReply::Missing));
            }
            if c.action != Action::Recover
                && let Some(id) = prior.as_ref()
            {
                return Ok(Outcome::Read(ServiceReply::Published(id.clone())));
            }
        }
        let old = self.get(table_id, Some(&c.name))?;
        let mut stamp = match &old {
            Some(row) => {
                let stamp = self.stamp(row, Some(&c.logical))?;
                if !matches!(req.plan, Plan::DropDatabase { .. }) {
                    require_open(row)?;
                }
                if observe || c.action == Action::Recover {
                    if !observe && prior.as_ref() != Some(&stamp.incarnation) {
                        return Err(Error::Unauthorized);
                    }
                    use contracts::stack_rpc::rdb::Catalog;
                    let catalog = match record(row)? {
                        CatalogRecord::Role(r)
                            if role
                                && r.name == c.name
                                && r.cluster_id == self.cluster
                                && !r.is_superuser =>
                        {
                            Catalog::Role {
                                login: r.can_login,
                                member_of: r.member_of,
                                has_password: r.scram_verifier.is_some(),
                            }
                        }
                        CatalogRecord::Database(db)
                            if !role
                                && db.name == c.name
                                && db.cluster_id == self.cluster
                                && db.branch_id.is_none() =>
                        {
                            Catalog::Database {
                                extensions: db.extensions.into_iter().map(|e| e.name).collect(),
                            }
                        }
                        _ => return Err(Error::Unauthorized),
                    };
                    return read(
                        Some(stamp.incarnation),
                        Some(stamp.revision),
                        stamp.applied,
                        Some(catalog),
                    );
                }
                if !matches!(&c.action,Action::Update(id)|Action::Delete(id) if id==&stamp.incarnation)
                    || c.expected_revision != Some(stamp.revision)
                {
                    return Err(Error::conflict("RDB target changed"));
                }
                stamp
            }
            None if observe => return read(None, None, None, None),
            None if c.action == Action::Create => Binding {
                account: c.target.account.clone(),
                stack: c.target.stack.clone(),
                region: self.region.into(),
                logical: c.logical.clone(),
                incarnation: contracts::Ulid::try_new()
                    .map_err(Error::backend)?
                    .to_string(),
                revision: 0,
                applied: None,
            },
            None => return Err(Error::conflict("RDB target missing")),
        };
        let mut writes = vec![a.admin_check];
        let mut allocate = || -> Result<u32> {
            let id = a.cluster.next_oid;
            a.cluster.next_oid = id.checked_add(1).ok_or(Error::Unauthorized)?;
            Ok(id)
        };
        let previous = old.as_ref().map(record).transpose()?;
        let invalid = |_: RdbError| Error::Unauthorized;
        let item = match req.plan {
            Plan::Database { extensions } => {
                let mut db = match previous {
                    Some(CatalogRecord::Database(db))
                        if db.name == c.name
                            && db.cluster_id == self.cluster
                            && db.branch_id.is_none() =>
                    {
                        db
                    }
                    None => {
                        let db_id = allocate()?;
                        let schema = SchemaMeta {
                            db_id,
                            schema_oid: allocate()?,
                            name: "public".into(),
                            owner: self.admin.into(),
                        };
                        writes.push(Write::Put {
                            table_id: self.table(rdb_schemas_spec())?,
                            item: build_schema_item(&schema).map_err(invalid)?,
                            condition: Some(condition(None, "db_id")?),
                        });
                        DatabaseMeta {
                            db_id,
                            cluster_id: self.cluster.into(),
                            name: c.name.clone(),
                            owner: self.admin.into(),
                            parent_db_id: None,
                            branch_id: None,
                            base_snapshot_seq: 0,
                            extensions: vec![],
                            created_at_ms: now_ms(),
                        }
                    }
                    _ => return Err(Error::Unauthorized),
                };
                db.extensions.clear();
                for name in extensions {
                    if db.extensions.iter().any(|e| e.name == name) {
                        return Err(Error::Unauthorized);
                    }
                    db.extensions
                        .push(ExtensionMeta::supported(&name).map_err(invalid)?);
                }
                Some(build_database_item(&db).map_err(invalid)?)
            }
            Plan::Role {
                member_of,
                login,
                password,
            } => {
                let mut target = match previous {
                    Some(CatalogRecord::Role(r))
                        if r.name == c.name && r.cluster_id == self.cluster && !r.is_superuser =>
                    {
                        r
                    }
                    None => RoleMeta {
                        role_oid: allocate()?,
                        name: c.name.clone(),
                        cluster_id: self.cluster.into(),
                        is_superuser: false,
                        can_login: false,
                        member_of: vec![],
                        scram_verifier: None,
                        created_at_ms: now_ms(),
                    },
                    _ => return Err(Error::Unauthorized),
                };
                target.can_login = login;
                target.member_of.clear();
                for (name, id) in member_of {
                    if name == c.name || name == self.admin || name.to_ascii_lowercase() != name {
                        return Err(Error::Unauthorized);
                    }
                    let row = self
                        .get(table_id, Some(&name))?
                        .ok_or(Error::Unauthorized)?;
                    if self.stamp(&row, None)?.incarnation != id
                        || !matches!(record(&row)?,CatalogRecord::Role(r) if r.name==name && r.cluster_id==self.cluster && !r.is_superuser)
                    {
                        return Err(Error::Unauthorized);
                    }
                    writes.push(Write::ConditionCheck {
                        table_id,
                        key: key(self.cluster, Some(&name)),
                        condition: condition(Some(&row), "cluster_id")?,
                    });
                    target.member_of.push(name);
                }
                if let Some(raw) = &input.role_verifier {
                    ScramVerifier::parse(raw).map_err(invalid)?;
                }
                if password.is_some() != input.role_verifier.is_some() {
                    return Err(Error::Unauthorized);
                }
                target.scram_verifier = input.role_verifier.clone();
                stamp.applied = password;
                Some(build_role_item(&target).map_err(invalid)?)
            }
            Plan::DropDatabase { .. } => {
                let Some(CatalogRecord::Database(db)) = previous else {
                    return Err(Error::Unauthorized);
                };
                if db.name != c.name
                    || db.cluster_id != self.cluster
                    || db.branch_id.is_some()
                    || db.parent_db_id.is_some()
                    || db.base_snapshot_seq != 0
                    || input.role_verifier.is_some()
                    || c.target.target != "main"
                    || stamp.incarnation.is_empty()
                {
                    return Err(Error::Unauthorized);
                }
                let mut row = old.ok_or(Error::Unauthorized)?;
                let marker = AttributeValue::B(stack_rpc::encode(&(
                    &c.operation_id,
                    c.intent_digest()?,
                    db.db_id,
                    &stamp.incarnation,
                ))?);
                let mut advance = || -> Result<(Write, ConditionExpr)> {
                    a.cluster.schema_epoch = a
                        .cluster
                        .schema_epoch
                        .checked_add(1)
                        .ok_or(Error::Unauthorized)?;
                    let item = build_cluster_item(&a.cluster).map_err(invalid)?;
                    let check = condition(Some(&a.cluster_row), "cluster_id")?;
                    a.cluster_row = item.clone();
                    Ok((
                        Write::Put {
                            table_id: a.cluster_id,
                            item,
                            condition: Some(check.clone()),
                        },
                        check,
                    ))
                };
                let close = match row.get(DROP) {
                    Some(value) if value == &marker => None,
                    Some(_) => return Err(Error::conflict("different database deletion")),
                    None => {
                        let check = condition(Some(&row), "cluster_id")?;
                        row.insert(DROP.into(), marker);
                        Some(vec![
                            writes[0].clone(),
                            advance()?.0,
                            Write::Put {
                                table_id,
                                item: row.clone(),
                                condition: Some(check),
                            },
                        ])
                    }
                };
                let (final_epoch, epoch) = advance()?;
                let check = condition(Some(&row), "cluster_id")?;
                let key = key(self.cluster, Some(&c.name));
                let guards = vec![
                    writes[0].clone(),
                    Write::ConditionCheck {
                        table_id: a.cluster_id,
                        key: self::key(self.cluster, None),
                        condition: epoch,
                    },
                    Write::ConditionCheck {
                        table_id,
                        key: key.clone(),
                        condition: check.clone(),
                    },
                ];
                writes.push(final_epoch);
                writes.push(Write::Delete {
                    table_id,
                    key,
                    condition: Some(check),
                });
                return Ok(Outcome::DropDatabase(Box::new(DatabaseDrop {
                    incarnation: stamp.incarnation,
                    db,
                    close,
                    guards,
                    finish: writes,
                })));
            }
            Plan::DropRole {} => None,
            Plan::Observe { .. } => return Err(Error::Unauthorized),
        };
        let condition = Some(condition(old.as_ref(), "cluster_id")?);
        writes.push(if let Some(mut item) = item {
            bind(&mut item, &mut stamp)?;
            Write::Put {
                table_id,
                item,
                condition,
            }
        } else {
            Write::Delete {
                table_id,
                key: key(self.cluster, Some(&c.name)),
                condition,
            }
        });
        a.cluster.schema_epoch = a
            .cluster
            .schema_epoch
            .checked_add(1)
            .ok_or(Error::Unauthorized)?;
        writes.push(Write::Put {
            table_id: a.cluster_id,
            item: build_cluster_item(&a.cluster).map_err(invalid)?,
            condition: Some(self::condition(Some(&a.cluster_row), "cluster_id")?),
        });
        Ok(Outcome::Publish(stamp.incarnation, writes))
    }
}
