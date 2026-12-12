//! SCIM user CRUD, transactional lookup-index maintenance, and strongly consistent live lookup.

use super::{
    IdpDirectoryStore, KIND_USER, PK_SCIM_LOOKUP_EMAIL, PK_SCIM_LOOKUP_EXT, PK_SCIM_LOOKUP_UNAME,
    SCIM_TENANT, SK_META,
    rows::{
        IdpUserRow, SCIM_LOOKUP_META_PK, SCIM_LOOKUP_META_SK, append_scim_lookup_actions,
        decode_payload, scim_enrichment_from_user, scim_lookup_pks, user_row_condition,
    },
};
use crate::{
    identity::Identity,
    scim::{
        directory::matches_scim_user,
        types::{ScimEnrichment, ScimUserRecord},
    },
};
use contracts::table::{
    AttributeValue, KeyCondition, MAX_PLATFORM_ITEM_BYTES, PutItemReq, QueryReq, ReturnValues,
    TableId, TransactWriteAction, TransactWriteReq,
};
#[cfg(any(feature = "scim-admin", test))]
use contracts::table::{KeyScalar, TableKey};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

impl IdpDirectoryStore {
    fn get_user_row(&self, id: &str) -> Result<Option<(IdpUserRow, String)>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(None);
        };
        let pk = format!("USER#{SCIM_TENANT}#{id}");
        let Some(item) = self.get_item(tid, &pk, SK_META)? else {
            return Ok(None);
        };
        let Some(AttributeValue::S(payload)) = item.get("payload") else {
            return Err(Error::Corruption("missing user payload".into()));
        };
        Ok(Some((decode_payload(&item)?, payload.clone())))
    }

    pub(crate) fn get_user(&self, id: &str) -> Result<Option<(ScimUserRecord, String)>> {
        Ok(self
            .get_user_row(id)?
            .map(|(row, raw)| (row.into_scim(), raw)))
    }

    pub(crate) fn list_users(&self, max_items: usize) -> Result<Vec<ScimUserRecord>> {
        let mut users = Vec::new();
        self.visit_users(max_items, |page| users.extend(page))?;
        Ok(users)
    }

    pub(in crate::scim) fn visit_users(
        &self,
        limit: usize,
        visit: impl FnMut(Vec<ScimUserRecord>),
    ) -> Result<()> {
        self.visit_kind(
            KIND_USER,
            limit,
            |r: IdpUserRow| (r.tenant == SCIM_TENANT).then(|| r.into_scim()),
            visit,
        )
    }

    /// Strongly consistent (`consistent_read: true`) authoritative user status lookup.
    pub(crate) fn lookup_user_live(&self, identity: &Identity) -> Result<Option<ScimEnrichment>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return if identity.tenant.is_some() {
                Ok(Some(ScimEnrichment {
                    user_id: identity.subject.clone(),
                    active: false,
                    revocation_gen: 0,
                    display_name: None,
                    email: None,
                    groups: Vec::new(),
                    roles: Vec::new(),
                }))
            } else {
                Ok(None)
            };
        };

        if let Some(tenant) = identity.tenant.as_deref() {
            let pk = format!("USER#{tenant}#{}", identity.subject);
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                return Ok(Some(ScimEnrichment {
                    user_id: identity.subject.clone(),
                    active: false,
                    revocation_gen: 0,
                    display_name: None,
                    email: None,
                    groups: Vec::new(),
                    roles: Vec::new(),
                }));
            };
            let row: IdpUserRow = decode_payload(&item)?;
            return Ok(Some(scim_enrichment_from_user(&row.into_scim())));
        }

        // Fail closed unless the durable `SCIM_LOOKUP#*` index completeness marker has been
        // committed for `_gamja.idp.directory`: a missing lookup row cannot otherwise prove
        // that no matching suspended pre-existing directory user exists.
        if self
            .get_item(tid, SCIM_LOOKUP_META_PK, SCIM_LOOKUP_META_SK)?
            .is_none()
        {
            return Err(Error::backend_message(
                "SCIM directory lookup index backfill incomplete; refusing unindexed live lookup",
            ));
        }

        let mut candidate_ids = BTreeSet::new();
        let mut lookup_pks = vec![
            format!("{PK_SCIM_LOOKUP_EXT}{}", identity.subject),
            format!("{PK_SCIM_LOOKUP_UNAME}{}", identity.subject),
        ];
        if let Some(email) = identity.email.as_deref().filter(|e| !e.is_empty()) {
            lookup_pks.push(format!("{PK_SCIM_LOOKUP_EMAIL}{email}"));
        }
        for pk in &lookup_pks {
            self.collect_lookup_user_ids(tid, pk, &mut candidate_ids)?;
        }
        // Also check direct primary key `USER#root#{subject}` for users whose id == subject.
        candidate_ids.insert(identity.subject.clone());

        let mut active_match: Option<ScimEnrichment> = None;
        for user_id in candidate_ids {
            let pk = format!("USER#{SCIM_TENANT}#{user_id}");
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                continue;
            };
            let row: IdpUserRow = decode_payload(&item)?;
            if row.tenant != SCIM_TENANT {
                continue;
            }
            let rec = row.into_scim();
            if !matches_scim_user(&rec, identity) && rec.id != identity.subject {
                continue;
            }
            let enrichment = scim_enrichment_from_user(&rec);
            if !enrichment.active {
                return Ok(Some(enrichment));
            }
            match &mut active_match {
                Some(best) => {
                    if enrichment.revocation_gen > best.revocation_gen {
                        best.revocation_gen = enrichment.revocation_gen;
                    }
                }
                None => active_match = Some(enrichment),
            }
        }
        Ok(active_match)
    }

    fn collect_lookup_user_ids(
        &self,
        table_id: TableId,
        lookup_pk: &str,
        out: &mut BTreeSet<String>,
    ) -> Result<()> {
        let mut cursor = None;
        loop {
            let resp = self.tables.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S(lookup_pk.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: 64,
                exclusive_start_key: cursor,
            })?;
            for item in resp.items {
                if let Some(AttributeValue::S(uid)) = item.get("sk")
                    && !uid.is_empty()
                {
                    out.insert(uid.clone());
                }
            }
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(())
    }

    pub(crate) fn update_user(&self, user: &ScimUserRecord, expected_payload: &str) -> Result<()> {
        let (existing, raw) = self.get_user_row(&user.id)?.ok_or(Error::NotFound)?;
        if raw != expected_payload {
            return Err(Error::Conflict("concurrent user update conflict".into()));
        }
        let row = IdpUserRow::from_scim(user, Some(existing.clone()))?;
        self.put_user_row(&row, Some((&existing, &raw)))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn delete_user(&self, id: &str, expected_payload: &str) -> Result<()> {
        let tid = self.table_id()?;
        let (existing, raw) = self.get_user_row(id)?.ok_or(Error::NotFound)?;
        if raw != expected_payload {
            return Err(Error::Conflict("concurrent user delete conflict".into()));
        }
        let pk = format!("USER#{SCIM_TENANT}#{id}");
        let mut actions = vec![TransactWriteAction::Delete {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String(pk),
                sk: Some(KeyScalar::String(SK_META.to_owned())),
            },
            condition: Some(user_row_condition(Some(&raw))),
        }];
        for lookup_pk in scim_lookup_pks(&existing) {
            actions.push(TransactWriteAction::Delete {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String(lookup_pk),
                    sk: Some(KeyScalar::String(existing.user_id.clone())),
                },
                condition: None,
            });
        }
        self.tables.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    pub(super) fn put_user_row(
        &self,
        row: &IdpUserRow,
        prev: Option<(&IdpUserRow, &str)>,
    ) -> Result<()> {
        let tid = self.table_id()?;
        let condition = Some(user_row_condition(prev.map(|(_, raw)| raw)));
        let payload = serde_json::to_string(row).map_err(Error::backend)?;
        let pk = format!("USER#{}#{}", row.tenant, row.user_id);
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(SK_META.to_owned())),
            (
                "entity_kind".to_owned(),
                AttributeValue::S(KIND_USER.to_owned()),
            ),
            (
                "entity_sk".to_owned(),
                AttributeValue::S(format!("{}#{}", row.tenant, row.user_id)),
            ),
            ("payload".to_owned(), AttributeValue::S(payload)),
        ]);
        if !row.email.is_empty() {
            let email_key = match row.email.split_once('@') {
                Some((local, domain)) => format!("{local}@{}", domain.to_ascii_lowercase()),
                None => row.email.clone(),
            };
            item.insert(
                "gsi_email_pk".to_owned(),
                AttributeValue::S(format!("{}#{email_key}", row.tenant)),
            );
        }
        let check_req = PutItemReq {
            table_id: tid,
            item: item.clone(),
            condition: condition.clone(),
            return_values: ReturnValues::None,
        };
        check_req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;

        let old_pks = prev
            .map(|(row, _)| scim_lookup_pks(row))
            .unwrap_or_default();
        let new_pks = scim_lookup_pks(row);
        let mut actions = Vec::with_capacity(1 + new_pks.len() + old_pks.len());
        actions.push(TransactWriteAction::Put {
            table_id: tid,
            item,
            condition,
        });
        append_scim_lookup_actions(tid, &row.user_id, &new_pks, &old_pks, &mut actions);
        self.tables.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }
}
