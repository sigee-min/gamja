use super::{
    SCIM_SCHEMA_PATCH, SCIM_SCHEMA_USER,
    http::{ScimError, scim_empty, scim_json, validate_scim_id, validate_scim_text},
    idp_store::HistoryKey,
    types::{ScimGroupRecord, ScimPatchRequest, ScimUserInput, ScimUserRecord},
};
use crate::Authority;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use model::{Error, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

impl Authority {
    pub(super) async fn scim_list_users(&self, query: &str) -> Result<Response<Full<Bytes>>> {
        self.scim_list(query, |store, page| {
            store.visit_users(usize::MAX, |batch| {
                page.extend(batch, |u, field, val| match field {
                    "userName" => u.user_name == val,
                    "externalId" => u.external_id.as_deref() == Some(val),
                    _ => false,
                })
            })?;
            let users = page.records();
            let mut memberships = direct_memberships(users);
            if !users.is_empty() {
                store.visit_groups(usize::MAX, |groups| {
                    append_memberships(users, &groups, &mut memberships)
                })?;
            }
            Ok(project_users(users, memberships))
        })
        .await
    }

    pub(super) async fn scim_get_user(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let (user, _) = self
            .with_idp_directory(move |store| store.get_user(&id_owned))
            .await?
            .ok_or(Error::NotFound)?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &single_user_to_scim(&user, &groups))
    }

    pub(super) async fn scim_create_user(
        &self,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        let input: ScimUserInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM User JSON".into()))?;
        validate_scim_text(&input.user_name, 256)?;
        if let Some(ext) = &input.external_id {
            validate_scim_text(ext, 256)?;
        }
        let max_users = self.with_external_auth(|ext| ext.scim.max_users);
        let history = HistoryKey::of(self);
        let Some(record) = self
            .with_idp_directory(move |store| {
                let user_name = input.user_name.clone();
                store.create_user(&history, &user_name, max_users, || {
                    let id = format!("usr_{}", &crate::random(12)?[..12]);
                    input_to_user_record(id, input, crate::now()?)
                })
            })
            .await?
        else {
            return Ok(ScimError::DuplicateUser.response());
        };
        self.finish_scim_mutation().await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(201, &single_user_to_scim(&record, &groups))
    }

    pub(super) async fn scim_replace_user(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let (_, rev) = self
            .with_idp_directory(move |store| store.get_user(&id_owned))
            .await?
            .ok_or(Error::NotFound)?;
        let input: ScimUserInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM User JSON".into()))?;
        validate_scim_text(&input.user_name, 256)?;
        let record = input_to_user_record(id.to_owned(), input, crate::now()?)?;
        let to_store = record.clone();
        let history = HistoryKey::of(self);
        let max_users = self.with_external_auth(|ext| ext.scim.max_users);
        self.with_idp_directory(move |store| {
            store.update_user(&history, &to_store, &rev, max_users)
        })
        .await?;
        self.finish_scim_mutation().await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &single_user_to_scim(&record, &groups))
    }

    pub(super) async fn scim_patch_user(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let (mut record, rev) = self
            .with_idp_directory(move |store| store.get_user(&id_owned))
            .await?
            .ok_or(Error::NotFound)?;
        let patch: ScimPatchRequest = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM PatchOp JSON".into()))?;
        if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == SCIM_SCHEMA_PATCH) {
            return Err(Error::InvalidArgument("invalid SCIM PatchOp schema".into()));
        }
        for op in patch.operations {
            let kind = op.op.to_ascii_lowercase();
            let path = op.path.as_deref().unwrap_or("");
            match (kind.as_str(), path) {
                ("replace" | "add", "") if op.value.is_object() => {
                    if let Some(active) = op.value.get("active").and_then(|v| v.as_bool()) {
                        record.active = active;
                    }
                    if let Some(dn) = op.value.get("displayName").and_then(|v| v.as_str()) {
                        validate_scim_text(dn, 256)?;
                        record.display_name = Some(dn.to_owned());
                    }
                    if let Some(em) = op.value.get("emails").and_then(|v| v.as_array())
                        && let Some(first) = em
                            .first()
                            .and_then(|x| x.get("value"))
                            .and_then(|v| v.as_str())
                    {
                        validate_scim_text(first, 256)?;
                        record.email = Some(first.to_owned());
                    }
                    if let Some(roles) = op.value.get("roles").and_then(|v| v.as_array()) {
                        record.roles = roles
                            .iter()
                            .filter_map(|r| {
                                r.get("value").and_then(|v| v.as_str()).map(str::to_owned)
                            })
                            .take(64)
                            .collect();
                    }
                }
                ("replace" | "add", "active") => {
                    record.active = op
                        .value
                        .as_bool()
                        .ok_or(Error::InvalidArgument("active must be boolean".into()))?;
                }
                ("replace" | "add", "displayName") => {
                    let s = op
                        .value
                        .as_str()
                        .ok_or(Error::InvalidArgument("invalid displayName".into()))?;
                    validate_scim_text(s, 256)?;
                    record.display_name = Some(s.to_owned());
                }
                ("replace" | "add", "roles") => {
                    if let Some(arr) = op.value.as_array() {
                        let next: Vec<String> = arr
                            .iter()
                            .filter_map(|v| {
                                v.as_str()
                                    .or_else(|| v.get("value").and_then(|x| x.as_str()))
                                    .map(str::to_owned)
                            })
                            .take(64)
                            .collect();
                        if kind == "replace" {
                            record.roles = next;
                        } else {
                            for r in next {
                                if !record.roles.contains(&r) && record.roles.len() < 64 {
                                    record.roles.push(r);
                                }
                            }
                        }
                    }
                }
                ("remove", "displayName") => record.display_name = None,
                ("remove", "roles") => record.roles.clear(),
                _ => {
                    return Err(Error::InvalidArgument(
                        "unsupported SCIM user patch operation".into(),
                    ));
                }
            }
        }
        record.updated_at = crate::now()?;
        let to_store = record.clone();
        let history = HistoryKey::of(self);
        let max_users = self.with_external_auth(|ext| ext.scim.max_users);
        self.with_idp_directory(move |store| {
            store.update_user(&history, &to_store, &rev, max_users)
        })
        .await?;
        self.finish_scim_mutation().await?;
        let groups = self.load_all_scim_groups().await?;
        scim_json(200, &single_user_to_scim(&record, &groups))
    }

    /// Block the user, revoke its credentials, then remove the row. Until the row is gone the same
    /// request finishes the remaining work, on any node.
    pub(super) async fn scim_delete_user(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let (id_owned, history, now) = (id.to_owned(), HistoryKey::of(self), crate::now()?);
        let blocked = self
            .with_idp_directory(move |store| store.block_for_removal(&history, &id_owned, now))
            .await;
        // Also without a row: a removal interrupted before its last epoch bump is published here.
        self.finish_scim_mutation().await?;
        let (user, payload) = blocked?.ok_or(Error::NotFound)?;
        self.revoke_for_removal(&user.id).await?;
        self.with_idp_directory(move |store| store.delete_user(&user.id, &payload))
            .await?;
        self.finish_scim_mutation().await?;
        Ok(scim_empty(204))
    }
}

fn input_to_user_record(
    id: String,
    input: ScimUserInput,
    updated_at: u64,
) -> Result<ScimUserRecord> {
    let email = input
        .emails
        .iter()
        .find(|e| e.primary)
        .or_else(|| input.emails.first())
        .map(|e| e.value.clone());
    if let Some(em) = &email {
        validate_scim_text(em, 256)?;
    }
    if let Some(dn) = &input.display_name {
        validate_scim_text(dn, 256)?;
    }
    let groups = input
        .groups
        .into_iter()
        .filter_map(|g| g.display.or(Some(g.value)))
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .take(64)
        .collect();
    let roles = input
        .roles
        .into_iter()
        .map(|r| r.value)
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .take(64)
        .collect();
    Ok(ScimUserRecord {
        id,
        external_id: input.external_id,
        user_name: input.user_name,
        display_name: input.display_name,
        email,
        active: input.active,
        groups,
        roles,
        revocation_gen: 0,
        updated_at,
    })
}

fn project_group_memberships<'a>(
    users: &[ScimUserRecord],
    groups: &'a [ScimGroupRecord],
) -> Vec<Vec<&'a ScimGroupRecord>> {
    // Either a user ID or a userName can match a member value. Keep every matching
    // user position, including when one user's name equals another user's ID.
    let mut users_by_member = HashMap::<&str, Vec<usize>>::new();
    for (index, user) in users.iter().enumerate() {
        users_by_member.entry(&user.id).or_default().push(index);
        if user.user_name != user.id {
            users_by_member
                .entry(&user.user_name)
                .or_default()
                .push(index);
        }
    }
    let mut memberships: Vec<Vec<&ScimGroupRecord>> = vec![Vec::new(); users.len()];
    if users.is_empty() {
        return memberships;
    }
    let mut seen_members = HashSet::new();
    for group in groups {
        seen_members.clear();
        for member in &group.members {
            if let Some(indices) = users_by_member.get(member.value.as_str())
                && seen_members.insert(member.value.as_str())
            {
                for &index in indices {
                    let projected = &mut memberships[index];
                    // Group traversal order is preserved, and a match by both
                    // ID and name emits this group record only once per user.
                    if !projected
                        .last()
                        .is_some_and(|last| std::ptr::eq(*last, group))
                    {
                        projected.push(group);
                    }
                }
            }
        }
    }
    memberships
}

fn users_to_scim(users: &[ScimUserRecord], groups: &[ScimGroupRecord]) -> Vec<Value> {
    let mut memberships = direct_memberships(users);
    append_memberships(users, groups, &mut memberships);
    project_users(users, memberships)
}

fn direct_memberships(users: &[ScimUserRecord]) -> Vec<Vec<Value>> {
    users
        .iter()
        .map(|user| {
            user.groups
                .iter()
                .map(|g| serde_json::json!({"display": g, "value": g}))
                .collect()
        })
        .collect()
}

fn append_memberships(
    users: &[ScimUserRecord],
    groups: &[ScimGroupRecord],
    memberships: &mut [Vec<Value>],
) {
    for ((user, member_of), matched) in users
        .iter()
        .zip(memberships)
        .zip(project_group_memberships(users, groups))
    {
        for g in matched {
            if !user.groups.contains(&g.display_name) {
                member_of.push(serde_json::json!({"value": g.id, "display": g.display_name}));
            }
        }
    }
}

fn single_user_to_scim(user: &ScimUserRecord, groups: &[ScimGroupRecord]) -> Value {
    users_to_scim(std::slice::from_ref(user), groups).remove(0)
}

fn project_users(users: &[ScimUserRecord], memberships: Vec<Vec<Value>>) -> Vec<Value> {
    users
        .iter()
        .zip(memberships)
        .map(|(user, member_of)| user_to_scim(user, member_of))
        .collect()
}

fn user_to_scim(user: &ScimUserRecord, member_of: Vec<Value>) -> Value {
    serde_json::json!({
        "schemas": [SCIM_SCHEMA_USER],
        "id": user.id,
        "externalId": user.external_id,
        "userName": user.user_name,
        "displayName": user.display_name,
        "active": user.active,
        "emails": user.email.as_ref().map(|e| vec![serde_json::json!({"value": e, "primary": true})]).unwrap_or_default(),
        "roles": user.roles.iter().map(|r| serde_json::json!({"value": r})).collect::<Vec<_>>(),
        "groups": member_of,
        "meta": { "resourceType": "User" }
    })
}
