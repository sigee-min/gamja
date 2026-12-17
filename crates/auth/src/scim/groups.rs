use super::{
    SCIM_SCHEMA_GROUP, SCIM_SCHEMA_PATCH,
    http::{ScimError, scim_empty, scim_json, validate_scim_id, validate_scim_text},
    types::{
        ScimGroupInput, ScimGroupMember, ScimGroupMemberInput, ScimGroupRecord, ScimPatchRequest,
    },
};
use crate::Authority;
use bytes::Bytes;
use http_body_util::Full;
use hyper::Response;
use model::{Error, Result};

impl Authority {
    pub(super) async fn scim_list_groups(&self, query: &str) -> Result<Response<Full<Bytes>>> {
        self.scim_list(query, |store, page| {
            store.visit_groups(usize::MAX, |batch| {
                page.extend(batch, |g, field, val| match field {
                    "displayName" => g.display_name == val,
                    "externalId" => g.external_id.as_deref() == Some(val),
                    _ => false,
                })
            })?;
            let groups = page.records();
            Ok(groups.iter().map(group_to_scim).collect())
        })
        .await
    }

    pub(super) async fn scim_get_group(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let (group, _) = self
            .with_idp_directory(move |store| store.get_group(&id_owned))
            .await?
            .ok_or(Error::NotFound)?;
        scim_json(200, &group_to_scim(&group))
    }

    pub(super) async fn scim_create_group(
        &self,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        let input: ScimGroupInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM Group JSON".into()))?;
        validate_scim_text(&input.display_name, 128)?;
        if input.members.len() > 256 {
            return Err(Error::InvalidArgument("too many group members".into()));
        }
        let id = format!("grp_{}", &crate::random(12)?[..12]);
        let record = ScimGroupRecord {
            id,
            external_id: input.external_id,
            display_name: input.display_name,
            members: input.members.into_iter().map(Into::into).collect(),
            updated_at: crate::now()?,
        };
        let max_groups = self.with_external_auth(|ext| ext.scim.max_groups);
        let to_store = record.clone();
        if !self
            .with_idp_directory(move |store| store.create_group(&to_store, max_groups))
            .await?
        {
            return Ok(ScimError::DuplicateGroup.response());
        }
        self.finish_scim_mutation().await?;
        scim_json(201, &group_to_scim(&record))
    }

    pub(super) async fn scim_replace_group(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let (_, rev) = self
            .with_idp_directory(move |store| store.get_group(&id_owned))
            .await?
            .ok_or(Error::NotFound)?;
        let input: ScimGroupInput = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM Group JSON".into()))?;
        validate_scim_text(&input.display_name, 128)?;
        if input.members.len() > 256 {
            return Err(Error::InvalidArgument("too many group members".into()));
        }
        let record = ScimGroupRecord {
            id: id.to_owned(),
            external_id: input.external_id,
            display_name: input.display_name,
            members: input.members.into_iter().map(Into::into).collect(),
            updated_at: crate::now()?,
        };
        let to_store = record.clone();
        self.with_idp_directory(move |store| store.update_group(&to_store, rev.as_deref()))
            .await?;
        self.finish_scim_mutation().await?;
        scim_json(200, &group_to_scim(&record))
    }

    pub(super) async fn scim_patch_group(
        &self,
        id: &str,
        body_bytes: &[u8],
    ) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        let (mut record, rev) = self
            .with_idp_directory(move |store| store.get_group(&id_owned))
            .await?
            .ok_or(Error::NotFound)?;
        let patch: ScimPatchRequest = serde_json::from_slice(body_bytes)
            .map_err(|_| Error::InvalidArgument("invalid SCIM PatchOp JSON".into()))?;
        apply_scim_group_patch(&mut record, patch)?;
        record.updated_at = crate::now()?;
        let to_store = record.clone();
        self.with_idp_directory(move |store| store.update_group(&to_store, rev.as_deref()))
            .await?;
        self.finish_scim_mutation().await?;
        scim_json(200, &group_to_scim(&record))
    }

    pub(super) async fn scim_delete_group(&self, id: &str) -> Result<Response<Full<Bytes>>> {
        validate_scim_id(id)?;
        let id_owned = id.to_owned();
        self.with_idp_directory(move |store| {
            let (_, rev) = store.get_group(&id_owned)?.ok_or(Error::NotFound)?;
            store.delete_group(&id_owned, rev.as_deref())
        })
        .await?;
        self.finish_scim_mutation().await?;
        Ok(scim_empty(204))
    }
}

fn apply_scim_group_patch(record: &mut ScimGroupRecord, patch: ScimPatchRequest) -> Result<()> {
    if !patch.schemas.is_empty() && !patch.schemas.iter().any(|s| s == SCIM_SCHEMA_PATCH) {
        return Err(Error::InvalidArgument("invalid SCIM PatchOp schema".into()));
    }
    for op in patch.operations {
        let kind = op.op.to_ascii_lowercase();
        let path = op.path.as_deref().unwrap_or("");
        if path == "displayName" && matches!(kind.as_str(), "replace" | "add") {
            let s = op
                .value
                .as_str()
                .ok_or(Error::InvalidArgument("invalid displayName".into()))?;
            validate_scim_text(s, 128)?;
            record.display_name = s.to_owned();
            continue;
        }
        if path == "members" || path.is_empty() {
            let members_val = if path == "members" {
                &op.value
            } else if let Some(m) = op.value.get("members") {
                m
            } else {
                return Err(Error::InvalidArgument(
                    "unsupported SCIM group patch".into(),
                ));
            };
            match kind.as_str() {
                "replace" => {
                    let parsed: Vec<ScimGroupMemberInput> =
                        serde_json::from_value(members_val.clone())
                            .map_err(|_| Error::InvalidArgument("invalid SCIM members".into()))?;
                    if parsed.len() > 256 {
                        return Err(Error::InvalidArgument("too many group members".into()));
                    }
                    record.members = parsed.into_iter().map(Into::into).collect();
                }
                "add" => {
                    let parsed: Vec<ScimGroupMemberInput> =
                        serde_json::from_value(members_val.clone())
                            .map_err(|_| Error::InvalidArgument("invalid SCIM members".into()))?;
                    for m in parsed.into_iter().map(ScimGroupMember::from) {
                        if !record.members.iter().any(|e| e.value == m.value)
                            && record.members.len() < 256
                        {
                            record.members.push(m);
                        }
                    }
                }
                "remove" => {
                    if let Some(arr) = members_val.as_array() {
                        let ids: Vec<_> = arr
                            .iter()
                            .filter_map(|v| v.get("value").and_then(|x| x.as_str()))
                            .collect();
                        record.members.retain(|m| !ids.contains(&m.value.as_str()));
                    } else {
                        record.members.clear();
                    }
                }
                _ => return Err(Error::InvalidArgument("unsupported SCIM group op".into())),
            }
            continue;
        }
        if kind == "remove"
            && let Some(inner) = path
                .strip_prefix("members[value eq \"")
                .and_then(|s| s.strip_suffix("\"]"))
        {
            record.members.retain(|m| m.value != inner);
            continue;
        }
        return Err(Error::InvalidArgument(
            "unsupported SCIM group patch path".into(),
        ));
    }
    Ok(())
}

fn group_to_scim(group: &ScimGroupRecord) -> serde_json::Value {
    serde_json::json!({
        "schemas": [SCIM_SCHEMA_GROUP],
        "id": group.id,
        "externalId": group.external_id,
        "displayName": group.display_name,
        "members": group.members,
        "meta": { "resourceType": "Group" }
    })
}
