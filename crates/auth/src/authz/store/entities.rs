//! Policy, Role, Bucket Resource Policy CRUD, bundle resolution, and cursor-paginated listing.

use super::{AuthzStore, decode_json, encode_json, ns_counts_key, ns_key, policy_key, role_key};
use crate::authz::types::{
    ActorAuthority, MAX_ATTACHED_POLICIES, MAX_SESSION_SECS, MIN_SESSION_SECS, ManagedPolicyRecord,
    NamespaceCounts, NamespaceRecord, PolicyInput, PolicyRef, ResolvedRoleBundle, RoleRecord,
    RoleUpsertInput, UpsertPolicyInput, UpsertRoleInput, validate_optional_text,
};
use crate::cas::CasStep;
use crate::table_store::{AuthRecordMutation, RecordCondition};
use contracts::authz::{
    PolicyKind, canonical_role_key, validate_namespace, validate_policy_name, validate_role_name,
};
use model::{ChunkId, Error, Result, time::now_secs};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

impl AuthzStore {
    /// Create or update a managed IAM policy (`authz/v1/ns/<ns>/policy/<name>`).
    pub fn upsert_policy(
        &self,
        actor: &ActorAuthority,
        input: UpsertPolicyInput,
    ) -> Result<(ManagedPolicyRecord, u64)> {
        self.upsert_policy_with_policy(
            actor,
            input.namespace,
            input.name,
            input.description,
            PolicyInput::Raw(input.policy_json),
        )
    }

    pub(crate) fn upsert_policy_with_policy(
        &self,
        actor: &ActorAuthority,
        namespace: String,
        name: String,
        description: Option<String>,
        policy: PolicyInput,
    ) -> Result<(ManagedPolicyRecord, u64)> {
        let plan = self.plan_upsert_policy(actor, namespace, name, description, policy)?;
        self.commit_policy_cas_epoch("authz policy CAS contention", plan)
    }

    pub(in crate::authz) fn plan_upsert_policy<'a>(
        &'a self,
        actor: &ActorAuthority,
        namespace: String,
        name: String,
        description: Option<String>,
        policy: PolicyInput,
    ) -> Result<impl Fn() -> Result<CasStep<(ManagedPolicyRecord, u64)>> + 'a> {
        validate_namespace(&namespace)?;
        validate_policy_name(&name)?;
        if !actor.can_mutate_namespace(&namespace) {
            return Err(Error::Unauthorized);
        }
        validate_optional_text(description.as_deref(), 512, "invalid description")?;
        let policy_json = policy.into_validated_json(PolicyKind::Managed)?;

        let pkey = policy_key(&namespace, &name);
        let ckey = ns_counts_key(&namespace);
        let now = now_secs();

        Ok(move || {
            let existing = self.load_json_with_raw::<ManagedPolicyRecord>(&self.authz, &pkey)?;
            let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;

            if let Some((mut prev, prev_raw)) = existing {
                prev.description = description.clone();
                prev.policy_json = policy_json.clone();
                prev.version = prev.version.saturating_add(1);
                prev.updated_at = now;
                return Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            pkey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&prev_raw)),
                            encode_json(&prev)?,
                        )
                        .with_epoch(next_epoch),
                        epoch_mut,
                    ],
                    output: (prev, next_epoch),
                });
            }

            let Some((mut counts, counts_raw)) =
                self.load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
            else {
                return Err(Error::NotFound);
            };
            if contracts::authz::quota::reached(
                self.quotas.max_policies_per_namespace,
                counts.policies,
            ) {
                return Err(Error::ResourceExhausted(
                    "authz policy quota exceeded for namespace".into(),
                ));
            }
            counts.policies = counts
                .policies
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("policy counter overflow".into()))?;
            let record = ManagedPolicyRecord {
                namespace: namespace.clone(),
                name: name.clone(),
                description: description.clone(),
                policy_json: policy_json.clone(),
                version: 1,
                created_at: now,
                updated_at: now,
            };
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        ckey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                        encode_json(&counts)?,
                    ),
                    AuthRecordMutation::put(
                        pkey.clone(),
                        RecordCondition::Missing,
                        encode_json(&record)?,
                    )
                    .with_epoch(next_epoch),
                    epoch_mut,
                ],
                output: (record, next_epoch),
            })
        })
    }

    pub fn get_policy(&self, ns: &str, name: &str) -> Result<Option<ManagedPolicyRecord>> {
        validate_namespace(ns)?;
        validate_policy_name(name)?;
        self.load_json(&policy_key(ns, name))
    }

    pub fn delete_policy(&self, actor: &ActorAuthority, ns: &str, name: &str) -> Result<u64> {
        let plan = self.plan_delete_policy(actor, ns, name)?;
        self.commit_policy_cas_epoch("authz policy delete contention", plan)
    }

    pub(in crate::authz) fn plan_delete_policy<'a>(
        &'a self,
        actor: &ActorAuthority,
        ns: &str,
        name: &str,
    ) -> Result<impl Fn() -> Result<CasStep<u64>> + 'a> {
        validate_namespace(ns)?;
        validate_policy_name(name)?;
        if !actor.can_mutate_namespace(ns) {
            return Err(Error::Unauthorized);
        }
        let pkey = policy_key(ns, name);
        let ckey = ns_counts_key(ns);

        Ok(move || {
            let Some((_, raw)) =
                self.load_json_with_raw::<ManagedPolicyRecord>(&self.authz, &pkey)?
            else {
                return Err(Error::NotFound);
            };
            let (mut counts, counts_raw) = self
                .load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
                .ok_or_else(|| Error::Corruption("missing namespace counts".into()))?;
            counts.policies = counts
                .policies
                .checked_sub(1)
                .ok_or_else(|| Error::Corruption("policy counter underflow".into()))?;
            let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        ckey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                        encode_json(&counts)?,
                    ),
                    AuthRecordMutation::delete(
                        pkey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    ),
                    epoch_mut,
                ],
                output: next_epoch,
            })
        })
    }

    pub(in crate::authz) fn validate_and_normalize_role_refs(
        &self,
        actor: &ActorAuthority,
        namespace: &str,
        attached_policies: &[String],
        permission_boundary: Option<&str>,
    ) -> Result<(Vec<String>, Option<String>)> {
        if attached_policies.len() > MAX_ATTACHED_POLICIES {
            return Err(Error::InvalidArgument(
                "role attached_policies exceeds limit of 20".into(),
            ));
        }
        let mut attached = Vec::with_capacity(attached_policies.len());
        for raw_ref in attached_policies {
            let pref = PolicyRef::parse(raw_ref, namespace)?;
            if !actor.can_attach_policy(namespace, &pref.namespace, &pref.name) {
                return Err(Error::Unauthorized);
            }
            if self
                .authz
                .load(&policy_key(&pref.namespace, &pref.name))?
                .is_none()
            {
                return Err(Error::InvalidArgument(
                    format!(
                        "referenced managed policy '{}' not found",
                        pref.canonical_string()
                    )
                    .into(),
                ));
            }
            let canon = pref.canonical_string();
            if !attached.contains(&canon) {
                attached.push(canon);
            }
        }
        let boundary = if let Some(raw_pb) = permission_boundary {
            let pref = PolicyRef::parse(raw_pb, namespace)?;
            if !actor.can_attach_policy(namespace, &pref.namespace, &pref.name) {
                return Err(Error::Unauthorized);
            }
            if self
                .authz
                .load(&policy_key(&pref.namespace, &pref.name))?
                .is_none()
            {
                return Err(Error::InvalidArgument(
                    format!(
                        "referenced permission_boundary '{}' not found",
                        pref.canonical_string()
                    )
                    .into(),
                ));
            }
            Some(pref.canonical_string())
        } else {
            None
        };
        Ok((attached, boundary))
    }

    /// Create or update an IAM Role (`authz/v1/ns/<ns>/role/<name>`).
    pub fn upsert_role(
        &self,
        actor: &ActorAuthority,
        input: UpsertRoleInput,
    ) -> Result<(RoleRecord, u64)> {
        self.upsert_role_with_policies(actor, input.into())
    }

    pub(crate) fn upsert_role_with_policies(
        &self,
        actor: &ActorAuthority,
        input: RoleUpsertInput,
    ) -> Result<(RoleRecord, u64)> {
        let plan = self.plan_upsert_role(actor, input)?;
        self.commit_policy_cas_epoch("authz role CAS contention", plan)
    }

    pub(in crate::authz) fn plan_upsert_role<'a>(
        &'a self,
        actor: &ActorAuthority,
        input: RoleUpsertInput,
    ) -> Result<impl Fn() -> Result<CasStep<(RoleRecord, u64)>> + 'a> {
        validate_namespace(&input.namespace)?;
        validate_role_name(&input.name)?;
        if !actor.can_mutate_namespace(&input.namespace) {
            return Err(Error::Unauthorized);
        }
        validate_optional_text(input.description.as_deref(), 512, "invalid description")?;
        if !(MIN_SESSION_SECS..=MAX_SESSION_SECS).contains(&input.max_session_secs) {
            return Err(Error::InvalidArgument(
                "role max_session_secs must be within 300..=43200".into(),
            ));
        }
        let trust_policy_json = input
            .trust_policy
            .into_validated_json(PolicyKind::RoleTrust)?;
        let inline_policy_json = input
            .inline_policy
            .map(|p| p.into_validated_json(PolicyKind::Inline))
            .transpose()?;
        let (attached_policies, permission_boundary) = self.validate_and_normalize_role_refs(
            actor,
            &input.namespace,
            &input.attached_policies,
            input.permission_boundary.as_deref(),
        )?;

        let rkey = role_key(&input.namespace, &input.name);
        let ckey = ns_counts_key(&input.namespace);
        let now = now_secs();

        Ok(move || {
            let existing = self.load_json_with_raw::<RoleRecord>(&self.authz, &rkey)?;
            let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;

            if let Some((mut prev, prev_raw)) = existing {
                prev.description = input.description.clone();
                prev.trust_policy_json = trust_policy_json.clone();
                prev.attached_policies = attached_policies.clone();
                prev.inline_policy_json = inline_policy_json.clone();
                prev.permission_boundary = permission_boundary.clone();
                prev.max_session_secs = input.max_session_secs;
                prev.allow_console_admin = input.allow_console_admin;
                prev.enabled = input.enabled;
                prev.updated_at = now;
                return Ok(CasStep::Apply {
                    changes: vec![
                        AuthRecordMutation::put(
                            rkey.clone(),
                            RecordCondition::Revision(ChunkId::from_bytes(&prev_raw)),
                            encode_json(&prev)?,
                        )
                        .with_epoch(next_epoch),
                        epoch_mut,
                    ],
                    output: (prev, next_epoch),
                });
            }

            let Some((mut counts, counts_raw)) =
                self.load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
            else {
                return Err(Error::NotFound);
            };
            if contracts::authz::quota::reached(self.quotas.max_roles_per_namespace, counts.roles) {
                return Err(Error::ResourceExhausted(
                    "authz role quota exceeded for namespace".into(),
                ));
            }
            counts.roles = counts
                .roles
                .checked_add(1)
                .ok_or_else(|| Error::Corruption("role counter overflow".into()))?;
            let record = RoleRecord {
                namespace: input.namespace.clone(),
                name: input.name.clone(),
                description: input.description.clone(),
                trust_policy_json: trust_policy_json.clone(),
                attached_policies: attached_policies.clone(),
                inline_policy_json: inline_policy_json.clone(),
                permission_boundary: permission_boundary.clone(),
                max_session_secs: input.max_session_secs,
                allow_console_admin: input.allow_console_admin,
                enabled: input.enabled,
                created_at: now,
                updated_at: now,
            };
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        ckey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                        encode_json(&counts)?,
                    ),
                    AuthRecordMutation::put(
                        rkey.clone(),
                        RecordCondition::Missing,
                        encode_json(&record)?,
                    )
                    .with_epoch(next_epoch),
                    epoch_mut,
                ],
                output: (record, next_epoch),
            })
        })
    }

    pub fn get_role(&self, ns: &str, name: &str) -> Result<Option<RoleRecord>> {
        validate_namespace(ns)?;
        validate_role_name(name)?;
        self.load_json(&role_key(ns, name))
    }

    /// O(1) role resolution accepting `arn:{aws,gamja}:iam::<ns|000000000000>:role/<name>`.
    pub fn resolve_role_by_arn(&self, role_arn: &str) -> Result<Option<RoleRecord>> {
        let (ns, name) = canonical_role_key(role_arn)?;
        self.get_role(&ns, &name)
    }

    pub fn delete_role(&self, actor: &ActorAuthority, ns: &str, name: &str) -> Result<u64> {
        let plan = self.plan_delete_role(actor, ns, name)?;
        self.commit_policy_cas_epoch("authz role delete contention", plan)
    }

    pub(in crate::authz) fn plan_delete_role<'a>(
        &'a self,
        actor: &ActorAuthority,
        ns: &str,
        name: &str,
    ) -> Result<impl Fn() -> Result<CasStep<u64>> + 'a> {
        validate_namespace(ns)?;
        validate_role_name(name)?;
        if !actor.can_mutate_namespace(ns) {
            return Err(Error::Unauthorized);
        }
        let rkey = role_key(ns, name);
        let ckey = ns_counts_key(ns);

        Ok(move || {
            let Some((_, raw)) = self.load_json_with_raw::<RoleRecord>(&self.authz, &rkey)? else {
                return Err(Error::NotFound);
            };
            let (mut counts, counts_raw) = self
                .load_json_with_raw::<NamespaceCounts>(&self.authz, &ckey)?
                .ok_or_else(|| Error::Corruption("missing namespace counts".into()))?;
            counts.roles = counts
                .roles
                .checked_sub(1)
                .ok_or_else(|| Error::Corruption("role counter underflow".into()))?;
            let (next_epoch, epoch_mut) = self.bump_epoch_mutation()?;
            Ok(CasStep::Apply {
                changes: vec![
                    AuthRecordMutation::put(
                        ckey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&counts_raw)),
                        encode_json(&counts)?,
                    ),
                    AuthRecordMutation::delete(
                        rkey.clone(),
                        RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                    ),
                    epoch_mut,
                ],
                output: next_epoch,
            })
        })
    }

    /// Resolve a role and all attached policies, permission boundary, and authoring namespace boundaries.
    pub fn load_role_bundle(&self, ns: &str, name: &str) -> Result<Option<ResolvedRoleBundle>> {
        let Some(role) = self.get_role(ns, name)? else {
            return Ok(None);
        };
        validate_namespace(&role.namespace)?;

        let mut attached_keys = Vec::with_capacity(role.attached_policies.len());
        let mut policy_keys = Vec::with_capacity(
            role.attached_policies.len() + usize::from(role.permission_boundary.is_some()),
        );
        for raw_ref in &role.attached_policies {
            let pref = PolicyRef::parse(raw_ref, &role.namespace)?;
            let pkey = policy_key(&pref.namespace, &pref.name);
            attached_keys.push(pkey.clone());
            policy_keys.push(pkey);
        }
        let pb_key = if let Some(ref pb_ref) = role.permission_boundary {
            let pref = PolicyRef::parse(pb_ref, &role.namespace)?;
            let pkey = policy_key(&pref.namespace, &pref.name);
            policy_keys.push(pkey.clone());
            Some(pkey)
        } else {
            None
        };

        let policy_raw = self.authz.load_batch(&policy_keys)?;
        let mut attached_policies = Vec::with_capacity(attached_keys.len());
        let mut required_namespaces = BTreeSet::new();
        required_namespaces.insert(role.namespace.as_str());

        for pkey in &attached_keys {
            if let Some(raw) = policy_raw.get(pkey) {
                let pol: ManagedPolicyRecord = decode_json(raw)?;
                attached_policies.push(pol);
            }
        }
        for pol in &attached_policies {
            required_namespaces.insert(pol.namespace.as_str());
        }

        let permission_boundary = match pb_key.as_ref().and_then(|key| policy_raw.get(key)) {
            Some(raw) => Some(decode_json::<ManagedPolicyRecord>(raw)?),
            None => None,
        };

        let mut ns_entries = Vec::with_capacity(required_namespaces.len());
        let mut ns_keys = Vec::with_capacity(required_namespaces.len());
        for required_ns in required_namespaces {
            validate_namespace(required_ns)?;
            let nkey = ns_key(required_ns);
            ns_entries.push((required_ns, nkey.clone()));
            ns_keys.push(nkey);
        }

        let ns_raw = self.authz.load_batch(&ns_keys)?;
        let mut boundaries: BTreeMap<String, Arc<NamespaceRecord>> = BTreeMap::new();
        for (required_ns, nkey) in ns_entries {
            if let Some(raw) = ns_raw.get(&nkey) {
                let rec: NamespaceRecord = decode_json(raw)?;
                boundaries.insert(required_ns.to_owned(), Arc::new(rec));
            }
        }

        Ok(Some(ResolvedRoleBundle {
            role,
            attached_policies,
            permission_boundary,
            namespace_boundaries: boundaries,
        }))
    }

    pub(crate) fn load_ns_boundary_cached(
        &self,
        ns: &str,
        out: &mut BTreeMap<String, Arc<NamespaceRecord>>,
    ) -> Result<()> {
        if out.contains_key(ns) {
            return Ok(());
        }
        if let Some(rec) = self.get_namespace(ns)? {
            out.insert(ns.to_owned(), Arc::new(rec));
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "entities_tests.rs"]
mod tests;

#[cfg(test)]
#[test]
fn policy_plan_is_inert_and_a_lost_epoch_race_cannot_charge_quota() -> Result<()> {
    use crate::authz::UpsertNamespaceInput;
    use contracts::authz::AuthzQuotas;
    let store = AuthzStore::new(
        crate::test_support::mem_tables(),
        AuthzQuotas {
            max_policies_per_namespace: 1,
            ..Default::default()
        },
    )?;
    let root = ActorAuthority::root();
    let namespace = |ns: &str| UpsertNamespaceInput {
        namespace: ns.into(),
        display_name: None,
        description: None,
        boundary_policy_json: None,
    };
    let (_, initial) = store.upsert_namespace(&root, namespace("alpha"))?;
    let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#;
    let plan = store.plan_upsert_policy(
        &root,
        "alpha".into(),
        "reader".into(),
        None,
        PolicyInput::Raw(policy.into()),
    )?;
    let CasStep::Apply { changes, .. } = plan()? else {
        panic!("expected conditional create")
    };
    assert_eq!(changes.len(), 3);
    assert!(store.get_policy("alpha", "reader")?.is_none());
    assert_eq!(store.local_epochs_handle().load_pair().0, initial);
    assert_eq!(store.epoch()?, initial);
    let (_, winner) = store.upsert_namespace(&root, namespace("beta"))?;
    assert!(matches!(
        store.authz.apply(&changes),
        Err(Error::Conflict(_))
    ));
    assert!(store.get_policy("alpha", "reader")?.is_none());
    assert_eq!(store.epoch()?, winner);
    assert_eq!(store.local_epochs_handle().load_pair().0, winner);
    let (_, next) = store.commit_policy_cas_epoch("test contention", plan)?;
    assert_eq!(next, winner + 1);
    assert_eq!(store.local_epochs_handle().load_pair().0, next);
    Ok(())
}
