//! An epoch snapshot of role keys. No identity, principal or decision survives a request.
use super::{AUTHZ_EPOCH_KEY, AuthzStore, decode_json, load_u64_counter, role_key};
use crate::{
    authz::{Authorizer, PageResult, RoleRecord, build_session_principal},
    cas::DEFAULT_CAS_RETRIES,
    identity::Identity,
    sts::trust::{TrustEvalParams, evaluate_role_trust},
};
use arc_swap::ArcSwapOption;
use contracts::{
    authz::{
        BaseOp, CompiledConditionValue, CompiledStatement, ConditionKey, Effect, PolicyKind,
        PrincipalMatcher,
    },
    table::MAX_BATCH_GET_ITEMS,
};
use model::{Error, Result};
use parking_lot::Mutex;
use std::{collections::BTreeMap, sync::Arc};

#[derive(Default)]
pub(super) struct CandidateCache {
    current: ArcSwapOption<Index>,
    rebuild: Mutex<()>,
}

type Selector = (Option<String>, Option<String>);

#[derive(Default)]
struct Index {
    epoch: u64,
    keys: Vec<String>,
    buckets: BTreeMap<Selector, Vec<usize>>,
}

// Only a required literal equality is a necessary condition for an Allow.
// Escapes, variables, IfExists and all other operators stay in the live evaluator.
fn literal(stmt: &CompiledStatement, key: ConditionKey) -> Option<String> {
    stmt.conditions.iter().find_map(|c| {
        if c.key == key
            && c.op.base == BaseOp::StringEquals
            && !c.op.if_exists
            && let [CompiledConditionValue::Template(t)] = c.values.as_slice()
            && !t.raw.contains("${")
        {
            Some(t.raw.clone())
        } else {
            None
        }
    })
}

impl Index {
    fn add(&mut self, auth: &Authorizer, role: RoleRecord) -> Result<()> {
        if !role.enabled {
            return Ok(());
        }
        let doc = auth
            .cache()
            .compile_cached(&role.trust_policy_json, PolicyKind::RoleTrust)?;
        let ordinal = self.keys.len();
        self.keys.push(role_key(&role.namespace, &role.name));
        for stmt in doc.statements.iter().filter(|s| s.effect == Effect::Allow) {
            let subject = literal(stmt, ConditionKey::GamjaSub);
            let issuer = literal(stmt, ConditionKey::GamjaIssuer);
            // Federated principals are alternatives to AWS principals. Provider ARNs
            // also accept scheme-stripped aliases, so never prune those by URL.
            if issuer.is_none()
                && !stmt.negated_principal
                && let Some(PrincipalMatcher::Explicit {
                    gamja_or_aws,
                    federated,
                    ..
                }) = &stmt.principal
                && gamja_or_aws.is_empty()
                && !federated.is_empty()
                && federated
                    .iter()
                    .all(|p| !p.contains(['*', '?']) && !p.contains(":oidc-provider/"))
            {
                for url in federated {
                    self.buckets
                        .entry((Some(url.clone()), subject.clone()))
                        .or_default()
                        .push(ordinal);
                }
            } else {
                self.buckets
                    .entry((issuer, subject))
                    .or_default()
                    .push(ordinal);
            }
        }
        Ok(())
    }

    // Merge the four ordered posting lists, preserving original ties and visiting
    // a role just once even when several statements could match.
    fn candidates<'a>(&'a self, id: &Identity) -> impl Iterator<Item = &'a String> {
        let issuer = Some(id.issuer.clone());
        let sub = Some(id.subject.clone());
        let mut lists = [
            (None, None),
            (issuer.clone(), None),
            (None, sub.clone()),
            (issuer, sub),
        ]
        .map(|key| self.buckets.get(&key).map_or(&[][..], Vec::as_slice));
        std::iter::from_fn(move || {
            let next = *lists.iter().filter_map(|list| list.first()).min()?;
            for list in &mut lists {
                while list.first() == Some(&next) {
                    *list = &list[1..];
                }
            }
            Some(&self.keys[next])
        })
    }
}

// AuthzQuotas uses zero for unlimited. Count every record, including disabled roles.
fn visit_pages<T>(
    limit: u64,
    mut page: impl FnMut(Option<&str>) -> Result<PageResult<T>>,
    mut visit: impl FnMut(T) -> Result<()>,
) -> Result<()> {
    let mut cursor = None;
    let mut seen = 0u64;
    loop {
        let batch = page(cursor.as_deref())?;
        for item in batch.items {
            visit(item)?;
            seen += 1;
            if contracts::authz::quota::reached(limit, seen) {
                return Ok(());
            }
        }
        cursor = batch.next_cursor;
        if cursor.is_none() {
            return Ok(());
        }
    }
}

impl AuthzStore {
    fn build_index(&self, auth: &Authorizer, epoch: u64) -> Result<Index> {
        let mut index = Index {
            epoch,
            ..Index::default()
        };
        let size = self.effective_page_limit(128);
        visit_pages(
            self.quotas.max_namespaces,
            |c| self.list_namespaces(c, size),
            |ns| {
                visit_pages(
                    self.quotas.max_roles_per_namespace,
                    |c| self.list_roles(&ns.namespace, c, size),
                    |role| index.add(auth, role),
                )
            },
        )?;
        Ok(index)
    }

    pub(crate) fn select_external_role(
        &self,
        auth: &Authorizer,
        id: &Identity,
        action: &str,
    ) -> Result<Option<RoleRecord>> {
        self.external_roles.resolve(
            || Ok(load_u64_counter(&self.authz, AUTHZ_EPOCH_KEY)?.0),
            |epoch| self.build_index(auth, epoch),
            |index| {
                let now = crate::now()?;
                self.select_candidates(index, |role| trusted(auth, role, id, action, now), id)
            },
        )
    }

    fn select_candidates(
        &self,
        index: &Index,
        mut allows: impl FnMut(&RoleRecord) -> Result<bool>,
        id: &Identity,
    ) -> Result<Option<RoleRecord>> {
        let mut keys = index.candidates(id).cloned();
        let mut selected = None;
        loop {
            let batch: Vec<_> = keys.by_ref().take(MAX_BATCH_GET_ITEMS).collect();
            if batch.is_empty() {
                return Ok(selected);
            }
            let rows = self.authz.load_batch(&batch)?;
            for key in batch {
                let Some(raw) = rows.get(&key) else { continue };
                let role: RoleRecord = decode_json(raw)?;
                if role_key(&role.namespace, &role.name) != key {
                    return Err(Error::Corruption("external role key mismatch".into()));
                }
                if role.enabled && allows(&role)? {
                    if role.allow_console_admin {
                        return Ok(Some(role));
                    }
                    selected.get_or_insert(role);
                }
            }
        }
    }
}

fn trusted(
    auth: &Authorizer,
    role: &RoleRecord,
    id: &Identity,
    action: &str,
    now_secs: u64,
) -> Result<bool> {
    let arn = role.arn();
    let principal = build_session_principal(id, &arn, &role.namespace, &role.name)?;
    Ok(evaluate_role_trust(
        auth,
        role,
        &principal,
        &TrustEvalParams {
            action,
            role_arn: &arn,
            now_secs,
            request_tags: &BTreeMap::new(),
            external_id: None,
            email_verified: None,
            require_tag_session: false,
        },
    )
    .is_ok())
}

impl CandidateCache {
    fn resolve<T>(
        &self,
        mut epoch: impl FnMut() -> Result<u64>,
        mut build: impl FnMut(u64) -> Result<Index>,
        mut select: impl FnMut(&Index) -> Result<T>,
    ) -> Result<T> {
        for _ in 0..DEFAULT_CAS_RETRIES {
            let version = epoch()?;
            let matching = || self.current.load_full().filter(|i| i.epoch == version);
            let index = if let Some(index) = matching() {
                index
            } else {
                let _guard = self.rebuild.lock();
                if let Some(index) = matching() {
                    index
                } else {
                    if epoch()? != version {
                        continue;
                    }
                    let index = Arc::new(build(version)?);
                    if epoch()? != version {
                        continue;
                    }
                    self.current.store(Some(index.clone()));
                    index
                }
            };
            let result = select(&index)?;
            if epoch()? == version {
                return Ok(result);
            }
        }
        Err(Error::Unauthorized)
    }
}

#[test]
fn role_limit_counts_disabled_rows_and_resets_per_namespace() -> Result<()> {
    for (limit, expected) in [(1, vec![]), (2, vec![1, 2]), (0, vec![1, 1, 2, 2])] {
        let mut enabled = Vec::new();
        for ns in [0, 1, 2] {
            visit_pages(
                limit,
                |cursor| {
                    Ok(match (ns, cursor) {
                        (0, _) => PageResult {
                            items: vec![],
                            next_cursor: None,
                        },
                        (_, None) => PageResult {
                            items: vec![false, true],
                            next_cursor: Some("next".into()),
                        },
                        (_, Some(_)) => PageResult {
                            items: vec![true],
                            next_cursor: None,
                        },
                    })
                },
                |active| {
                    if active {
                        enabled.push(ns);
                    }
                    Ok(())
                },
            )?;
        }
        assert_eq!(enabled, expected);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
