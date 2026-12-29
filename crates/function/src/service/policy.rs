//! Resource-based IAM policy operations (`AddPermission`, `GetPolicy`, `RemovePermission`).

use super::{COMMIT_ATTEMPTS, FunctionService, update_in_progress};
use crate::{
    aws::{
        error::{FunctionError, FunctionResult},
        policy_router::{AddPermissionRequest, AddPermissionResponse, GetPolicyResponse},
        validation::{FunctionTarget, Qualifier, function_arn},
    },
    ports::FunctionRuntime,
    record::{FunctionPolicyRecord, VersionRef},
};
use contracts::authz::{Arn, POLICY_VERSION, PolicyKind, compile_policy, parse_arn};
use model::time::now_ms;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const MAX_STATEMENT_ID_LEN: usize = 100;
const MAX_POLICY_DOC_BYTES: usize = 20 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct PolicyDocument {
    version: String,
    id: String,
    statement: Vec<Value>,
}

impl Default for PolicyDocument {
    fn default() -> Self {
        Self {
            version: POLICY_VERSION.to_owned(),
            id: "default".to_owned(),
            statement: Vec::new(),
        }
    }
}

impl<R: FunctionRuntime> FunctionService<R> {
    pub(crate) async fn add_permission(
        &self,
        ns: &str,
        target: &FunctionTarget,
        request: AddPermissionRequest,
    ) -> FunctionResult<AddPermissionResponse> {
        let qualifier = policy_qualifier_key(target)?;
        validate_statement_id(&request.statement_id)?;
        validate_action(&request.action)?;
        validate_principal(&request.principal)?;
        validate_optional_field(request.source_arn.as_deref(), "SourceArn", 2048)?;
        validate_optional_field(request.source_account.as_deref(), "SourceAccount", 128)?;

        self.resolve(ns, target).await?;
        let resource_arn = function_arn(
            &self.region,
            ns,
            &target.name,
            target
                .qualifier
                .as_ref()
                .map(|q| q as &dyn std::fmt::Display),
        );
        let statement = build_statement(&request, &resource_arn.to_gamja_arn());
        let mut wire_statement = statement.clone();
        render_resource(&mut wire_statement, &resource_arn)?;
        let statement_json = serde_json::to_string(&wire_statement)
            .map_err(|e| FunctionError::Service(format!("serialize policy statement: {e}")))?;

        for _ in 0..COMMIT_ATTEMPTS {
            let current = self
                .metadata
                .get_function_policy(ns, &target.name, &qualifier)
                .await?;
            let (mut doc, expected_rev) = match (&request.revision_id, current) {
                (Some(expected), Some(rec)) => {
                    rec.check_revision(expected)?;
                    (parse_policy_doc(&rec.policy_json)?, Some(rec.revision_id))
                }
                (Some(expected), None) => {
                    return Err(FunctionError::PreconditionFailed(format!(
                        "The RevisionId provided ({expected}) does not match the latest RevisionId."
                    )));
                }
                (None, Some(rec)) => (parse_policy_doc(&rec.policy_json)?, Some(rec.revision_id)),
                (None, None) => (PolicyDocument::default(), None),
            };

            if doc.statement.iter().any(|s| {
                s.get("Sid")
                    .and_then(Value::as_str)
                    .is_some_and(|sid| sid == request.statement_id)
            }) {
                return Err(FunctionError::ResourceConflict(format!(
                    "The statement id ({}) provided already exists. Please provide a new statement id, or remove the existing statement.",
                    request.statement_id
                )));
            }

            doc.statement.push(statement.clone());
            let policy_json = serde_json::to_string(&doc)
                .map_err(|e| FunctionError::Service(format!("serialize policy document: {e}")))?;
            if policy_json.len() > MAX_POLICY_DOC_BYTES {
                return Err(FunctionError::invalid(
                    "The final policy size is bigger than the limit (20480).",
                ));
            }
            compile_policy(&policy_json, PolicyKind::Resource).map_err(|e| {
                FunctionError::invalid(format!("Invalid function resource policy: {e}"))
            })?;

            let record = FunctionPolicyRecord {
                namespace: ns.to_owned(),
                function_name: target.name.clone(),
                qualifier: qualifier.clone(),
                policy_json,
                revision_id: crate::new_uuid_v4()?,
                last_modified_ms: now_ms(),
            };
            match self
                .metadata
                .put_function_policy(record, expected_rev.as_deref())
                .await
            {
                Ok(_) => {
                    return Ok(AddPermissionResponse {
                        statement: statement_json,
                    });
                }
                Err(FunctionError::PreconditionFailed(_)) if request.revision_id.is_none() => {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
        Err(update_in_progress(&target.name))
    }

    pub(crate) async fn get_policy(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<GetPolicyResponse> {
        let qualifier = policy_qualifier_key(target)?;
        self.resolve(ns, target).await?;
        let record = self
            .metadata
            .get_function_policy(ns, &target.name, &qualifier)
            .await?
            .ok_or_else(|| {
                FunctionError::ResourceNotFound("The resource you requested does not exist.".into())
            })?;
        let resource_arn = function_arn(
            &self.region,
            ns,
            &target.name,
            target
                .qualifier
                .as_ref()
                .map(|q| q as &dyn std::fmt::Display),
        );
        let mut doc = parse_policy_doc(&record.policy_json)?;
        for statement in &mut doc.statement {
            render_resource(statement, &resource_arn)?;
        }
        Ok(GetPolicyResponse {
            policy: serde_json::to_string(&doc)
                .map_err(|e| FunctionError::Service(format!("serialize policy document: {e}")))?,
            revision_id: record.revision_id,
        })
    }

    pub(crate) async fn remove_permission(
        &self,
        ns: &str,
        target: &FunctionTarget,
        statement_id: &str,
        revision_id: Option<&str>,
    ) -> FunctionResult<()> {
        let qualifier = policy_qualifier_key(target)?;
        validate_statement_id(statement_id)?;
        self.resolve(ns, target).await?;

        for _ in 0..COMMIT_ATTEMPTS {
            let current = self
                .metadata
                .get_function_policy(ns, &target.name, &qualifier)
                .await?
                .ok_or_else(|| {
                    FunctionError::ResourceNotFound(
                        "The resource you requested does not exist.".into(),
                    )
                })?;
            if let Some(expected) = revision_id {
                current.check_revision(expected)?;
            }
            let mut doc = parse_policy_doc(&current.policy_json)?;
            let before = doc.statement.len();
            doc.statement.retain(|s| {
                s.get("Sid")
                    .and_then(Value::as_str)
                    .is_none_or(|sid| sid != statement_id)
            });
            if doc.statement.len() == before {
                return Err(FunctionError::ResourceNotFound(format!(
                    "Statement {statement_id} is not found in resource policy."
                )));
            }

            let commit = if doc.statement.is_empty() {
                self.metadata
                    .delete_function_policy(ns, &target.name, &qualifier, &current.revision_id)
                    .await
            } else {
                let policy_json = serde_json::to_string(&doc).map_err(|e| {
                    FunctionError::Service(format!("serialize policy document: {e}"))
                })?;
                let record = FunctionPolicyRecord {
                    namespace: ns.to_owned(),
                    function_name: target.name.clone(),
                    qualifier: qualifier.clone(),
                    policy_json,
                    revision_id: crate::new_uuid_v4()?,
                    last_modified_ms: now_ms(),
                };
                self.metadata
                    .put_function_policy(record, Some(&current.revision_id))
                    .await
                    .map(|_| ())
            };
            match commit {
                Ok(()) => return Ok(()),
                Err(FunctionError::PreconditionFailed(_)) if revision_id.is_none() => continue,
                Err(err) => return Err(err),
            }
        }
        Err(update_in_progress(&target.name))
    }

    /// Fetch the stored resource policy JSON (if any) applicable to `target` for authorization.
    pub async fn get_effective_policy_json(
        &self,
        ns: &str,
        target: &FunctionTarget,
    ) -> FunctionResult<Option<String>> {
        let qualifier = match target.qualifier.as_ref() {
            None | Some(Qualifier::Version(VersionRef::Latest)) => String::new(),
            Some(Qualifier::Version(VersionRef::Published(v))) => v.to_string(),
            Some(Qualifier::Alias(alias)) => alias.clone(),
        };
        Ok(self
            .metadata
            .get_function_policy(ns, &target.name, &qualifier)
            .await?
            .map(|r| r.policy_json))
    }
}

fn policy_qualifier_key(target: &FunctionTarget) -> FunctionResult<String> {
    match target.qualifier.as_ref() {
        None => Ok(String::new()),
        Some(Qualifier::Version(VersionRef::Latest)) => Err(FunctionError::invalid(
            "We currently do not support adding policies for $LATEST.",
        )),
        Some(Qualifier::Version(VersionRef::Published(v))) => Ok(v.to_string()),
        Some(Qualifier::Alias(alias)) => Ok(alias.clone()),
    }
}

fn validate_statement_id(sid: &str) -> FunctionResult<()> {
    if sid.is_empty()
        || sid.len() > MAX_STATEMENT_ID_LEN
        || !sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(FunctionError::invalid(
            "StatementId must be 1-100 characters matching [a-zA-Z0-9-_]+",
        ));
    }
    Ok(())
}

fn validate_action(action: &str) -> FunctionResult<()> {
    let trimmed = action.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || trimmed.chars().any(char::is_control)
        || !trimmed
            .split_once(':')
            .is_some_and(|(svc, op)| svc.eq_ignore_ascii_case("lambda") && !op.is_empty())
    {
        return Err(FunctionError::invalid(
            "Action must be a valid lambda:* IAM action",
        ));
    }
    Ok(())
}

fn validate_principal(principal: &str) -> FunctionResult<()> {
    let trimmed = principal.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(FunctionError::invalid(
            "Principal must be a non-empty string",
        ));
    }
    Ok(())
}

fn validate_optional_field(
    value: Option<&str>,
    name: &'static str,
    max_len: usize,
) -> FunctionResult<()> {
    if let Some(v) = value
        && (v.is_empty() || v.len() > max_len || v.chars().any(char::is_control))
    {
        return Err(FunctionError::invalid(format!(
            "{name} must be 1-{max_len} printable characters"
        )));
    }
    Ok(())
}

fn build_statement(request: &AddPermissionRequest, resource_arn: &str) -> Value {
    let mut stmt = Map::new();
    stmt.insert("Sid".into(), Value::String(request.statement_id.clone()));
    stmt.insert("Effect".into(), Value::String("Allow".into()));

    let principal_val = if request.principal == "*" {
        Value::String("*".into())
    } else if request.principal.contains('.') && !request.principal.starts_with("arn:") {
        let mut p = Map::new();
        p.insert("Service".into(), Value::String(request.principal.clone()));
        Value::Object(p)
    } else {
        let mut p = Map::new();
        p.insert("AWS".into(), Value::String(request.principal.clone()));
        Value::Object(p)
    };
    stmt.insert("Principal".into(), principal_val);
    stmt.insert("Action".into(), Value::String(request.action.clone()));
    stmt.insert("Resource".into(), Value::String(resource_arn.to_owned()));

    let mut cond = Map::new();
    if let Some(ref source_arn) = request.source_arn {
        let mut arn_like = Map::new();
        arn_like.insert("AWS:SourceArn".into(), Value::String(source_arn.clone()));
        cond.insert("ArnLike".into(), Value::Object(arn_like));
    }
    if let Some(ref source_account) = request.source_account {
        let mut str_eq = Map::new();
        str_eq.insert(
            "AWS:SourceAccount".into(),
            Value::String(source_account.clone()),
        );
        cond.insert("StringEquals".into(), Value::Object(str_eq));
    }
    if !cond.is_empty() {
        stmt.insert("Condition".into(), Value::Object(cond));
    }
    Value::Object(stmt)
}

fn parse_policy_doc(json: &str) -> FunctionResult<PolicyDocument> {
    serde_json::from_str(json)
        .map_err(|e| FunctionError::Service(format!("corrupt stored function policy: {e}")))
}

/// Only generated function Resources are translated; caller-supplied Principals and
/// SourceArn conditions retain their original spelling.
fn render_resource(statement: &mut Value, expected: &Arn) -> FunctionResult<()> {
    let resource = statement
        .get_mut("Resource")
        .ok_or_else(|| FunctionError::Service("corrupt stored function policy Resource".into()))?;
    let parsed = resource
        .as_str()
        .and_then(|raw| parse_arn(raw).ok())
        .filter(|arn| arn.to_gamja_arn() == expected.to_gamja_arn())
        .ok_or_else(|| FunctionError::Service("corrupt stored function policy Resource".into()))?;
    *resource = Value::String(parsed.to_aws_arn());
    Ok(())
}
