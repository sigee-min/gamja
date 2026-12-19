//! Pure publication state-transition decisions.
//! Persistence, RPC dispatch, clock reads, and rollback execution stay in `service.rs`.
use super::super::{Attempt, Lease, PublicationFailure, Receipt, digest};
use contracts::{
    authz::Arn,
    stack_rpc::{
        function::{CodeBinding, valid_esm_uuid},
        mutation::{Action, Effect, Kind, LiveBinding, MutationContext, ServiceReply},
    },
    table::{TableOwnership, is_platform_table_name},
};
use model::{ChunkId, Error, Result};
use sqs::catalog::QueueChange;
use stack::{
    engine::{Digest, PhysicalId, PhysicalName, ResourceAddr, ResourceKind, StateError},
    publication::{Caller, Intent, Mutation},
};
use std::ops::ControlFlow;

pub(super) fn unknown(_: StateError) -> Error {
    Error::outcome_unknown("stack publication was not confirmed")
}

pub(super) fn changed() -> Error {
    Error::conflict("stack incarnation changed")
}

impl From<PublicationFailure> for Error {
    fn from(failure: PublicationFailure) -> Self {
        match failure {
            PublicationFailure::FunctionRejected => {
                Error::conflict("function publication rejected")
            }
            // Same public denial as the authorization deadline recheck.
            PublicationFailure::Denied | PublicationFailure::SecondBoundaryExpired => {
                Error::Unauthorized
            }
            PublicationFailure::Unconfirmed(error) => unknown(error),
        }
    }
}

pub(super) fn is_platform_kind(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::IamRole
            | Kind::IamPolicy
            | Kind::Function
            | Kind::FunctionCode
            | Kind::EventSourceMapping
            | Kind::KvCluster
    )
}

pub(super) fn publish_reply(result: Attempt<PhysicalId>, allow_sb: bool) -> Result<ServiceReply> {
    match result {
        Ok(id) => Ok(ServiceReply::Published(id.0)),
        Err(PublicationFailure::SecondBoundaryExpired) if allow_sb => {
            Ok(ServiceReply::SecondBoundaryExpired)
        }
        Err(failure) => Err(failure.into()),
    }
}

pub(super) fn json_payload_digest<T: serde::Serialize>(val: &T) -> Result<[u8; 32]> {
    Ok(ChunkId::from_bytes(&serde_json::to_vec(val).map_err(Error::backend)?).0)
}

pub(super) fn check_admission(action: &Action, has_candidate: bool, destroy: bool) -> Result<()> {
    // Apply can prune. Destroy can recover and retire but cannot create or update.
    if (*action != Action::Recover && !has_candidate)
        || (destroy && matches!(action, Action::Create | Action::Update(_)))
    {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

pub(super) fn check_lease_window(live: &Lease, public: &Lease, now_ms: u64) -> Result<u64> {
    if live.holder != public.holder
        || now_ms >= live.expires_at_ms
        || now_ms >= public.expires_at_ms
    {
        return Err(Error::Unauthorized);
    }
    Ok(live.expires_at_ms.min(public.expires_at_ms))
}

pub(super) fn allow_second_boundary(
    principal: &Caller<'_>,
    c: &MutationContext,
    effect: &Effect,
) -> bool {
    (matches!(c.kind, Kind::IamRole | Kind::IamPolicy) && c.action != Action::Recover)
        || (c.kind == Kind::Table
            && c.action == Action::Create
            && !is_platform_table_name(&c.name)
            && matches!(
                (principal, effect),
                (Caller::Gateway { account, .. }, Effect::CreateTable { spec, .. })
                    if spec.name == c.name
                        && spec.ownership == TableOwnership::user(*account)
                        && spec.validate().is_ok()
            ))
}

/// Returns `Ok(true)` only when `allow_sb` permits retrying a sole second-boundary expiry.
pub(super) fn deadline_guard(
    check: Result<()>,
    allow_sb: bool,
    sole_sb_expired: impl FnOnce() -> bool,
) -> Result<bool> {
    match check {
        Ok(()) => Ok(false),
        Err(_) if allow_sb && sole_sb_expired() => Ok(true),
        Err(err) => Err(err),
    }
}

pub(super) fn build_intent(
    c: &MutationContext,
    owns_local_ddl: bool,
    arn: &str,
    userid: &str,
) -> Result<Intent> {
    let kind = match c.kind {
        Kind::Table if !is_platform_table_name(&c.name) => ResourceKind::Table,
        Kind::Queue => ResourceKind::Queue,
        Kind::KvCluster if c.dependencies.is_empty() => ResourceKind::KvCluster,
        Kind::RdbDatabase => ResourceKind::RdbDatabase,
        Kind::RdbRole => ResourceKind::RdbRole,
        Kind::IamPolicy => ResourceKind::IamPolicy,
        Kind::IamRole => ResourceKind::IamRole,
        Kind::Function | Kind::FunctionCode => ResourceKind::Function,
        Kind::EventSourceMapping => ResourceKind::Trigger,
        Kind::AutoIndex if c.action != Action::Recover && !owns_local_ddl => {
            return Err(contracts::auto_rag::auto_index_unsupported_topology());
        }
        Kind::AutoIndex => ResourceKind::AutoIndex,
        Kind::Trigger => ResourceKind::Trigger,
        Kind::Bucket => ResourceKind::Bucket,
        Kind::BucketPolicy => ResourceKind::BucketPolicy,
        _ => return Err(Error::Unauthorized),
    };
    Ok(Intent {
        target: c.target.clone(),
        address: ResourceAddr::new(kind, &c.logical),
        name: PhysicalName(c.name.clone()),
        mutation: match &c.action {
            Action::Create | Action::Recover => Mutation::Create,
            Action::Update(id) => Mutation::Update(PhysicalId(id.clone())),
            Action::Delete(id) => Mutation::Delete(PhysicalId(id.clone())),
        },
        operation_id: Digest(c.operation_id.clone()),
        digest: if matches!(c.kind, Kind::KvCluster | Kind::RdbDatabase | Kind::RdbRole) {
            digest(&(arn, userid, c.intent_digest()?)).map_err(unknown)?
        } else {
            Digest(model::hex::encode(&c.intent_digest()?))
        },
    })
}

/// Single owner for pure `(action, effect, prior_receipt)` decisions.
/// `Break(reply)` settles the call from existing state; `Continue(prior)`
/// defers to owner-state verification or fresh publication.
pub(super) fn prior_outcome<'a>(
    c: &MutationContext,
    effect: &Effect,
    prior: Option<&'a Receipt>,
) -> Result<ControlFlow<ServiceReply, Option<&'a Receipt>>> {
    if c.action == Action::Recover {
        let valid = match (c.kind, effect) {
            (Kind::EventSourceMapping, Effect::RecoverEsm(uuid)) => valid_esm_uuid(uuid),
            (Kind::EventSourceMapping, _) => false,
            (_, Effect::Recover) => true,
            _ => false,
        };
        if !valid {
            return Err(Error::Unauthorized);
        }
        let Some(r) = prior else {
            return Ok(ControlFlow::Break(ServiceReply::Missing));
        };
        if c.kind == Kind::BucketPolicy && c.dependencies.get("bucket") != Some(&r.incarnation.0) {
            return Err(Error::Unauthorized);
        }
        if let Effect::RecoverEsm(uuid) = effect
            && r.incarnation.0 != *uuid
        {
            return Err(changed());
        }
        return Ok(ControlFlow::Continue(Some(r)));
    }
    if matches!(c.kind, Kind::Bucket | Kind::BucketPolicy) {
        if matches!(effect, Effect::Recover) {
            return Err(Error::Unauthorized);
        }
        if let Some(r) = prior {
            if c.kind == Kind::BucketPolicy
                && c.dependencies.get("bucket") != Some(&r.incarnation.0)
            {
                return Err(Error::Unauthorized);
            }
            return Ok(ControlFlow::Break(ServiceReply::Published(
                r.incarnation.0.clone(),
            )));
        }
    }
    if is_platform_kind(c.kind) && matches!(effect, Effect::InspectReceipt) {
        return Ok(ControlFlow::Break(
            prior.map_or(ServiceReply::Missing, |r| {
                ServiceReply::Published(r.incarnation.0.clone())
            }),
        ));
    }
    Ok(ControlFlow::Continue(prior))
}

pub(super) fn recovered_bucket(
    incarnation: String,
    revision: u64,
    generation: u64,
) -> ServiceReply {
    ServiceReply::Recovered {
        incarnation,
        revision,
        binding: LiveBinding::Bucket { generation },
    }
}

pub(super) fn esm_payload_matches(
    p: &serde_json::Value,
    uuid: &str,
    account: &str,
    name: &str,
    source_arn: &str,
    fn_arn: &str,
) -> bool {
    p["uuid"] == uuid
        && p["namespace"] == account
        && p["function_name"] == name
        && p["qualifier"].is_null()
        && p["event_source_arn"] == source_arn
        && p["function_arn"] == fn_arn
}

pub(super) fn recovered_function(
    c: &MutationContext,
    region: &str,
    id: PhysicalId,
    revision_id: String,
) -> Result<ServiceReply> {
    let code_sha256 = match c.function_code()? {
        CodeBinding::Pinned(digest) => Some(digest.to_owned()),
        CodeBinding::InlineOrAbsent => None,
        CodeBinding::Inspect => return Err(Error::Unauthorized),
    };
    Ok(ServiceReply::RecoveredFunction {
        code_sha256,
        incarnation: id.0,
        arn: Arn::function(region, &c.target.account, &c.name, None).to_gamja_arn(),
        revision_id,
    })
}

pub(super) fn queue_change(c: &MutationContext, effect: Effect) -> Result<QueueChange> {
    let rev = || c.expected_revision.ok_or(Error::Unauthorized);
    match (&c.action, effect) {
        (Action::Create, Effect::CreateQueue { attributes, tags }) => {
            Ok(QueueChange::Create { attributes, tags })
        }
        (Action::Update(_), Effect::SetQueueAttributes(attributes)) => {
            Ok(QueueChange::Attributes {
                revision: rev()?,
                attributes,
            })
        }
        (Action::Delete(_), Effect::Delete) => Ok(QueueChange::Delete { revision: rev()? }),
        _ => Err(Error::Unauthorized),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{stack_rpc::StackTarget, table::decision};
    use std::collections::BTreeMap;

    fn ctx(kind: Kind, action: Action, name: &str) -> MutationContext {
        MutationContext {
            target: StackTarget {
                account: "acme".into(),
                stack: "app".into(),
                target: "main".into(),
            },
            lease: Lease {
                holder: "h1".into(),
                token: "t1".into(),
                expires_at_ms: 200,
            },
            kind,
            logical: "res".into(),
            name: name.into(),
            action,
            expected_revision: Some(1),
            operation_id: "00".repeat(32),
            dependencies: BTreeMap::new(),
            payload: [0; 32],
        }
    }

    fn receipt(id: &str) -> Receipt {
        Receipt {
            deployment: "dep".into(),
            decision: decision::DecisionId::publication(decision::guarded_transaction("a")),
            binding: Digest("b".into()),
            policy_revision: Some(2),
            intent: Digest("i".into()),
            incarnation: PhysicalId(id.into()),
            descriptor: None,
        }
    }

    #[test]
    fn admission_lease_deadline_and_publish_reply() {
        for (action, cand, destroy, ok) in [
            (Action::Recover, false, true, true),
            (Action::Create, false, false, false),
            (Action::Create, true, true, false),
            (Action::Update("id".into()), true, true, false),
            (Action::Delete("id".into()), true, true, true),
        ] {
            assert_eq!(check_admission(&action, cand, destroy).is_ok(), ok);
        }
        let live = Lease {
            holder: "h1".into(),
            token: "t".into(),
            expires_at_ms: 150,
        };
        let pub_l = Lease {
            holder: "h1".into(),
            token: "p".into(),
            expires_at_ms: 120,
        };
        assert_eq!(check_lease_window(&live, &pub_l, 100).unwrap(), 120);
        assert!(check_lease_window(&live, &pub_l, 120).is_err());
        assert!(
            check_lease_window(
                &live,
                &Lease {
                    holder: "h2".into(),
                    ..pub_l
                },
                100
            )
            .is_err()
        );

        assert!(
            matches!(publish_reply(Ok(PhysicalId("id".into())), false).unwrap(), ServiceReply::Published(id) if id == "id")
        );
        assert!(matches!(
            publish_reply(Err(PublicationFailure::SecondBoundaryExpired), true).unwrap(),
            ServiceReply::SecondBoundaryExpired
        ));
        assert!(matches!(
            publish_reply(Err(PublicationFailure::SecondBoundaryExpired), false),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            publish_reply(Err(PublicationFailure::FunctionRejected), true),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            publish_reply(Err(PublicationFailure::Denied), true),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            publish_reply(
                Err(PublicationFailure::Unconfirmed(StateError::NotEmpty)),
                true
            ),
            Err(Error::OutcomeUnknown(_))
        ));

        assert!(!deadline_guard(Ok(()), true, || panic!("unused")).unwrap());
        assert!(deadline_guard(Err(Error::Unauthorized), true, || true).unwrap());
        assert!(deadline_guard(Err(Error::Unauthorized), true, || false).is_err());
        assert!(deadline_guard(Err(Error::Unauthorized), false, || true).is_err());
    }

    #[test]
    fn prior_outcome_intent_esm_and_queue_contracts() {
        let r = receipt("inc-1");
        let rec_tbl = ctx(Kind::Table, Action::Recover, "orders");
        assert!(matches!(
            prior_outcome(&rec_tbl, &Effect::Recover, None).unwrap(),
            ControlFlow::Break(ServiceReply::Missing)
        ));
        assert!(prior_outcome(&rec_tbl, &Effect::Delete, Some(&r)).is_err());
        assert!(
            matches!(prior_outcome(&rec_tbl, &Effect::Recover, Some(&r)).unwrap(), ControlFlow::Continue(Some(got)) if got.incarnation.0 == "inc-1")
        );

        let mut pol = ctx(Kind::BucketPolicy, Action::Create, "bkt");
        assert!(prior_outcome(&pol, &Effect::Recover, None).is_err());
        assert!(prior_outcome(&pol, &Effect::Delete, Some(&r)).is_err());
        pol.dependencies.insert("bucket".into(), "inc-1".into());
        assert!(
            matches!(prior_outcome(&pol, &Effect::Delete, Some(&r)).unwrap(), ControlFlow::Break(ServiceReply::Published(id)) if id == "inc-1")
        );

        assert!(matches!(
            prior_outcome(
                &ctx(Kind::IamRole, Action::Create, "r"),
                &Effect::InspectReceipt,
                None
            )
            .unwrap(),
            ControlFlow::Break(ServiceReply::Missing)
        ));
        assert!(
            matches!(prior_outcome(&ctx(Kind::IamRole, Action::Create, "r"), &Effect::InspectReceipt, Some(&r)).unwrap(), ControlFlow::Break(ServiceReply::Published(id)) if id == "inc-1")
        );
        assert!(matches!(
            prior_outcome(
                &ctx(Kind::AutoIndex, Action::Create, "b"),
                &Effect::InspectReceipt,
                None
            )
            .unwrap(),
            ControlFlow::Continue(None)
        ));

        let esm = ctx(Kind::EventSourceMapping, Action::Recover, "fn");
        let uuid = "12345678-1234-4234-8234-1234567890ab";
        let esm_r = receipt(uuid);
        assert!(prior_outcome(&esm, &Effect::Recover, Some(&esm_r)).is_err());
        assert!(prior_outcome(&esm, &Effect::RecoverEsm("bad".into()), Some(&esm_r)).is_err());
        assert!(matches!(
            prior_outcome(&esm, &Effect::RecoverEsm(uuid.into()), Some(&r)),
            Err(Error::Conflict(_))
        ));
        assert!(
            matches!(prior_outcome(&esm, &Effect::RecoverEsm(uuid.into()), Some(&esm_r)).unwrap(), ControlFlow::Continue(Some(got)) if got.incarnation.0 == uuid)
        );

        assert!(build_intent(&ctx(Kind::AutoIndex, Action::Create, "b"), false, "a", "u").is_err());
        assert_eq!(
            build_intent(&ctx(Kind::AutoIndex, Action::Recover, "b"), false, "a", "u")
                .unwrap()
                .mutation,
            Mutation::Create
        );
        assert!(
            build_intent(
                &ctx(
                    Kind::Table,
                    Action::Create,
                    &contracts::table::platform_specs::auth_policies_spec().name
                ),
                true,
                "a",
                "u"
            )
            .is_err()
        );

        let base = serde_json::json!({ "uuid": "u", "namespace": "acme", "function_name": "fn", "qualifier": null, "event_source_arn": "src", "function_arn": "fn-arn" });
        assert!(esm_payload_matches(
            &base, "u", "acme", "fn", "src", "fn-arn"
        ));
        assert!(!esm_payload_matches(
            &base, "x", "acme", "fn", "src", "fn-arn"
        ));
        assert!(matches!(
            queue_change(
                &ctx(Kind::Queue, Action::Delete("id".into()), "q"),
                Effect::Delete
            )
            .unwrap(),
            QueueChange::Delete { revision: 1 }
        ));
        assert!(
            queue_change(
                &ctx(Kind::Queue, Action::Delete("id".into()), "q"),
                Effect::Recover
            )
            .is_err()
        );
    }
}
