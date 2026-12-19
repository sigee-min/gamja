//! Pure publication state-transition decisions; persistence, RPC, clock, and rollback stay in `service.rs`.
use super::super::{Attempt, PublicationFailure, Receipt};
use contracts::stack_rpc::{
    function::valid_esm_uuid,
    mutation::{Action, Effect, Kind, MutationContext, ServiceReply},
};
use model::{Error, Result};
use stack::engine::{PhysicalId, StateError};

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

/// Pure `(action, kind, effect, prior_receipt)` transition shared by normal and resumed paths.
/// `Ok(Some(reply))` settles immediately; `Ok(None)` proceeds to owner verification or commit.
pub(super) fn prior_outcome(
    c: &MutationContext,
    effect: &Effect,
    prior: Option<&Receipt>,
) -> Result<Option<ServiceReply>> {
    let bucket_mismatch = |r: &Receipt| {
        c.kind == Kind::BucketPolicy && c.dependencies.get("bucket") != Some(&r.incarnation.0)
    };
    match (&c.action, c.kind, effect, prior) {
        (Action::Recover, Kind::EventSourceMapping, Effect::RecoverEsm(uuid), prior) => {
            if !valid_esm_uuid(uuid) {
                return Err(Error::Unauthorized);
            }
            match prior {
                None => Ok(Some(ServiceReply::Missing)),
                Some(r) if r.incarnation.0 != *uuid => Err(changed()),
                Some(_) => Ok(None),
            }
        }
        (Action::Recover, Kind::EventSourceMapping, _, _) => Err(Error::Unauthorized),
        (Action::Recover, _, Effect::Recover, None) => Ok(Some(ServiceReply::Missing)),
        (Action::Recover, _, Effect::Recover, Some(r)) if bucket_mismatch(r) => {
            Err(Error::Unauthorized)
        }
        (Action::Recover, _, Effect::Recover, Some(_)) => Ok(None),
        (Action::Recover, _, _, _) => Err(Error::Unauthorized),
        (_, Kind::Bucket | Kind::BucketPolicy, Effect::Recover, _) => Err(Error::Unauthorized),
        (_, Kind::BucketPolicy, _, Some(r)) if bucket_mismatch(r) => Err(Error::Unauthorized),
        (_, Kind::Bucket | Kind::BucketPolicy, _, Some(r)) => {
            Ok(Some(ServiceReply::Published(r.incarnation.0.clone())))
        }
        (_, kind, Effect::InspectReceipt, prior) if is_platform_kind(kind) => {
            Ok(Some(prior.map_or(ServiceReply::Missing, |r| {
                ServiceReply::Published(r.incarnation.0.clone())
            })))
        }
        (Action::Update(_), Kind::Table, Effect::Stream(_), Some(r))
        | (Action::Delete(_), Kind::Table, Effect::Delete, Some(r)) => {
            Ok(Some(ServiceReply::Published(r.incarnation.0.clone())))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::Lease;
    use super::*;
    use contracts::{
        stack_rpc::StackTarget,
        table::{StreamSpecification, TableSchemaUpdate, decision},
    };
    use stack::engine::Digest;
    use std::collections::BTreeMap;

    const ESM_UUID: &str = "12345678-1234-4234-8234-1234567890ab";

    fn ctx(kind: Kind, action: Action, bucket_dep: Option<&str>) -> MutationContext {
        let mut dependencies = BTreeMap::new();
        if let Some(id) = bucket_dep {
            dependencies.insert("bucket".into(), id.into());
        }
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
            name: "res".into(),
            action,
            expected_revision: Some(1),
            operation_id: "00".repeat(32),
            dependencies,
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
    fn prior_outcome_table() {
        let r = receipt("inc-1");
        let esm_r = receipt(ESM_UUID);
        let stream = Effect::Stream(TableSchemaUpdate::SetStreamSpecification(
            StreamSpecification {
                enabled: false,
                view_type: None,
                label_ms: 0,
            },
        ));
        let cases: &[(&str, MutationContext, Effect, Option<&Receipt>, &str)] = &[
            (
                "recover-missing",
                ctx(Kind::Table, Action::Recover, None),
                Effect::Recover,
                None,
                "Missing",
            ),
            (
                "recover-bad-effect",
                ctx(Kind::Table, Action::Recover, None),
                Effect::Delete,
                Some(&r),
                "Unauthorized",
            ),
            (
                "recover-present",
                ctx(Kind::Table, Action::Recover, None),
                Effect::Recover,
                Some(&r),
                "Continue",
            ),
            (
                "recover-policy-mismatch",
                ctx(Kind::BucketPolicy, Action::Recover, None),
                Effect::Recover,
                Some(&r),
                "Unauthorized",
            ),
            (
                "recover-esm-bad-effect",
                ctx(Kind::EventSourceMapping, Action::Recover, None),
                Effect::Recover,
                Some(&esm_r),
                "Unauthorized",
            ),
            (
                "recover-esm-bad-uuid",
                ctx(Kind::EventSourceMapping, Action::Recover, None),
                Effect::RecoverEsm("bad/id".into()),
                Some(&esm_r),
                "Unauthorized",
            ),
            (
                "recover-esm-missing",
                ctx(Kind::EventSourceMapping, Action::Recover, None),
                Effect::RecoverEsm(ESM_UUID.into()),
                None,
                "Missing",
            ),
            (
                "recover-esm-changed",
                ctx(Kind::EventSourceMapping, Action::Recover, None),
                Effect::RecoverEsm(ESM_UUID.into()),
                Some(&r),
                "Conflict",
            ),
            (
                "recover-esm-match",
                ctx(Kind::EventSourceMapping, Action::Recover, None),
                Effect::RecoverEsm(ESM_UUID.into()),
                Some(&esm_r),
                "Continue",
            ),
            (
                "bucket-reject-recover",
                ctx(Kind::Bucket, Action::Create, None),
                Effect::Recover,
                None,
                "Unauthorized",
            ),
            (
                "policy-replay-mismatch",
                ctx(Kind::BucketPolicy, Action::Delete("x".into()), None),
                Effect::Delete,
                Some(&r),
                "Unauthorized",
            ),
            (
                "policy-replay-match",
                ctx(
                    Kind::BucketPolicy,
                    Action::Delete("x".into()),
                    Some("inc-1"),
                ),
                Effect::Delete,
                Some(&r),
                "Published",
            ),
            (
                "inspect-platform-missing",
                ctx(Kind::IamRole, Action::Create, None),
                Effect::InspectReceipt,
                None,
                "Missing",
            ),
            (
                "inspect-platform-hit",
                ctx(Kind::IamRole, Action::Create, None),
                Effect::InspectReceipt,
                Some(&r),
                "Published",
            ),
            (
                "inspect-non-platform",
                ctx(Kind::AutoIndex, Action::Create, None),
                Effect::InspectReceipt,
                None,
                "Continue",
            ),
            (
                "table-update-replay",
                ctx(Kind::Table, Action::Update("x".into()), None),
                stream,
                Some(&r),
                "Published",
            ),
            (
                "table-delete-replay",
                ctx(Kind::Table, Action::Delete("x".into()), None),
                Effect::Delete,
                Some(&r),
                "Published",
            ),
            (
                "table-mismatch-effect",
                ctx(Kind::Table, Action::Update("x".into()), None),
                Effect::Delete,
                Some(&r),
                "Continue",
            ),
        ];
        for (name, c, effect, prior, expected) in cases {
            let got = match prior_outcome(c, effect, *prior) {
                Ok(None) => "Continue",
                Ok(Some(ServiceReply::Missing)) => "Missing",
                Ok(Some(ServiceReply::Published(_))) => "Published",
                Err(Error::Unauthorized) => "Unauthorized",
                Err(Error::Conflict(_)) => "Conflict",
                _ => panic!("{name}: unexpected reply"),
            };
            assert_eq!(got, *expected, "{name}");
        }
    }

    #[test]
    fn publish_reply_table() {
        let cases: [(Attempt<PhysicalId>, bool, &str); 6] = [
            (Ok(PhysicalId("id".into())), false, "Published"),
            (
                Err(PublicationFailure::SecondBoundaryExpired),
                true,
                "SecondBoundaryExpired",
            ),
            (
                Err(PublicationFailure::SecondBoundaryExpired),
                false,
                "Unauthorized",
            ),
            (Err(PublicationFailure::FunctionRejected), true, "Conflict"),
            (Err(PublicationFailure::Denied), true, "Unauthorized"),
            (
                Err(PublicationFailure::Unconfirmed(StateError::NotEmpty)),
                true,
                "OutcomeUnknown",
            ),
        ];
        for (result, allow_sb, expected) in cases {
            let got = match publish_reply(result, allow_sb) {
                Ok(ServiceReply::Published(id)) if id == "id" => "Published",
                Ok(ServiceReply::SecondBoundaryExpired) => "SecondBoundaryExpired",
                Err(Error::Unauthorized) => "Unauthorized",
                Err(Error::Conflict(_)) => "Conflict",
                Err(Error::OutcomeUnknown(_)) => "OutcomeUnknown",
                _ => panic!("allow_sb={allow_sb}: unexpected reply"),
            };
            assert_eq!(got, expected);
        }
    }
}
