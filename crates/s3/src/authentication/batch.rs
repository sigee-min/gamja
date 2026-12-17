use super::{
    Identity,
    context::{S3BatchAuthMeta, evaluate_authorizer_batch, load_object_tags_lazy, resource},
    instance,
    provider::{S3AuthContext, S3LazyTagLoader},
    provider_error, validated_identity,
};
use crate::server::{ClientTransportMeta, State};
use contracts::authz::ContextNeeds;
use s3s::{S3Request, S3Result};
use std::sync::Arc;

/// Resolve the caller's principal and IAM policy snapshot once and evaluate `action` across
/// all `keys` in memory before bounded parallel execution.
pub(crate) async fn evaluate_batch_permissions<T>(
    state: &Arc<State>,
    request: &S3Request<T>,
    action: &str,
    bucket: &str,
    keys: &[&str],
) -> S3Result<Vec<bool>> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let transport = request
        .extensions
        .get::<ClientTransportMeta>()
        .copied()
        .unwrap_or_default();
    let binding = instance(request);
    let is_anonymous = request
        .extensions
        .get::<Identity>()
        .is_some_and(|identity| identity.is_anonymous);
    let branch_id = request
        .extensions
        .get::<Identity>()
        .and_then(|identity| identity.branch_id.clone());
    let request_scope = crate::server::capture_request_scope();

    if let Some(authorizer) = state.config.security.authorizer.clone() {
        let principal = if is_anonymous {
            Some(contracts::authz::Principal::anonymous())
        } else {
            let _ = request
                .credentials
                .as_ref()
                .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
            let Some(provider) = &state.config.security.credential_provider else {
                return Err(s3s::s3_error!(AccessDenied));
            };
            let identity = validated_identity(request)?;
            provider
                .resolve_principal(&identity.access_key, identity.session_token.as_deref())
                .await
                .map_err(provider_error)?
                .filter(|p| p.kind() != contracts::authz::PrincipalKind::StaticKey)
        };
        if let Some(principal) = principal {
            let eval_state = Arc::clone(state);
            let action = action.to_owned();
            let bucket = bucket.to_owned();
            let owned_keys: Vec<String> = keys.iter().map(|&k| k.to_owned()).collect();
            let req_id = request.extensions.get::<contracts::RequestId>().copied();
            return tokio::task::spawn_blocking(move || {
                let key_refs: Vec<&str> = owned_keys.iter().map(String::as_str).collect();
                let eval = || {
                    crate::server::with_request_scope_sync(request_scope, || {
                        evaluate_authorizer_batch(
                            &eval_state,
                            &authorizer,
                            &principal,
                            &action,
                            &bucket,
                            &key_refs,
                            S3BatchAuthMeta {
                                instance: binding,
                                transport,
                                request_id: req_id,
                                branch_id,
                            },
                        )
                    })
                };
                gateway_kit::with_blocking_request_id(req_id, eval)
            })
            .await
            .map_err(|_| s3s::s3_error!(InternalError))?
            .map_err(provider_error);
        }
    }

    if is_anonymous {
        return Ok(vec![false; keys.len()]);
    }
    let _ = request
        .credentials
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(AccessDenied))?;
    let Some(provider) = &state.config.security.credential_provider else {
        return Err(s3s::s3_error!(AccessDenied));
    };
    let identity = validated_identity(request)?;
    let mut results = Vec::with_capacity(keys.len());
    use futures_util::StreamExt;
    let owned_keys: Vec<String> = keys.iter().map(|&k| k.to_owned()).collect();
    let req_id = request.extensions.get::<contracts::RequestId>().copied();
    let branch_id_ref = branch_id.as_deref();
    let mut stream = futures_util::stream::iter(owned_keys.into_iter().map(|key| async move {
        let res = resource(Some(bucket), Some(&key));

        let loader_key = key.clone();
        let loader =
            move |needs: &ContextNeeds| -> model::Result<auth::authz::LazyResourceContext> {
                load_object_tags_lazy(state, binding, Some(&loader_key), needs)
            };
        let auth_ctx = S3AuthContext {
            bucket_instance: binding,
            action,
            resource: &res,
            source_ip: transport.source_ip,
            secure_transport: transport.secure_transport,
            s3_prefix: None,
            s3_delimiter: None,
            s3_max_keys: None,
            branch_id: branch_id_ref,
            tag_loader: Some(&loader as S3LazyTagLoader<'_>),
            request_id: req_id,
        };
        provider
            .authorize_context(
                &identity.access_key,
                identity.session_token.as_deref(),
                &auth_ctx,
            )
            .await
            .map_err(provider_error)
    }))
    .buffered(16);
    while let Some(res) = stream.next().await {
        results.push(res?);
    }
    Ok(results)
}
