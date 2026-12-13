use super::*;
mod preflight;
pub(super) struct Input {
    pub method: http::Method,
    pub headers: http::HeaderMap,
    pub fields: BTreeMap<String, String>,
    pub body: Incoming,
}
fn upload_reply(gateway: &Gateway, value: &crate::upload::Upload, status: u16) -> Reply {
    let mut response = wire::empty(status);
    let path = format!(
        "/v2/{}/blobs/uploads/{}",
        value.binding.repo, value.binding.id
    );
    wire::header(&mut response, "location", &gateway.location(&path));
    wire::header(&mut response, "docker-upload-uuid", &value.binding.id);
    wire::header(
        &mut response,
        "range",
        &format!("0-{}", value.bytes.saturating_sub(1)),
    );
    response
}
pub(super) async fn handle(
    gateway: &Gateway,
    repo: String,
    id: String,
    principal: String,
    input: Input,
    peer: &ClientPeer,
) -> Result<Reply> {
    let Input {
        method,
        headers,
        fields,
        body,
    } = input;
    if id.is_empty() && method == http::Method::POST {
        preflight::Plan::new(&gateway.state.config, &headers, &fields, &body, true)?
            .check_start(&gateway.state.config)?;
        let destination = repo.clone();
        let owner = principal.clone();
        if let (Some(mount), Some(from)) = (fields.get("mount"), fields.get("from")) {
            wire::digest(mount)?;
            wire::repository(from)?;
            if gateway
                .state
                .authorizer()?
                .authorize(peer, &headers, Some(from), Action::Pull)
                .await
                .ok()
                .flatten()
                .is_some()
                && let Ok(response) =
                    mount_blob(gateway, from.clone(), repo.clone(), mount.clone()).await
            {
                return Ok(response);
            }
        }
        let value = gateway
            .work(move |state| crate::upload::create(&state, &destination, &owner))
            .await?;
        let id = value.binding.id;
        return append_or_finish(
            gateway,
            repo,
            id,
            principal,
            Input {
                method,
                headers,
                fields,
                body,
            },
            true,
        )
        .await;
    }
    if !id.is_empty() && matches!(method, http::Method::PATCH | http::Method::PUT) {
        let finish = method == http::Method::PUT;
        if finish && !fields.contains_key("digest") {
            return Err(Error::new(
                400,
                "DIGEST_INVALID",
                "closing upload requires digest",
            ));
        }
        let mut fields = fields;
        if !finish {
            fields.remove("digest");
        }
        return append_or_finish(
            gateway,
            repo,
            id,
            principal,
            Input {
                method,
                headers,
                fields,
                body,
            },
            finish,
        )
        .await;
    }
    if !id.is_empty() && method == http::Method::GET {
        let value = gateway
            .work(move |state| {
                let (value, _) = crate::upload::get(&state, &repo, &id, &principal)?;
                if !matches!(value.phase.as_str(), "active" | "finalizing") {
                    return Err(Error::unknown());
                }
                Ok(value)
            })
            .await?;
        return Ok(upload_reply(gateway, &value, 204));
    }
    if !id.is_empty() && method == http::Method::DELETE {
        gateway
            .work(move |state| {
                let _guard = state.lock_upload(&id);
                crate::upload::cancel(&state, &repo, &id, &principal)
            })
            .await?;
        return Ok(wire::empty(204));
    }
    Err(Error::new(405, "UNSUPPORTED", "invalid upload operation"))
}
async fn append_or_finish(
    gateway: &Gateway,
    repo: String,
    id: String,
    owner: String,
    input: Input,
    closing: bool,
) -> Result<Reply> {
    let Input {
        headers,
        fields,
        body,
        ..
    } = input;
    let plan = preflight::Plan::new(&gateway.state.config, &headers, &fields, &body, closing)?;
    let check = plan.clone();
    let lookup = (repo.clone(), id.clone(), owner.clone());
    let (limit, durable_bytes, upload) = gateway
        .work(move |state| check.check(&state, &lookup.0, &lookup.1, &lookup.2))
        .await?;
    let mut staged =
        spool::StagedBody::receive(gateway, &upload, body, limit, durable_bytes).await?;
    let value = gateway
        .work(move |state| {
            let _guard = state.lock_upload(&id);
            let result = (|| {
                let (current, _) = crate::upload::get(&state, &repo, &id, &owner)?;
                plan.check_value(&state, &current, Some(staged.bytes))?;
                let current = if current.phase == "active" {
                    crate::upload::append(
                        &state,
                        &repo,
                        &id,
                        &owner,
                        &mut staged,
                        plan.range.as_deref(),
                        plan.digest.is_some(),
                    )?
                } else {
                    current
                };
                if let Some(digest) = plan.digest {
                    crate::upload::finish(&state, &repo, &id, &owner, &digest)
                } else {
                    Ok(current)
                }
            })();
            if result.is_err() {
                staged.cleanup_uncommitted(&state);
            }
            result
        })
        .await?;
    if value.phase == "complete" {
        let digest = value
            .digest
            .as_deref()
            .ok_or_else(|| Error::new(500, "UNKNOWN", "completed upload missing digest"))?;
        let mut response = upload_reply(gateway, &value, 201);
        wire::header(
            &mut response,
            "location",
            &gateway.location(&format!("/v2/{}/blobs/{digest}", value.binding.repo)),
        );
        wire::header(&mut response, "docker-content-digest", digest);
        Ok(response)
    } else {
        Ok(upload_reply(gateway, &value, 202))
    }
}
async fn mount_blob(
    gateway: &Gateway,
    from: String,
    repo: String,
    digest: String,
) -> Result<Reply> {
    let digest_out = digest.clone();
    let repo_out = repo.clone();
    let (from_probe, repo_probe, digest_probe) = (from.clone(), repo.clone(), digest.clone());
    let object = gateway
        .work(move |state| {
            let object = state.objects.head_object(
                state.config.dataset,
                &wire::blob_key(&from_probe, &digest_probe),
            )?;
            if let Some(capability) = state.objects.cloning()
                && object.size <= capability.max_bytes()
            {
                let _repo = state.lock_repository(&repo_probe);
                capability.clone_object(
                    capability.domain_id(),
                    &object,
                    &wire::blob_key(&repo_probe, &digest_probe),
                    model::ObjectCondition::Any,
                    digest_probe.as_bytes(),
                )?;
                storage::mark_repo(&state, &repo_probe)?;
                return Ok(None);
            }
            Ok(Some(object))
        })
        .await?;
    if let Some(object) = object {
        if gateway.state.is_closed() {
            return Err(Error::busy());
        }
        let permit = Arc::new(
            gateway
                .state
                .workers
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| Error::busy())?,
        );
        if gateway.state.is_closed() {
            return Err(Error::busy());
        }
        let (mut writer, receiver) = crate::blob::channel(&gateway.state, object.size)?;
        let producer_state = gateway.state.clone();
        let producer_permit = permit.clone();
        let producer = tokio::task::spawn_blocking(move || {
            let _permit = producer_permit;
            let result = producer_state
                .objects
                .get_range(&object, 0, object.size, &mut writer);
            writer.finish(result.map_err(|_| std::io::Error::other("registry mount read failed")));
        });
        let consumer_state = gateway.state.clone();
        let consumer_repo = repo.clone();
        let consumer_digest = digest.clone();
        let consumer = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut reader = receiver.into_reader();
            consumer_state.objects.put_object(
                consumer_state.config.dataset,
                &wire::blob_key(&consumer_repo, &consumer_digest),
                &mut reader,
                model::ObjectCondition::Any,
                consumer_digest.as_bytes(),
            )
        });
        let (consumer_result, producer_result) = tokio::join!(consumer, producer);
        if producer_result.is_err() {
            return Err(Error::new(500, "UNKNOWN", "registry mount producer failed"));
        }
        consumer_result
            .map_err(|_| Error::new(500, "UNKNOWN", "registry mount worker failed"))??;
        gateway
            .work(move |state| storage::mark_repo(&state, &repo))
            .await?;
    }
    let mut response = wire::empty(201);
    wire::header(
        &mut response,
        "location",
        &gateway.location(&format!("/v2/{repo_out}/blobs/{digest_out}")),
    );
    wire::header(&mut response, "docker-content-digest", &digest_out);
    Ok(response)
}
