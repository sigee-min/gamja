//! Durable completion queue. One background lane leaves foreground metadata workers available.
use super::*;
use parking_lot::Mutex;
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct Jobs {
    active: Mutex<BTreeSet<String>>,
    handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    changed: tokio::sync::Notify,
}

pub(crate) struct JobGuard {
    jobs: Arc<Jobs>,
    id: String,
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        self.jobs.release(&self.id);
    }
}

impl Jobs {
    pub(crate) fn has_active(&self) -> bool {
        !self.active.lock().is_empty()
    }

    pub(crate) fn try_claim(
        self: &Arc<Self>,
        id: String,
        is_closing: impl FnOnce() -> bool,
    ) -> Option<JobGuard> {
        let mut active = self.active.lock();
        if is_closing() || !active.is_empty() {
            return None;
        }
        active.insert(id.clone());
        Some(JobGuard {
            jobs: self.clone(),
            id,
        })
    }

    fn release(&self, id: &str) {
        self.active.lock().remove(id);
        self.changed.notify_one();
    }

    pub(crate) fn track_handle(&self, handle: tokio::task::JoinHandle<()>) {
        let mut handles = self.handles.lock();
        handles.retain(|h| !h.is_finished());
        handles.push(handle);
    }

    pub(crate) async fn drain(&self) -> model::Result<()> {
        loop {
            let changed = self.changed.notified();
            if self.active.lock().is_empty() {
                break;
            }
            changed.await;
        }
        let handles = std::mem::take(&mut *self.handles.lock());
        for task in handles {
            task.await.map_err(|_| {
                model::Error::ResourceExhausted("upload completion task failed".into())
            })?;
        }
        Ok(())
    }
}

impl Uploads {
    /// Acknowledgement means durable acceptance; status remains available while finalizing.
    pub async fn complete(&self, target: Target, id: &str, sha256: String) -> S3Result<()> {
        use base64::Engine;
        if base64::engine::general_purpose::STANDARD
            .decode(&sha256)
            .map_or(true, |v| v.len() != 32)
        {
            return Err(s3s::s3_error!(BadDigest));
        }
        let g = self.gateway()?;
        let state = g.state.clone();
        let id = id.to_owned();
        let lock = state.lock_upload(&id).await;
        g.blocking(move || {
            let _lock = lock;
            let mut upload =
                load_upload(&state, &id, &target.namespace, &target.key, &target.owner)?;
            if matches!(upload.value.phase, Phase::Done) {
                if upload.value.session.metadata.checksums.get("sha256") != Some(&sha256) {
                    return Err(s3s::s3_error!(BadDigest));
                }
                return Ok(());
            }
            if matches!(upload.value.phase, Phase::Aborting) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let meta = upload
                .value
                .web
                .as_mut()
                .ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
            if meta.completion.as_ref().is_some_and(|c| c != &sha256) {
                return Err(s3s::s3_error!(OperationAborted));
            }
            meta.completion = Some(sha256);
            meta.failure = None;
            let old_ttl = ttl_sk(&upload.value);
            let (web_item, _) = build_multipart_item(MP_PK_WEB, &id, id.as_bytes(), None)?;
            save_upload(
                &state,
                &mut upload,
                &old_ttl,
                vec![contracts::table::TransactWriteAction::Put {
                    table_id: state.s3_tables.multipart,
                    item: web_item,
                    condition: Some(missing_cond("pk")),
                }],
            )
            .or_else(|failure| {
                // A retry observes the same durable checksum. Do not rewrite it with another value.
                if state
                    .s3_tables
                    .client
                    .tables()
                    .get_item(&contracts::table::GetItemReq {
                        table_id: state.s3_tables.multipart,
                        key: multipart_key(MP_PK_WEB, &id),
                        consistent_read: true,
                        projection_expr: None,
                        expr_attr_names: BTreeMap::new(),
                    })
                    .map_err(error)?
                    .item
                    .is_some()
                {
                    Ok(())
                } else {
                    Err(failure)
                }
            })
        })
        .await?;
        self.kick().await
    }
    pub(super) async fn kick(&self) -> S3Result<()> {
        let g = self.gateway()?;
        if g.state.is_closing() || g.state.web_jobs.has_active() {
            return Ok(());
        }
        let state = g.state.clone();
        let next = g
            .blocking(move || {
                let (keys, _) = query_multipart_keys(&state, MP_PK_WEB, None, None, 1)?;
                let Some(id) = keys.into_iter().next() else {
                    return Ok(None);
                };
                let Some(u) = load_upload_raw(&state, &id)? else {
                    delete_multipart_item(&state, MP_PK_WEB, &id)?;
                    return Ok(None);
                };
                let Some(checksum) = u.value.web.as_ref().and_then(|w| w.completion.clone()) else {
                    delete_multipart_item(&state, MP_PK_WEB, &id)?;
                    return Ok(None);
                };
                if matches!(u.value.phase, Phase::Done | Phase::Aborting) {
                    delete_multipart_item(&state, MP_PK_WEB, &id)?;
                    return Ok(None);
                }
                let target = Target {
                    namespace: u.value.session.bucket,
                    dataset: u.value.dataset,
                    key: u.value.session.key,
                    owner: u.value.session.owner,
                    lease: None,
                };
                Ok(Some((id, target, checksum)))
            })
            .await?;
        if let Some((id, target, checksum)) = next {
            let Some(running) = g
                .state
                .web_jobs
                .try_claim(id.clone(), || g.state.is_closing())
            else {
                return Ok(());
            };
            let uploads = self.clone();
            let background_gateway = g.clone();
            let handle = tokio::spawn(async move {
                let g = background_gateway;
                let _running = running;
                let outcome = uploads.finish(target, &id, checksum).await;
                let state = g.state.clone();
                let _result = g
                    .blocking(move || {
                        let Some(mut upload) = load_upload_raw(&state, &id)? else {
                            delete_multipart_item(&state, MP_PK_WEB, &id)?;
                            return Ok(());
                        };
                        let old_ttl = ttl_sk(&upload.value);
                        if let Some(web) = &mut upload.value.web {
                            web.completion = None;
                            web.failure = outcome.err().map(|e| e.code().as_str().to_owned());
                        }
                        save_upload(
                            &state,
                            &mut upload,
                            &old_ttl,
                            vec![contracts::table::TransactWriteAction::Delete {
                                table_id: state.s3_tables.multipart,
                                key: multipart_key(MP_PK_WEB, &id),
                                condition: None,
                            }],
                        )
                    })
                    .await;
                // Shutdown leaves the durable request for the next owner if metadata admission closed.
            });
            g.state.web_jobs.track_handle(handle);
        }
        Ok(())
    }
}
