use super::resolve;
use crate::{
    blob::head_object_reply,
    server::Gateway,
    wire::{Error, Reply, Result},
};

pub(super) struct GetManifestCommand {
    pub(super) repo: String,
    pub(super) reference: String,
    pub(super) headers: http::HeaderMap,
    pub(super) head: bool,
}

impl GetManifestCommand {
    pub(super) async fn execute(self, gateway: &Gateway) -> Result<Reply> {
        let repo = self.repo;
        let reference = self.reference;
        let record = gateway
            .work(move |state| resolve(&state, &repo, &reference))
            .await?;
        validate_accept_header(&self.headers, &record.media)?;

        let key = record.key.clone();
        if !self.head {
            let opened = gateway.open_object(key).await?;
            if opened.read.object.size != record.size {
                return Err(Error::new(500, "UNKNOWN", "manifest size mismatch"));
            }
            return gateway.owned_object_reply(opened, record.media, record.digest, None);
        }

        let object = gateway
            .work(move |state| {
                state
                    .objects
                    .head_object(state.config.dataset, &key)
                    .map_err(Into::into)
            })
            .await?;
        if object.size != record.size {
            return Err(Error::new(500, "UNKNOWN", "manifest size mismatch"));
        }
        Ok(head_object_reply(
            object.size,
            &record.media,
            &record.digest,
            None,
        ))
    }
}

fn validate_accept_header(headers: &http::HeaderMap, media: &str) -> Result<()> {
    let Some(accept) = headers.get("accept") else {
        return Ok(());
    };
    let accept = accept.to_str().map_err(|_| Error::invalid_manifest())?;
    let acceptable = accept.split(',').any(|value| {
        let value = value.split_once(';').map_or(value, |(head, _)| head).trim();
        value == "*/*" || value == media || value == "application/*"
    });
    if !acceptable {
        return Err(Error::new(
            406,
            "MANIFEST_UNKNOWN",
            "manifest media type not acceptable",
        ));
    }
    Ok(())
}

