use crate::{
    server::Gateway,
    wire::{self, Error, Reply, Result},
};
mod read;
/// A HEAD response advertises the selected representation without opening a body stream.
pub(crate) fn head_object_reply(
    total: u64,
    media: &str,
    digest: &str,
    range: Option<(u64, u64)>,
) -> Reply {
    response_headers(total, media, digest, range)
}

impl Gateway {
    pub(crate) async fn blob(
        &self,
        repo: String,
        digest: String,
        method: http::Method,
        headers: http::HeaderMap,
    ) -> Result<Reply> {
        if headers.get_all("range").iter().count() > 1 {
            return Err(Error::new(416, "SIZE_INVALID", "ambiguous range"));
        }
        let target = digest.clone();
        let live = self
            .work(move |state| crate::storage::blobs::resolve(&state, &repo, &target))
            .await
            .map_err(|err| {
                if err.status == 404 {
                    Error::missing_blob()
                } else {
                    err
                }
            })?;
        if method == http::Method::DELETE {
            self.work(move |state| crate::storage::blobs::delete(&state, live))
                .await?;
            return Ok(wire::empty(202));
        }
        let size = live.size;
        if method == http::Method::GET {
            let mut opened = self.open_selected(move |state| live.open(state)).await?;
            opened.total = size;
            let range = wire::range(headers.get("range"), size).map_err(|mut error| {
                error.range = Some(format!("bytes */{}", size));
                error
            })?;
            return self.owned_object_reply(
                opened,
                "application/octet-stream".into(),
                digest,
                range,
            );
        }
        let range = wire::range(headers.get("range"), size).map_err(|mut error| {
            error.range = Some(format!("bytes */{}", size));
            error
        })?;
        Ok(head_object_reply(
            size,
            "application/octet-stream",
            &digest,
            range,
        ))
    }
}

fn response_headers(total: u64, media: &str, digest: &str, range: Option<(u64, u64)>) -> Reply {
    let (offset, length) = range.unwrap_or((0, total));
    let mut response = wire::empty(if range.is_some() { 206 } else { 200 });
    wire::header(&mut response, "content-type", media);
    wire::header(&mut response, "docker-content-digest", digest);
    wire::header(&mut response, "content-length", &length.to_string());
    wire::header(&mut response, "accept-ranges", "bytes");
    if range.is_some() {
        wire::header(
            &mut response,
            "content-range",
            &format!("bytes {}-{}/{}", offset, offset + length - 1, total),
        );
    }
    response
}
