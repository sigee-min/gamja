use super::*;
use contracts::shard::{ReadReply, ReadRequest};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::Frame;
use tokio::sync::OwnedSemaphorePermit;
pub(crate) struct OpenedRead {
    pub(crate) read: ReadReply,
    pub(super) total: u64,
    permit: OwnedSemaphorePermit,
}
impl Gateway {
    pub(crate) async fn open_object(&self, key: String) -> Result<OpenedRead> {
        self.open_selected(move |state| {
            Ok(contracts::shard::read(
                &state.objects,
                ReadRequest {
                    dataset: state.config.dataset,
                    key: &key,
                    expected_version: None,
                },
            )?)
        })
        .await
    }
    pub(super) async fn open_selected(
        &self,
        open: impl FnOnce(&crate::server::State) -> Result<ReadReply> + Send + 'static,
    ) -> Result<OpenedRead> {
        if self.state.is_closed() {
            return Err(Error::busy());
        }
        let permit = self
            .state
            .workers
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Error::busy())?;
        if self.state.is_closed() {
            return Err(Error::busy());
        }
        let state = self.state.clone();
        tokio::task::spawn_blocking(move || {
            let read = open(&state)?;
            Ok(OpenedRead {
                total: read.object.size,
                read,
                permit,
            })
        })
        .await
        .map_err(|_| Error::new(500, "UNKNOWN", "registry read open failed"))?
    }
    pub(crate) fn owned_object_reply(
        &self,
        opened: OpenedRead,
        media: String,
        digest: String,
        range: Option<(u64, u64)>,
    ) -> Result<Reply> {
        let (offset, length) = range.unwrap_or((0, opened.total));
        let mut reply = response_headers(opened.total, &media, &digest, range);
        if length == 0 {
            return Ok(reply);
        }
        let frames = opened.read.body.supports_frames();
        let (mut writer, receiver) = streaming::frame_channel(
            streaming::Config {
                buffer_bytes: self.state.config.stream_buffer_bytes,
                buffer_count: self.state.config.stream_buffer_count,
            },
            length,
            self.state.config.memory_reserve.as_ref(),
        )?;
        let OpenedRead { read, permit, .. } = opened;
        let producer = writer.hold_until_last_frame(Box::new(permit))?;
        tokio::task::spawn_blocking(move || {
            let _producer = producer;
            let mut writer = writer;
            let result = if frames {
                read.body.frames(offset, length, &mut writer)
            } else {
                read.body.copy(
                    offset,
                    length,
                    &mut contracts::frames::CopyWriter(&mut writer),
                )
            };
            writer.finish(result.map_err(|_| std::io::Error::other("registry owned read failed")));
        });
        let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
            receiver
                .recv()
                .await
                .map(|item| (item.map(Frame::data), receiver))
        });
        *reply.body_mut() = StreamBody::new(stream).boxed_unsync();
        Ok(reply)
    }
}

#[cfg(test)]
mod tests;
