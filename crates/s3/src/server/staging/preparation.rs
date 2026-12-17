//! Bounded async preparation pipeline for streaming `PreparingPut` ingestion.

use crate::server::request::upload_error;
use bytes::Bytes;
use contracts::{puts::PreparingPut, upload::UploadControl};
use s3s::{S3Result, s3_error};
use tokio::{sync::mpsc, task::JoinHandle};

// The HTTP/1 transport normally delivers frames within this bound. One
// executing frame and one queued frame share the original pool budget.
pub(super) const FRAME_BYTES: usize = 64 * 1024;
pub(super) const QUEUE_BYTES: usize = 2 * FRAME_BYTES;

struct Task {
    sender: Option<mpsc::Sender<Bytes>>,
    result: JoinHandle<S3Result<Box<dyn PreparingPut>>>,
}

impl Drop for Task {
    fn drop(&mut self) {
        self.result.abort();
    }
}

pub(super) struct Preparation {
    inline: Option<Box<dyn PreparingPut>>,
    task: Option<Task>,
    control: UploadControl,
    #[cfg(test)]
    used_task: bool,
}

impl Preparation {
    pub(super) fn new(
        mut input: Box<dyn PreparingPut>,
        charge: Option<Box<dyn Send>>,
        control: UploadControl,
    ) -> Self {
        let mut preparation = Self {
            inline: None,
            task: None,
            control: control.clone(),
            #[cfg(test)]
            used_task: false,
        };
        if let Some(charge) = charge {
            let (sender, mut receiver) = mpsc::channel::<Bytes>(1);
            let request = crate::server::hold_request();
            let result = tokio::spawn(async move {
                // The task retains the charge even if the HTTP body is canceled.
                let _charge = charge;
                let _request = request;
                while let Some(frame) = receiver.recv().await {
                    control
                        .run(input.ingest(&frame, &control))
                        .await
                        .map_err(|err| upload_error(err.into()))?
                        .map_err(upload_error)?;
                    control.progress().map_err(|err| upload_error(err.into()))?;
                }
                Ok(input)
            });
            preparation.task = Some(Task {
                sender: Some(sender),
                result,
            });
            #[cfg(test)]
            {
                preparation.used_task = true;
            }
        } else {
            preparation.inline = Some(input);
        }
        preparation
    }

    pub(super) async fn handle_size(&mut self, bytes: usize) -> S3Result<()> {
        if self.task.is_some() && bytes > FRAME_BYTES {
            self.finish_task().await?;
        }
        Ok(())
    }

    pub(super) async fn feed(&mut self, bytes: &Bytes) -> S3Result<()> {
        if let Some(task) = &self.task {
            let sender = task
                .sender
                .as_ref()
                .ok_or_else(|| s3_error!(InternalError, "PUT preparation sender missing"))?;
            if self
                .control
                .run(sender.send(bytes.clone()))
                .await
                .map_err(|err| upload_error(err.into()))?
                .is_err()
            {
                self.finish_task().await?;
                return Err(s3_error!(
                    InternalError,
                    "PUT preparation stopped before EOF"
                ));
            }
            return Ok(());
        }
        let inline = self
            .inline
            .as_deref_mut()
            .ok_or_else(|| s3_error!(InternalError, "inline PUT preparation missing"))?;
        self.control
            .run(inline.ingest(bytes, &self.control))
            .await
            .map_err(|err| upload_error(err.into()))?
            .map_err(upload_error)?;
        self.control
            .progress()
            .map_err(|err| upload_error(err.into()))
    }

    async fn finish_task(&mut self) -> S3Result<()> {
        if let Some(mut task) = self.task.take() {
            drop(task.sender.take());
            let input = self
                .control
                .run(&mut task.result)
                .await
                .map_err(|err| upload_error(err.into()))?
                .map_err(|_| s3_error!(InternalError))??;
            self.inline = Some(input);
        }
        Ok(())
    }

    pub(super) async fn finish(mut self) -> S3Result<Box<dyn PreparingPut>> {
        self.finish_task().await?;
        self.inline
            .take()
            .ok_or_else(|| s3_error!(InternalError, "finished PUT preparation missing"))
    }
}

