#![forbid(unsafe_code)]

mod esm_integration;
#[allow(clippy::unwrap_used)]
#[path = "../support/esm_tables.rs"]
mod esm_tables;
mod sqs_dlq;
mod store_integration;

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use function::FunctionResult;
use tokio::sync::Notify;

#[derive(Default)]
pub struct TestAsyncQueue(
    pub Option<tokio::sync::mpsc::UnboundedSender<function::record::AsyncInvocationEnvelope>>,
);

pub type NoopAsyncQueue = TestAsyncQueue;

#[async_trait]
impl function::dlq::DeadLetterQueue for TestAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        _: &str,
        _: function::record::AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> FunctionResult<function::dlq::ListDeadLettersResponse> {
        Ok(function::dlq::ListDeadLettersResponse {
            dead_letters: Vec::new(),
            next_page: None,
        })
    }

    async fn redrive_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<usize>,
        _: Option<&str>,
    ) -> FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        Ok(function::dlq::RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(0),
            next_page: None,
        })
    }
}

#[async_trait]
impl function::ports::AsyncInvocationQueue for TestAsyncQueue {
    async fn enqueue(
        &self,
        envelope: function::record::AsyncInvocationEnvelope,
    ) -> FunctionResult<()> {
        if let Some(deliveries) = &self.0 {
            let _ = deliveries.send(envelope);
        }
        Ok(())
    }

    async fn poll(
        &self,
        _: usize,
        _: u32,
        _: u32,
    ) -> FunctionResult<Vec<function::ports::AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> FunctionResult<()> {
        Ok(())
    }
}

pub struct ChildGuard {
    pub counter: Arc<AtomicUsize>,
    pub on_zero: Option<Arc<Notify>>,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.counter.fetch_sub(1, Ordering::SeqCst) == 1
            && let Some(notify) = &self.on_zero
        {
            notify.notify_waiters();
        }
    }
}

pub async fn wait_until(notify: &Notify, mut cond: impl FnMut() -> bool, msg: &str) {
    assert!(
        tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                let notified = notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if cond() {
                    break;
                }
                notified.await;
            }
        })
        .await
        .is_ok(),
        "{msg}"
    );
}
