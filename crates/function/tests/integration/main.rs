mod aws_contract;
mod esm_hardening;
mod esm_integration;
#[forbid(unsafe_code)]
#[allow(clippy::unwrap_used)]
#[path = "../support/esm_tables.rs"]
mod esm_tables;
mod sqs_dlq;
mod store_integration;

#[derive(Default)]
pub struct NoopAsyncQueue;

#[async_trait::async_trait]
impl function::dlq::DeadLetterQueue for NoopAsyncQueue {
    async fn enqueue_dead_letter(
        &self,
        _: &str,
        _: function::record::AsyncInvocationEnvelope,
    ) -> function::FunctionResult<()> {
        Ok(())
    }

    async fn list_dead_letters(
        &self,
        _: &str,
        _: Option<&str>,
        _: Option<&str>,
        _: usize,
    ) -> function::FunctionResult<function::dlq::ListDeadLettersResponse> {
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
    ) -> function::FunctionResult<function::dlq::RedriveDeadLettersResponse> {
        Ok(function::dlq::RedriveDeadLettersResponse {
            task_handle: None,
            redriven_count: Some(0),
            next_page: None,
        })
    }
}

#[async_trait::async_trait]
impl function::ports::AsyncInvocationQueue for NoopAsyncQueue {
    async fn enqueue(
        &self,
        _: function::record::AsyncInvocationEnvelope,
    ) -> function::FunctionResult<()> {
        Ok(())
    }

    async fn poll(
        &self,
        _: usize,
        _: u32,
        _: u32,
    ) -> function::FunctionResult<Vec<function::ports::AsyncInvocationDelivery>> {
        Ok(Vec::new())
    }

    async fn ack(&self, _: &str) -> function::FunctionResult<()> {
        Ok(())
    }

    async fn nack_with_delay(&self, _: &str, _: u32) -> function::FunctionResult<()> {
        Ok(())
    }
}
