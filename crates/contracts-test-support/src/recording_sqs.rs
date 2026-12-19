//! Outbox sink. Only a configured lookup and single-message sends are expected.
use super::Fault;
use contracts::sqs::*;
use parking_lot::Mutex;

type Accepted = Box<dyn Fn() -> SqsFuture<'static, ()> + Send + Sync>;
#[derive(Default)]
pub struct RecordingSqs {
    sent: Mutex<Vec<SendMessageReq>>,
    pub before_send: Fault,
    pub after_send: Option<Accepted>,
    pub endpoint: Option<&'static str>,
}
impl RecordingSqs {
    pub fn with_lookup(endpoint: &'static str) -> Self {
        Self {
            endpoint: Some(endpoint),
            ..Self::default()
        }
    }
    pub fn messages(&self) -> Vec<SendMessageReq> {
        self.sent.lock().clone()
    }
    pub fn record_message(&self, req: SendMessageReq) -> model::Result<usize> {
        self.before_send.check()?;
        let mut sent = self.sent.lock();
        sent.push(req);
        Ok(sent.len())
    }
}

#[macro_export]
macro_rules! reject_sqs_ops {
    ($($method:ident($req:ty) -> $resp:ty,)+) => {
        $(
            fn $method<'a>(&'a self, _: &'a $req) -> $crate::contracts::sqs::SqsFuture<'a, $resp> {
                panic!("unexpected SQS operation {}", stringify!($method))
            }
        )+
    };
}

#[macro_export]
macro_rules! reject_sqs_management {
    () => {
        $crate::reject_sqs_ops! {
            delete_queue($crate::contracts::sqs::DeleteQueueReq) -> (),
            get_queue_attributes($crate::contracts::sqs::GetQueueAttributesReq) -> $crate::contracts::sqs::GetQueueAttributesResp,
            list_queues($crate::contracts::sqs::ListQueuesReq) -> $crate::contracts::sqs::ListQueuesResp,
            purge_queue($crate::contracts::sqs::PurgeQueueReq) -> (),
            send_message_batch($crate::contracts::sqs::SendMessageBatchReq) -> $crate::contracts::sqs::SendMessageBatchResp,
            delete_message_batch($crate::contracts::sqs::DeleteMessageBatchReq) -> $crate::contracts::sqs::DeleteMessageBatchResp,
            change_message_visibility_batch($crate::contracts::sqs::ChangeMessageVisibilityBatchReq) -> $crate::contracts::sqs::ChangeMessageVisibilityBatchResp,
            add_permission($crate::contracts::sqs::AddPermissionReq) -> (),
            remove_permission($crate::contracts::sqs::RemovePermissionReq) -> (),
            tag_queue($crate::contracts::sqs::TagQueueReq) -> (),
            untag_queue($crate::contracts::sqs::UntagQueueReq) -> (),
            list_queue_tags($crate::contracts::sqs::ListQueueTagsReq) -> $crate::contracts::sqs::ListQueueTagsResp,
            list_dead_letter_source_queues($crate::contracts::sqs::ListDeadLetterSourceQueuesReq) -> $crate::contracts::sqs::ListDeadLetterSourceQueuesResp,
            cancel_message_move_task($crate::contracts::sqs::CancelMessageMoveTaskReq) -> $crate::contracts::sqs::CancelMessageMoveTaskResp,
            list_message_move_tasks($crate::contracts::sqs::ListMessageMoveTasksReq) -> $crate::contracts::sqs::ListMessageMoveTasksResp,
            get_queue_authz_info(str) -> $crate::contracts::sqs::QueueAuthzInfo,
        }
    };
}

impl SqsPort for RecordingSqs {
    fn get_queue_url<'a>(&'a self, req: &'a GetQueueUrlReq) -> SqsFuture<'a, GetQueueUrlResp> {
        let Some(endpoint) = self.endpoint else {
            panic!("unexpected queue lookup")
        };
        Box::pin(async move {
            Ok(GetQueueUrlResp {
                queue_url: format!("{endpoint}/{}/{}", req.namespace, req.queue_name),
            })
        })
    }
    fn send_message<'a>(&'a self, req: &'a SendMessageReq) -> SqsFuture<'a, SendMessageResp> {
        Box::pin(async move {
            let n = self
                .record_message(req.clone())
                .map_err(|e| SqsError::internal(e.to_string()))?;
            if let Some(f) = &self.after_send {
                f().await?;
            }
            Ok(SendMessageResp {
                message_id: format!("msg-{n}"),
                md5_of_message_body: "0".repeat(32),
                md5_of_message_attributes: None,
                md5_of_message_system_attributes: None,
                sequence_number: None,
            })
        })
    }
    crate::reject_sqs_management!();
    crate::reject_sqs_ops! {
        create_queue(CreateQueueReq) -> CreateQueueResp,
        set_queue_attributes(SetQueueAttributesReq) -> (),
        receive_message(ReceiveMessageReq) -> ReceiveMessageResp,
        delete_message(DeleteMessageReq) -> (),
        claim_execution(ChangeMessageVisibilityReq) -> ExecutionAdmission,
        change_message_visibility(ChangeMessageVisibilityReq) -> (),
        start_message_move_task(StartMessageMoveTaskReq) -> StartMessageMoveTaskResp,
        peek_messages(PeekMessagesReq) -> PeekMessagesResp,
        send_message_by_id(SendMessageByIdReq) -> (),
        send_redriven_message(SendRedrivenMessageReq) -> (),
        claim_message_by_cursor(ClaimMessageByCursorReq) -> ClaimMessageByCursorResp,
    }
}
