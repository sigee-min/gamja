use super::{MoveClaim, NUM_CELLS, QueueRecord, QueueRuntime, ReceiptCheck, not_inflight};
use contracts::sqs::{
    ChangeMessageVisibilityReq, ExecutionAdmission, MAX_VISIBILITY_TIMEOUT_SECS, SqsError,
    SqsResult,
};

impl QueueRuntime {
    /// One record CAS consumes this live receipt and renews its visibility. A lost
    /// commit reply or timer publication failure leaves recovery to redelivery.
    pub(crate) fn claim_execution(
        &self,
        queue: &QueueRecord,
        req: &ChangeMessageVisibilityReq,
    ) -> SqsResult<ExecutionAdmission> {
        let condition = req
            .execution
            .as_ref()
            .ok_or_else(|| SqsError::invalid_param("Missing execution condition"))?;
        if !(1..=MAX_VISIBILITY_TIMEOUT_SECS).contains(&req.visibility_timeout) {
            return Err(SqsError::invalid_param("Invalid execution visibility"));
        }
        let _write_guard = self.acquire_write_guard()?;
        let (cell, seq, generation) = self.decode_own_receipt(&req.receipt_handle)?;
        let index = usize::from(cell);
        if index >= NUM_CELLS {
            return Err(not_inflight());
        }
        let _op_guard = self.msg_ops.lock(index, seq);
        if let ReceiptCheck::Absent = self.check_receipt(index, seq, generation, Some(true))? {
            return Err(not_inflight());
        }
        let (mut stored, raw) = self
            .durable
            .get_message_raw(&self.qhash, cell, seq)?
            .ok_or_else(not_inflight)?;
        let now = self.clock.now_ms();
        if stored.message_id != condition.message_id
            || stored.receipt_gen != generation
            || stored.visible_at_ms <= now
            || stored.move_claim != MoveClaim::None
        {
            return Err(not_inflight());
        }
        let admission = condition
            .admit(stored.execution, generation, now)
            .ok_or_else(not_inflight)?;
        stored.execution = Some(admission);
        let deadline = stored
            .visible_at_ms
            .max(now.saturating_add(u64::from(req.visibility_timeout) * 1000));
        stored.visible_at_ms = deadline;
        if !self
            .durable
            .update_message_if_eq(&self.qhash, &stored, &raw)?
        {
            return Err(not_inflight());
        }
        self.publish_visibility(queue, (cell, seq, generation), true, deadline, false, false)?;
        Ok(admission)
    }
}
