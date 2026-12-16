//! Thread-safe standalone 2-plane Autopilot runtime service.

use crate::{
    ask_confirm::{
        AskResponse, CONVERSATIONAL_CONFIRM_WINDOW_MS, build_suggested_prompts,
        collect_referenced_prescriptions, execute_conversational_directive,
        parse_conversational_directive,
    },
    backend::{AutopilotRuntimeBackend, ControllerBackend},
    read_snapshot::AutopilotReadSnapshot,
};
use arc_swap::ArcSwap;
use autopilot::{
    AlertEvent, AutopilotConfig, AutopilotDurabilityPort, AutopilotEngine, HumanApprovalCard,
    OperatorAnswer, PlatformTableAutopilotStore, PreparedAsk, PreparedDecide, PreparedTicket,
    TicketOutcome, Tier2ApprovalMode, now_ms, scrub_outbound,
};
use contracts::events::EventSeverity;
use model::{Error, Result};
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::Mutex;

pub use crate::dto::{
    ApproveRequest, AskRequest, AutopilotMetrics, AutopilotStatusReply, DecideRequest,
    PrescriptionsReply, RejectRequest, SetModeReply, SetModeRequest, alert_from_cloud_event,
};

pub(crate) fn validate_alert_record(alert: &AlertEvent) -> std::result::Result<(), &'static str> {
    if alert.subject.trim().is_empty() || alert.event_type.trim().is_empty() {
        return Err("autopilot ticket requires non-empty subject and event_type");
    }
    Ok(())
}

/// Thread-safe standalone Autopilot service coordinating `AutopilotEngine`, wait-free read
/// snapshots (`ArcSwap`), and metrics without holding the engine lock across external LLM I/O.
#[derive(Clone)]
pub struct AutopilotService {
    backend: Arc<dyn AutopilotRuntimeBackend>,
    engine: Arc<Mutex<AutopilotEngine>>,
    read_snapshot: Arc<ArcSwap<AutopilotReadSnapshot>>,
    metrics: Arc<AutopilotMetrics>,
}

impl AutopilotService {
    /// Construct a production [`AutopilotService`] backed by a live [`ControllerBackend`]
    /// and mandatory durable `_gamja.autopilot.*` [`PlatformTableAutopilotStore`].
    pub fn new(
        config: AutopilotConfig,
        backend: Arc<ControllerBackend>,
        store: Arc<PlatformTableAutopilotStore>,
    ) -> Result<Self> {
        let llm_enabled = config.is_llm_enabled();
        let mut engine = AutopilotEngine::with_durability(
            config,
            backend.clone(),
            store as Arc<dyn AutopilotDurabilityPort>,
        )
        .map_err(Error::backend)?;
        engine.suspend_writes();
        let initial_snapshot = Arc::new(AutopilotReadSnapshot::from_engine(&engine));
        Ok(Self {
            backend,
            engine: Arc::new(Mutex::new(engine)),
            read_snapshot: Arc::new(ArcSwap::new(initial_snapshot)),
            metrics: AutopilotMetrics::new(llm_enabled),
        })
    }

    #[cfg(test)]
    pub(crate) fn new_in_memory_for_test(
        config: AutopilotConfig,
        backend: Arc<dyn AutopilotRuntimeBackend>,
    ) -> Result<Self> {
        let llm_enabled = config.is_llm_enabled();
        let engine = AutopilotEngine::new(config, backend.clone()).map_err(Error::backend)?;
        let initial_snapshot = Arc::new(AutopilotReadSnapshot::from_engine(&engine));
        Ok(Self {
            backend,
            engine: Arc::new(Mutex::new(engine)),
            read_snapshot: Arc::new(ArcSwap::new(initial_snapshot)),
            metrics: AutopilotMetrics::new(llm_enabled),
        })
    }

    #[cfg(test)]
    pub(crate) fn new_with_durability_for_test(
        config: AutopilotConfig,
        backend: Arc<dyn AutopilotRuntimeBackend>,
        store: Arc<PlatformTableAutopilotStore>,
    ) -> Result<Self> {
        let llm_enabled = config.is_llm_enabled();
        let engine = AutopilotEngine::with_durability(
            config,
            backend.clone(),
            store as Arc<dyn AutopilotDurabilityPort>,
        )
        .map_err(Error::backend)?;
        let initial_snapshot = Arc::new(AutopilotReadSnapshot::from_engine(&engine));
        Ok(Self {
            backend,
            engine: Arc::new(Mutex::new(engine)),
            read_snapshot: Arc::new(ArcSwap::new(initial_snapshot)),
            metrics: AutopilotMetrics::new(llm_enabled),
        })
    }

    // TablePort is synchronous. Acquire the engine asynchronously, then keep
    // the guard through publication without blocking a Tokio reactor thread.
    async fn engine_phase<T: Send + 'static>(
        &self,
        op: impl FnOnce(&mut AutopilotEngine) -> std::result::Result<T, autopilot::AutopilotError>
        + Send
        + 'static,
    ) -> Result<(tokio::sync::OwnedMutexGuard<AutopilotEngine>, T)> {
        let mut engine = self.engine.clone().lock_owned().await;
        gateway_kit::runtime::spawn_blocking_mutation("autopilot engine phase", move || {
            let result = op(&mut engine)?;
            Ok((engine, result))
        })
        .await
    }

    pub(crate) async fn reload_state_snapshot(
        &self,
    ) -> Result<tokio::sync::OwnedMutexGuard<AutopilotEngine>> {
        self.engine_phase(AutopilotEngine::reload_from_durability)
            .await
            .map(|(engine, ())| engine)
    }

    async fn require_leader(&self) -> Result<()> {
        self.engine_phase(|engine| engine.require_leader())
            .await
            .map(drop)
    }

    pub fn metrics(&self) -> &Arc<AutopilotMetrics> {
        &self.metrics
    }

    pub(crate) async fn engine_lock(&self) -> tokio::sync::MutexGuard<'_, AutopilotEngine> {
        self.engine.lock().await
    }

    pub(crate) fn record_ask_metric(&self) {
        self.metrics.ask_total.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn is_card_window_valid(&self, card: &HumanApprovalCard, now_ms: u64) -> bool {
        now_ms.saturating_sub(card.created_at_ms) <= CONVERSATIONAL_CONFIRM_WINDOW_MS
    }

    pub async fn set_mode(self: &Arc<Self>, req: SetModeRequest) -> Result<SetModeReply> {
        let mode = Tier2ApprovalMode::parse(&req.mode).ok_or(Error::InvalidArgument(
            "invalid tier2_approval_mode; expected auto_approve, advisory, or manual_only".into(),
        ))?;
        let (engine, ()) = self
            .engine_phase(move |engine| engine.set_tier2_approval_mode(mode))
            .await?;
        self.sync_after_card_decision(&engine);
        Ok(SetModeReply {
            tier2_approval_mode: engine.tier2_approval_mode(),
            circuit_breaker: engine.circuit_breaker_status(),
        })
    }

    pub async fn ingest_ticket(&self, mut alert: AlertEvent) -> Result<serde_json::Value> {
        if alert.timestamp_ms == 0 {
            alert.timestamp_ms = now_ms();
        }
        self.ingest_alert(alert).await
    }

    async fn sync_maintenance_for(
        &self,
        cluster: &str,
    ) -> Result<autopilot::ControllerMaintenance> {
        let backend = self.backend.clone();
        let cluster = cluster.to_owned();
        tokio::task::spawn_blocking(move || backend.sync_maintenance_markers(&cluster))
            .await
            .map_err(|_| Error::ResourceExhausted("maintenance sync worker failed".into()))?
    }

    pub async fn ingest_alert(&self, alert: AlertEvent) -> Result<serde_json::Value> {
        self.ingest_position(alert, None).await
    }

    pub(crate) async fn ingest_position(
        &self,
        alert: AlertEvent,
        position: Option<(u64, u64)>,
    ) -> Result<serde_json::Value> {
        self.require_leader().await?;
        validate_alert_record(&alert).map_err(|msg| Error::InvalidArgument(msg.into()))?;

        // Sync live controller `in_flight_maintenance` markers without holding the engine mutex across RPCs.
        let maintenance = self.sync_maintenance_for(&alert.cluster).await?;

        // Phase 1 (Short Lock): register maintenance markers, run Plane 1 evaluation, publish
        // snapshot so newly queued pending cards are immediately visible, then release lock.
        let pending_review = {
            let (engine, prepared) = self
                .engine_phase(move |engine| {
                    engine
                        .maintenance_guard_mut()
                        .replace_controller(maintenance);
                    tokio::runtime::Handle::current()
                        .block_on(engine.prepare_event(alert, position))
                })
                .await?;
            match prepared {
                PreparedTicket::Done(outcome) => {
                    return Ok(self.finish_ticket_response(&engine, *outcome));
                }
                PreparedTicket::NeedsTier2Review(pending) => {
                    self.sync_after_card_decision(&engine);
                    pending
                }
            }
        };

        // Phase 2 (Unlocked Async I/O): await Tier-2 Decision AI LLM review completely lock-free.
        let completed = (*pending_review).execute_review().await;

        // Phase 3 (Short Lock): re-validate mode/card/circuit-breaker, commit & publish snapshot.
        let (engine, outcome) = self
            .engine_phase(move |engine| {
                tokio::runtime::Handle::current().block_on(engine.commit_ticket(completed))
            })
            .await?;
        Ok(self.finish_ticket_response(&engine, outcome))
    }

    pub(crate) async fn replayed(&self, previous: u64, seq: u64) -> Result<bool> {
        let (_, done) = self
            .engine_phase(move |engine| engine.outbox_replay(previous, seq))
            .await?;
        Ok(done)
    }

    pub(crate) async fn record_skip(
        &self,
        previous: u64,
        seq: u64,
        reason: &'static str,
    ) -> Result<()> {
        let (engine, ()) = self
            .engine_phase(move |engine| engine.skip_outbox(previous, seq, reason))
            .await?;
        self.sync_after_card_decision(&engine);
        Ok(())
    }

    fn finish_ticket_response(
        &self,
        engine: &AutopilotEngine,
        outcome: TicketOutcome,
    ) -> serde_json::Value {
        self.metrics.tickets_total.fetch_add(1, Ordering::Relaxed);
        if matches!(outcome, TicketOutcome::CoalescedDuplicate { .. }) {
            self.metrics
                .incidents_coalesced_total
                .fetch_add(1, Ordering::Relaxed);
        }
        let chain_valid = self.sync_after_card_decision(engine);
        let pending_count = engine.pending_cards().len();
        let prescriptions_count = engine.prescriptions().len();

        serde_json::json!({
            "configured": true,
            "native_decision_enabled": true,
            "llm_enabled": engine.is_llm_enabled(),
            "tier2_approval_mode": engine.tier2_approval_mode(),
            "circuit_breaker": engine.circuit_breaker_status(),
            "outcome": outcome,
            "pending_count": pending_count,
            "prescriptions_count": prescriptions_count,
            "chain_valid": chain_valid,
        })
    }

    /// Run Plane 1 on-demand native decision evaluation (`POST /v1/autopilot/decide`).
    pub async fn decide(&self, req: DecideRequest) -> Result<serde_json::Value> {
        // A rejected outbox read can also suspend cursor initialization.
        // Surface the snapshot error before checking the write gate.
        let alert = self.build_decide_alert(req).await?;
        self.require_leader().await?;
        let maintenance = self.sync_maintenance_for(&alert.cluster).await?;

        // Phase 1 (Short Lock): evaluate Plane 1 rules, publish pending snapshot, release lock.
        let pending_review = {
            let (engine, prepared) = self
                .engine_phase(move |engine| {
                    engine
                        .maintenance_guard_mut()
                        .replace_controller(maintenance);
                    tokio::runtime::Handle::current().block_on(engine.prepare_decide(alert))
                })
                .await?;
            match prepared {
                PreparedDecide::Done(eval) => {
                    return self.finish_decide_response(&engine, *eval);
                }
                PreparedDecide::NeedsTier2Review(pending) => {
                    self.sync_after_card_decision(&engine);
                    pending
                }
            }
        };

        // Phase 2 (Unlocked Async I/O): await Tier-2 Decision AI LLM review completely lock-free.
        let completed = (*pending_review).execute_review().await;

        // Phase 3 (Short Lock): re-validate mode/card/circuit-breaker, commit & publish snapshot.
        let (engine, eval) = self
            .engine_phase(move |engine| {
                tokio::runtime::Handle::current().block_on(engine.commit_decide(completed))
            })
            .await?;
        self.finish_decide_response(&engine, eval)
    }

    fn finish_decide_response(
        &self,
        engine: &AutopilotEngine,
        eval: autopilot::DecisionEvalResult,
    ) -> Result<serde_json::Value> {
        self.sync_after_card_decision(engine);
        let mut out = serde_json::to_value(eval).map_err(Error::backend)?;
        if let Some(obj) = out.as_object_mut() {
            obj.insert(
                "tier2_approval_mode".to_owned(),
                serde_json::to_value(engine.tier2_approval_mode()).map_err(Error::backend)?,
            );
            obj.insert(
                "circuit_breaker".to_owned(),
                serde_json::to_value(engine.circuit_breaker_status()).map_err(Error::backend)?,
            );
        }
        Ok(out)
    }

    async fn build_decide_alert(&self, req: DecideRequest) -> Result<AlertEvent> {
        if let Some(mut alert) = req.alert {
            if alert.timestamp_ms == 0 {
                alert.timestamp_ms = now_ms();
            }
            if alert.subject.trim().is_empty() || alert.event_type.trim().is_empty() {
                return Err(Error::InvalidArgument(
                    "autopilot decide alert requires non-empty subject and event_type".into(),
                ));
            }
            return Ok(alert);
        }

        let backend = self.backend.clone();
        let (live_cluster, live_details) =
            tokio::task::spawn_blocking(move || backend.live_decision_snapshot())
                .await
                .map_err(|_| Error::ResourceExhausted("snapshot worker failed".into()))??;

        let ts = req.timestamp_ms.unwrap_or_else(now_ms);
        let has_custom_signal = req.kind.is_some()
            || req.event_type.is_some()
            || req.summary.is_some()
            || req.details.is_some();
        let cluster = req
            .cluster
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or(live_cluster);
        let zone = req
            .zone
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let subject = req
            .subject
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| cluster.clone());
        let event_type = req
            .kind
            .or(req.event_type)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "io.gamja.cluster.on_demand_check".to_owned());
        let severity = req.severity.unwrap_or(if has_custom_signal {
            EventSeverity::Warning
        } else {
            EventSeverity::Info
        });
        let summary = req
            .summary
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "On-demand native decision evaluation".to_owned());
        let details = merge_details(live_details, req.details);

        Ok(AlertEvent {
            event_id: format!("decide-{ts}"),
            cluster,
            zone,
            subject,
            event_type,
            severity,
            timestamp_ms: ts,
            summary,
            details,
        })
    }

    /// Wait-free O(1) read from the latest published `ArcSwap<AutopilotReadSnapshot>`.
    pub async fn prescriptions(&self) -> Result<PrescriptionsReply> {
        Ok(self.read_snapshot.load().prescriptions_reply())
    }

    pub async fn ask(&self, req: AskRequest) -> Result<serde_json::Value> {
        self.ask_with_actor(req, None).await
    }

    pub async fn ask_with_actor(
        &self,
        req: AskRequest,
        actor: Option<&str>,
    ) -> Result<serde_json::Value> {
        self.require_leader().await?;
        let question = req.question.trim();
        if question.is_empty() || question.len() > 8192 {
            return Err(Error::InvalidArgument(
                "autopilot question must be 1..=8192 bytes".into(),
            ));
        }

        let op = autopilot::engine::AskOperation::new(
            actor,
            req.request_id.as_deref(),
            &req.question,
            req.context.as_deref(),
        )?;
        if let Some(directive) = parse_conversational_directive(question) {
            if req.request_id.is_some() {
                return Err(Error::InvalidArgument(
                    "request_id unsupported for directives".into(),
                ));
            }
            let service = self.clone();
            let actor = actor.map(str::to_owned);
            return gateway_kit::runtime::spawn_blocking_mutation(
                "autopilot directive",
                move || {
                    tokio::runtime::Handle::current().block_on(execute_conversational_directive(
                        &service,
                        directive,
                        actor.as_deref(),
                    ))
                },
            )
            .await;
        }

        let context = match req.context {
            Some(c) if !c.trim().is_empty() => scrub_outbound(&c).sanitized,
            _ => {
                let backend = self.backend.clone();
                let meta = tokio::task::spawn_blocking(move || backend.snapshot_metadata())
                    .await
                    .map_err(|_| {
                        Error::ResourceExhausted("metadata snapshot worker failed".into())
                    })?;
                match meta {
                    Ok(val) => scrub_outbound(&val.to_string()).sanitized,
                    Err(_) => "cluster metadata unavailable".to_owned(),
                }
            }
        };

        // Phase 1 (Short Lock): scrub inputs & grounded native context, prepare LLM plan, release lock.
        let plan = {
            self.metrics.ask_total.fetch_add(1, Ordering::Relaxed);
            let prompt = question.to_owned();

            let (engine, prepared) = self
                .engine_phase(move |engine| {
                    engine.prepare_request(op, &prompt, &context, now_ms(), |e, a| {
                        Self::render_ask(e, &prompt, a)
                    })
                })
                .await?;
            match prepared {
                PreparedAsk::Immediate(ans) => {
                    self.publish_snapshot_and_metrics(&engine);
                    return Ok(ans);
                }
                PreparedAsk::Execute(plan) => plan,
            }
        };

        // Phase 2 (Unlocked Async I/O): run chat_completion & read-only tools completely lock-free.
        let completed = plan.execute().await?;

        // Phase 3 (Short Lock): commit audit entries/cards and publish snapshot.
        let prompt = question.to_owned();
        let (engine, ans) = self
            .engine_phase(move |engine| {
                engine.commit_request(completed, |e, a| Self::render_ask(e, &prompt, a))
            })
            .await?;
        self.publish_snapshot_and_metrics(&engine);
        Ok(ans)
    }

    fn render_ask(
        engine: &AutopilotEngine,
        question: &str,
        ans: OperatorAnswer,
    ) -> std::result::Result<serde_json::Value, autopilot::AutopilotError> {
        let audit_seq = engine.audit_log().head_seq();
        let llm_enabled = engine.is_llm_enabled();
        let pending = engine.pending_cards();
        let rx_list = engine.prescriptions();
        let prescriptions_referenced =
            collect_referenced_prescriptions(rx_list, question, &ans.answer);
        let suggested_prompts = build_suggested_prompts(&pending, rx_list, llm_enabled);
        let mode = if llm_enabled {
            "assisted"
        } else {
            "native_only"
        };

        let resp = AskResponse {
            configured: true,
            native_decision_enabled: true,
            llm_enabled,
            mode,
            answer: ans.answer,
            model_used: Some(ans.model_used),
            escalated_to_deep: ans.escalated_to_deep,
            steps_taken: ans.steps_taken,
            step_cap_reached: ans.step_cap_reached,
            blocked_cards: ans.blocked_cards,
            rejected_forbidden_tools: ans.rejected_forbidden_tools,
            scrub_report: ans.scrub_report,
            suggested_prompts,
            prescriptions_referenced,
            audit_seq,
            decision_status: None,
            card: None,
            execution_result: None,
        };
        serde_json::to_value(resp).map_err(|e| autopilot::AutopilotError::Backend(e.to_string()))
    }

    fn publish_snapshot_and_metrics(&self, engine: &AutopilotEngine) -> Arc<AutopilotReadSnapshot> {
        let snapshot = Arc::new(AutopilotReadSnapshot::from_engine(engine));
        self.read_snapshot.store(Arc::clone(&snapshot));
        self.metrics
            .approvals_pending
            .store(snapshot.pending_count() as u64, Ordering::Relaxed);
        self.metrics
            .audit_chain_valid
            .store(snapshot.chain_valid(), Ordering::Release);
        snapshot
    }

    pub(crate) fn sync_after_card_decision(&self, engine: &AutopilotEngine) -> bool {
        self.publish_snapshot_and_metrics(engine).chain_valid()
    }

    /// Wait-free O(1) read from the latest published `ArcSwap<AutopilotReadSnapshot>`.
    pub async fn status(&self) -> Result<AutopilotStatusReply> {
        Ok(self.read_snapshot.load().status_reply())
    }

    pub async fn approve_card(&self, card_id: &str, actor: &str) -> Result<serde_json::Value> {
        let (card_id, actor) = (card_id.to_owned(), actor.to_owned());
        let (engine, result) = self
            .engine_phase(move |engine| {
                Ok(
                    tokio::runtime::Handle::current().block_on(engine.approve_card(
                        &card_id,
                        &actor,
                        now_ms(),
                    )),
                )
            })
            .await?;
        let exec = match result {
            Ok(exec) => exec,
            Err(err) => {
                if !matches!(err, autopilot::AutopilotError::Unavailable(_)) {
                    self.sync_after_card_decision(&engine);
                }
                return Err(err.into());
            }
        };
        let chain_valid = self.sync_after_card_decision(&engine);
        Ok(serde_json::json!({
            "card": exec.card,
            "execution_result": exec.execution_result,
            "chain_valid": chain_valid,
        }))
    }

    pub async fn reject_card(
        &self,
        card_id: &str,
        actor: &str,
        reason: &str,
    ) -> Result<serde_json::Value> {
        let (card_id, actor, reason) = (card_id.to_owned(), actor.to_owned(), reason.to_owned());
        let (engine, card) = self
            .engine_phase(move |engine| engine.reject_card(&card_id, &actor, &reason, now_ms()))
            .await?;
        let chain_valid = self.sync_after_card_decision(&engine);
        Ok(serde_json::json!({
            "card": card,
            "chain_valid": chain_valid,
        }))
    }
}

fn merge_details(live: serde_json::Value, extra: Option<serde_json::Value>) -> serde_json::Value {
    match (live, extra) {
        (serde_json::Value::Object(mut base), Some(serde_json::Value::Object(ovr))) => {
            for (k, v) in ovr {
                base.insert(k, v);
            }
            serde_json::Value::Object(base)
        }
        (base, None) => base,
        (_, Some(ovr)) => ovr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(s: &str) -> AlertEvent {
        AlertEvent {
            event_id: format!("evt-{s}"),
            cluster: "c".into(),
            zone: "z".into(),
            subject: s.into(),
            event_type: "io.gamja.cluster.node_degraded".into(),
            severity: EventSeverity::Critical,
            timestamp_ms: now_ms(),
            summary: s.into(),
            details: serde_json::json!({"offline_nodes":1}),
        }
    }

    #[tokio::test]
    async fn confirmation_window_evaluates_strictly_from_persisted_created_at_ms() {
        let svc = AutopilotService::new_in_memory_for_test(
            AutopilotConfig::default(),
            Arc::new(crate::backend::MockDisconnectedBackend),
        )
        .unwrap();
        let fresh_alert = alert("node-01");
        let mut expired_alert = alert("node-02");
        expired_alert.timestamp_ms =
            now_ms().saturating_sub(CONVERSATIONAL_CONFIRM_WINDOW_MS + 5_000);
        svc.ingest_alert(fresh_alert).await.unwrap();
        svc.ingest_alert(expired_alert).await.unwrap();

        let pending: Vec<HumanApprovalCard> = svc
            .engine_lock()
            .await
            .pending_cards()
            .into_iter()
            .cloned()
            .collect();
        assert_eq!(pending.len(), 2);
        let now = now_ms();
        assert!(svc.is_card_window_valid(&pending[0], now));
        assert!(!svc.is_card_window_valid(&pending[1], now));

        // Approving fresh card without controller fails closed while remaining pending.
        let approve_err = svc
            .approve_card(&pending[0].card_id, "alice")
            .await
            .unwrap_err();
        assert!(
            approve_err
                .to_string()
                .contains("controller endpoint not configured"),
            "unexpected approve_card error: {approve_err}"
        );
        svc.reject_card(&pending[0].card_id, "alice", "no-ctrl")
            .await
            .unwrap();

        // Conversational confirm on expired card rejects strictly from persisted `created_at_ms`.
        let expired_reply = svc
            .ask(AskRequest {
                request_id: None,
                question: format!("confirm {}", pending[1].card_id),
                context: None,
            })
            .await
            .unwrap();
        assert_eq!(expired_reply["decision_status"], "expired");
        assert!(svc.engine_lock().await.pending_cards().is_empty());
    }
}
