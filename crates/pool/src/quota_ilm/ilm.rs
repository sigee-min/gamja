pub use contracts::ops::{IlmAction, IlmRule};
use model::Result;
use serde::{Deserialize, Serialize};

pub const MS_PER_DAY: u64 = 86_400_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum IlmStorageClass {
    Hot,
    Cold,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmObject {
    pub dataset_id: u64,
    pub key: String,
    pub created_at_ms: u64,
    pub size_bytes: u64,
    pub storage_class: IlmStorageClass,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmPlannedAction {
    pub dataset_id: u64,
    pub key: String,
    pub rule_id: String,
    pub age_days: u64,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IlmPlan {
    pub to_cold: Vec<IlmPlannedAction>,
    pub to_expire: Vec<IlmPlannedAction>,
    pub skipped_internal: usize,
}

/// Returns `true` for internal Gamja system prefixes (`b"\x80"`, `b"\x81"`, `b"\x82"`,
/// UTF-8 `\u{0080}..\u{0082}`, and `_gamja_ops`) that ILM must never transition or expire.
pub fn is_internal_system_key(key: &[u8]) -> bool {
    if key.starts_with(b"\x80") || key.starts_with(b"\x81") || key.starts_with(b"\x82") {
        return true;
    }
    if key.starts_with("\u{0080}".as_bytes())
        || key.starts_with("\u{0081}".as_bytes())
        || key.starts_with("\u{0082}".as_bytes())
    {
        return true;
    }
    if key.starts_with(b"_gamja_ops") {
        return true;
    }
    if let Ok(s) = std::str::from_utf8(key) {
        return s.split('/').any(|seg| seg == "_gamja_ops");
    }
    false
}

/// Pure deterministic Information Lifecycle Management evaluator.
pub struct IlmEvaluator;

impl IlmEvaluator {
    /// Evaluate `rules` against `objects` at `now_ms`.
    /// Safely skips all internal system keys (`b"\x82"`, `b"\x80"`, `b"\x81"`, `_gamja_ops`)
    /// even if a rule has an empty or matching prefix.
    pub fn evaluate(rules: &[IlmRule], objects: &[IlmObject], now_ms: u64) -> IlmPlan {
        let mut plan = IlmPlan::default();
        let active_rules: Vec<&IlmRule> = rules.iter().filter(|r| r.enabled).collect();

        for obj in objects {
            if is_internal_system_key(obj.key.as_bytes()) {
                plan.skipped_internal += 1;
                continue;
            }
            classify_object(&active_rules, obj, now_ms, &mut plan);
        }

        sort_planned_actions(&mut plan.to_cold);
        sort_planned_actions(&mut plan.to_expire);
        plan
    }

    /// Evaluate lifecycle rules against a shard's `volume::Store`, skipping background
    /// lifecycle planning while the underlying shard store is fenced or draining.
    pub fn evaluate_for_store(
        store: &volume::Store,
        rules: &[IlmRule],
        objects: &[IlmObject],
        now_ms: u64,
    ) -> Result<IlmPlan> {
        if store.is_fenced() || store.is_draining() {
            return Ok(IlmPlan::default());
        }
        Ok(Self::evaluate(rules, objects, now_ms))
    }
}

fn classify_object(active_rules: &[&IlmRule], obj: &IlmObject, now_ms: u64, plan: &mut IlmPlan) {
    let age_ms = now_ms.saturating_sub(obj.created_at_ms);
    let age_days = age_ms / MS_PER_DAY;

    let mut expire_match: Option<&IlmRule> = None;
    let mut cold_match: Option<&IlmRule> = None;

    for rule in active_rules {
        if !obj.key.starts_with(&rule.prefix) {
            continue;
        }
        match rule.action {
            IlmAction::Expire { after_days } => {
                if age_ms >= u64::from(after_days).saturating_mul(MS_PER_DAY)
                    && expire_match.is_none_or(|prev| rule.id < prev.id)
                {
                    expire_match = Some(rule);
                }
            }
            IlmAction::TransitionCold { after_days, .. } => {
                if age_ms >= u64::from(after_days).saturating_mul(MS_PER_DAY)
                    && cold_match.is_none_or(|prev| rule.id < prev.id)
                {
                    cold_match = Some(rule);
                }
            }
        }
    }

    if let Some(rule) = expire_match {
        plan.to_expire.push(planned_action(obj, rule, age_days));
    } else if let Some(rule) = cold_match
        && (obj.storage_class != IlmStorageClass::Cold
            || matches!(
                rule.action,
                IlmAction::TransitionCold {
                    target_profile_id: Some(_),
                    ..
                }
            ))
    {
        plan.to_cold.push(planned_action(obj, rule, age_days));
    }
}

fn planned_action(obj: &IlmObject, rule: &IlmRule, age_days: u64) -> IlmPlannedAction {
    IlmPlannedAction {
        dataset_id: obj.dataset_id,
        key: obj.key.clone(),
        rule_id: rule.id.clone(),
        age_days,
        size_bytes: obj.size_bytes,
    }
}

fn sort_planned_actions(actions: &mut [IlmPlannedAction]) {
    actions.sort_by(|a, b| {
        a.dataset_id
            .cmp(&b.dataset_id)
            .then_with(|| a.key.cmp(&b.key))
    });
}
