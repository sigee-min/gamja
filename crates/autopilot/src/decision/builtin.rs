//! Built-in storage decision rules for Plane 1 Decision AI.

use super::rules::{
    CompareOp, DecisionRule, FeatureMetric, RuleActionSpec, RuleCondition, Tier2Template,
};
use crate::policy::Tier1Action;
use contracts::events::EventSeverity;

struct RuleDescriptor {
    id: &'static str,
    title: &'static str,
    root_cause: &'static str,
    priority: u32,
    confidence_pct: u8,
    rollback_hint: &'static str,
}

impl RuleDescriptor {
    fn build(self, condition: RuleCondition, action: RuleActionSpec) -> DecisionRule {
        DecisionRule {
            rule_id: self.id.to_owned(),
            title: self.title.to_owned(),
            root_cause: self.root_cause.to_owned(),
            priority: self.priority,
            confidence_pct: self.confidence_pct,
            condition,
            action,
            rollback_hint: self.rollback_hint.to_owned(),
        }
    }
}

fn any(conditions: Vec<RuleCondition>) -> RuleCondition {
    RuleCondition::Any { conditions }
}

fn all(conditions: Vec<RuleCondition>) -> RuleCondition {
    RuleCondition::All { conditions }
}

fn kind(value: &str) -> RuleCondition {
    RuleCondition::KindContains {
        value: value.to_owned(),
    }
}

fn metric_gte(metric: FeatureMetric, value: u64) -> RuleCondition {
    RuleCondition::MetricThreshold {
        metric,
        cmp: CompareOp::Gte,
        value,
    }
}

fn min_severity(severity: EventSeverity) -> RuleCondition {
    RuleCondition::MinSeverity { severity }
}

fn ransomware_event_condition() -> RuleCondition {
    any(vec![
        kind(contracts::security_shield::RANSOMWARE_EVENT),
        kind("ransomware_suspected"),
    ])
}

fn tier1_action(
    action: Tier1Action<Option<String>>,
    rollback_action: Tier1Action<Option<String>>,
) -> RuleActionSpec {
    RuleActionSpec::Tier1 {
        action,
        rollback_action: Some(rollback_action),
        verify_after_exec: true,
    }
}

fn tier2_action(action: Tier2Template) -> RuleActionSpec {
    RuleActionSpec::Tier2 { action }
}

fn advisory_action(recommendation: &str) -> RuleActionSpec {
    RuleActionSpec::Advisory {
        recommendation: recommendation.to_owned(),
    }
}

fn security_rules() -> Vec<DecisionRule> {
    vec![
        RuleDescriptor {
            id: "builtin-ransomware-kill-switch",
            title: "Ransomware burst detected: freeze WORM snapshot, quarantine principal, and prescribe rollback",
            root_cause: "Sustained high-entropy write burst with definite ransomware signal (ransom note or overwrite/delete + extension mutation) matched io.gamja.security.ransomware_suspected",
            priority: 200,
            confidence_pct: 98,
            rollback_hint: "Approve Tier-2 RestoreWormSnapshot card to recover pre-infection data",
        }
        .build(
            all(vec![
                ransomware_event_condition(),
                metric_gte(FeatureMetric::DefiniteRansomwareSignal, 1),
            ]),
            RuleActionSpec::Tier1AndTier2 {
                tier1_actions: vec![
                    Tier1Action::SealWormSnapshot {
                        scope: None,
                        snapshot_id: None,
                        base_generation: 0,
                        retain_secs: crate::policy::DEFAULT_WORM_RETAIN_SECS,
                        principal_id: None,
                        reason: "Auto-freeze immutable WORM snapshot on ransomware burst"
                            .to_owned(),
                    },
                    Tier1Action::QuarantinePrincipal {
                        principal_id: None,
                        incident_id: None,
                        worm_lock_id: None,
                        reason: "Auto-quarantine principal on ransomware burst".to_owned(),
                    },
                ],
                tier2_action: Tier2Template::RestoreWormSnapshot {
                    lock_id: None,
                    target_scope: None,
                    reason: "Approve one-click lossless rollback to sealed pre-infection WORM snapshot"
                        .to_owned(),
                },
                verify_after_exec: true,
            },
        ),
        RuleDescriptor {
            id: "builtin-ransomware-unconfirmed-advisory",
            title: "Unconfirmed high-entropy burst: advisory only (auto-quarantine and WORM freeze withheld)",
            root_cause: "High-entropy burst alert lacked definite ransomware signal (no ransom note or overwrite/delete + extension mutation)",
            priority: 190,
            confidence_pct: 85,
            rollback_hint: "Read-only advisory; no quarantine or WORM freeze applied",
        }
        .build(
            ransomware_event_condition(),
            advisory_action(
                "Monitor high-entropy workload; definite ransomware signal (ransom note or overwrite/delete with extension mutation) was not present, so auto-403 quarantine and WORM freeze were not triggered.",
            ),
        ),
    ]
}

fn availability_rules() -> Vec<DecisionRule> {
    vec![
        RuleDescriptor {
            id: "builtin-sub-quorum-failover",
            title: "Sub-quorum Raft group requires operator failover approval",
            root_cause: "Replica group fell below quorum or reported partition/fail-closed",
            priority: 100,
            confidence_pct: 94,
            rollback_hint: "Step down forced leader and restore original replica membership",
        }
        .build(
            any(vec![
                metric_gte(FeatureMetric::SubQuorumGroups, 1),
                kind("quorum"),
                kind("raft"),
                kind("partition"),
            ]),
            tier2_action(Tier2Template::ForceFailover {
                group_id: None,
                target_replica_id: None,
                reason:
                    "Sub-quorum replica group detected; human approval required for forced failover"
                        .to_owned(),
            }),
        ),
        RuleDescriptor {
            id: "builtin-rack-drain-approval",
            title: "Rack-wide degradation requires operator drain approval",
            root_cause: "Critical rack-level connectivity or power fault detected",
            priority: 95,
            confidence_pct: 90,
            rollback_hint: "",
        }
        .build(
            all(vec![kind("rack"), min_severity(EventSeverity::Critical)]),
            tier2_action(Tier2Template::DrainRack {
                rack_id: None,
                reason: "Rack fault reported at critical severity; operator approval required"
                    .to_owned(),
            }),
        ),
        RuleDescriptor {
            id: "builtin-node-degraded-failover",
            title: "Offline or degraded node escalation requires operator approval",
            root_cause: "Storage node offline or degraded beyond autonomous recovery threshold",
            priority: 90,
            confidence_pct: 88,
            rollback_hint: "",
        }
        .build(
            any(vec![
                metric_gte(FeatureMetric::OfflineNodes, 1),
                metric_gte(FeatureMetric::DegradedNodes, 1),
                kind("node_degraded"),
            ]),
            tier2_action(Tier2Template::DecommissionNode {
                node_id: None,
                reason:
                    "Node offline/degraded; human approval required before a drain is requested"
                        .to_owned(),
            }),
        ),
    ]
}

fn performance_rules() -> Vec<DecisionRule> {
    vec![
        RuleDescriptor {
            id: "builtin-scrub-lag-remediation",
            title: "Adjust background scrub IOPS for scrub/GC lag",
            root_cause: "Background bit-rot scrub or GC verification is lagging behind target SLA",
            priority: 80,
            confidence_pct: 90,
            rollback_hint: "Restore scrub IOPS limit to 1000 IOPS baseline if latency regresses",
        }
        .build(
            any(vec![
                metric_gte(FeatureMetric::ScrubLagPct, 15),
                kind("scrub"),
                kind("checksum"),
                kind("bit_rot"),
            ]),
            tier1_action(
                Tier1Action::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 5_000,
                },
                Tier1Action::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 1_000,
                },
            ),
        ),
        RuleDescriptor {
            id: "builtin-rebalance-throttle",
            title: "Throttle background rebalance bandwidth under disk/I/O pressure",
            root_cause: "Rebalance or capacity pressure contending with foreground storage I/O",
            priority: 75,
            confidence_pct: 87,
            rollback_hint: "Restore rebalance throttle to 250 MB/s baseline",
        }
        .build(
            any(vec![
                kind("rebalance"),
                metric_gte(FeatureMetric::MaxDiskPressurePct, 80),
                kind("capacity"),
            ]),
            tier1_action(
                Tier1Action::SetRebalanceThrottle {
                    target: None,
                    mbps: 50,
                },
                Tier1Action::SetRebalanceThrottle {
                    target: None,
                    mbps: 250,
                },
            ),
        ),
        RuleDescriptor {
            id: "builtin-disk-io-slow-scrub-throttle",
            title: "Throttle background scrub IOPS during NVMe tail-latency spike",
            root_cause: "Disk I/O contention or NVMe gray failure causing elevated p99 latency",
            priority: 70,
            confidence_pct: 85,
            rollback_hint: "Restore scrub IOPS to 2000 IOPS if tail latency worsens",
        }
        .build(
            any(vec![
                kind("disk_io_slow"),
                kind("io_slow"),
                kind("nvme"),
                kind("gray_failure"),
            ]),
            tier1_action(
                Tier1Action::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 500,
                },
                Tier1Action::AdjustScrubIops {
                    node_id: None,
                    iops_limit: 2_000,
                },
            ),
        ),
        RuleDescriptor {
            id: "builtin-high-tail-latency-diagnostics",
            title: "High tail-latency diagnostic advisory",
            root_cause: "Foreground tail latency or credit stalls exceeded diagnostic threshold",
            priority: 50,
            confidence_pct: 80,
            rollback_hint: "Read-only diagnostic prescription; no cluster mutation applied",
        }
        .build(
            any(vec![
                metric_gte(FeatureMetric::P99LatencyMs, 100),
                metric_gte(FeatureMetric::CreditStalls, 1),
                kind("tail_latency"),
                kind("latency"),
            ]),
            advisory_action(
                "Inspect NVMe queue depth, credit stalls, and hot placement groups with Tier-0 diagnostics.",
            ),
        ),
    ]
}

pub(super) fn builtin_rules() -> Vec<DecisionRule> {
    let mut rules = Vec::with_capacity(9);
    rules.extend(security_rules());
    rules.extend(availability_rules());
    rules.extend(performance_rules());
    rules
}
