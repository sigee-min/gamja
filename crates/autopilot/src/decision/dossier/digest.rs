//! Field scrubbing and canonical BLAKE3 digest of [`super::Tier2EvidenceDossier`].

use super::Tier2EvidenceDossier;
use crate::scrubber::scrub_outbound;

/// Scrub the summary fields, then set `evidence_hash` to the digest of the dossier JSON in
/// which that field is still empty. Collection and summarization already scrubbed
/// `preflight_results`, `recent_events[*].summary`, `blast_radius` and `rollback_plan`.
pub(super) fn seal(dossier: &mut Tier2EvidenceDossier) {
    scrub_str_in_place(&mut dossier.cluster_summary.cluster_id);
    scrub_str_in_place(&mut dossier.cluster_summary.agents_summary);
    scrub_str_in_place(&mut dossier.cluster_summary.groups_summary);

    scrub_str_in_place(&mut dossier.target_metrics.target_id);
    scrub_str_in_place(&mut dossier.target_metrics.features.subject);
    scrub_str_in_place(&mut dossier.target_metrics.features.kind);
    scrub_opt_in_place(&mut dossier.target_metrics.features.group_id);
    scrub_opt_in_place(&mut dossier.target_metrics.features.standby_replica_id);
    scrub_opt_in_place(&mut dossier.target_metrics.features.principal_id);
    scrub_opt_in_place(&mut dossier.target_metrics.features.bucket);

    for ev in &mut dossier.recent_events {
        scrub_str_in_place(&mut ev.severity);
        scrub_str_in_place(&mut ev.event_type);
        scrub_str_in_place(&mut ev.subject);
    }
    for item in &mut dossier.maintenance.in_flight {
        scrub_str_in_place(item);
    }
    scrub_opt_in_place(&mut dossier.maintenance.conflict_detail);

    let bytes = serde_json::to_vec(dossier).unwrap_or_default();
    dossier.evidence_hash = model::hex::encode(blake3::hash(&bytes).as_bytes());
}

fn scrub_str_in_place(field: &mut String) {
    *field = scrub_outbound(field).sanitized;
}

fn scrub_opt_in_place(field: &mut Option<String>) {
    *field = field.as_deref().map(|s| scrub_outbound(s).sanitized);
}
