//! Event filter matching for hook routing.

use contracts::events::{
    CloudEvent, HookEventFilter, validate_hook_scope_binding, validate_tenant_scoped_filter,
};
use model::pattern::glob_star_match;

/// Evaluate whether `event` matches `filter` (`min_severity`, `event_types`, `subjects`, `tenant_scope`).
///
/// For tenant-scoped filters (`tenant_scope.is_some()`), empty `event_types`, empty `subjects`,
/// wildcard resource prefixes, empty event subjects, or mismatched `event.tenant_id` fail closed.
pub(super) fn matches_event_filter(filter: &HookEventFilter, event: &CloudEvent) -> bool {
    if let Some(tenant_scope) = filter.tenant_scope.as_deref() {
        if validate_tenant_scoped_filter(filter).is_err() {
            return false;
        }
        if event.subject.is_empty() {
            return false;
        }
        if let Some(event_tenant) = event.tenant_id.as_deref()
            && event_tenant != tenant_scope
        {
            return false;
        }
    }
    if event.severity < filter.min_severity {
        return false;
    }
    if !filter.event_types.is_empty()
        && !filter
            .event_types
            .iter()
            .any(|pat| glob_star_match(pat, &event.event_type))
    {
        return false;
    }
    if !filter.subjects.is_empty()
        && !filter
            .subjects
            .iter()
            .any(|pat| glob_star_match(pat, &event.subject))
    {
        return false;
    }
    true
}

/// Canonical hook-level scope + filter check enforced at delivery time.
///
/// Enforces 1-to-1 binding between `hook_id` (`u.<tag>.*`) and `filter.tenant_scope` fail-closed
/// before evaluating [`matches_event_filter`].
pub(super) fn matches_hook_filter(
    hook_id: &str,
    filter: &HookEventFilter,
    event: &CloudEvent,
) -> bool {
    if validate_hook_scope_binding(hook_id, filter).is_err() {
        return false;
    }
    matches_event_filter(filter, event)
}
