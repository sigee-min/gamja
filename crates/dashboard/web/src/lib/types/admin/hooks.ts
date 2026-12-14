export interface CloudEvent {
  specversion?: string;
  id?: string;
  source?: string;
  type?: string;
  event_type?: string;
  subject?: string;
  severity?: 'info' | 'warning' | 'critical' | string;
  time_ms?: number;
  tenant_id?: string | null;
  data?: { summary?: string; [key: string]: unknown };
}

export interface OutboxEventRecord {
  seq: number;
  created_at_ms?: number;
  event?: CloudEvent;
  type?: string;
  event_type?: string;
  subject?: string;
  severity?: string;
  time_ms?: number;
  source?: string;
  data?: { summary?: string; [key: string]: unknown };
}

export type HookPreset = 'webhook' | 'slack' | 'discord' | 'teams' | 'pager_duty' | 'opsgenie';
export type HookSeverity = 'info' | 'warning' | 'critical';

export interface HookFilter {
  event_types: string[];
  min_severity: HookSeverity;
  subjects: string[];
  tenant_scope?: string | null;
}

export interface HookConfig {
  id: string;
  name: string;
  preset: HookPreset;
  url: string;
  enabled: boolean;
  dedup_window_secs: number;
  secret_masked?: string | null;
  filter: HookFilter;
}

export interface HookUpsertRequest {
  id: string;
  name: string;
  preset: HookPreset;
  url: string;
  enabled: boolean;
  dedup_window_secs: number;
  secret?: string;
  filter: HookFilter;
}

export interface HookDlqEntry {
  incarnation?: number;
  entry_id: string;
  hook_id: string;
  attempts: number;
  last_error?: string | null;
  last_http_status?: number | null;
  failed_at_ms?: number;
  event?: CloudEvent;
}
