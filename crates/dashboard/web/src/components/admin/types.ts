import type { AdminPage } from '@/components/layout/consoleNav';
import type { SyncState } from '@/hooks/useConsolePolling';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import type {
  CapacityWaterfall,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  ErasureStatus,
  ExternalAuthConfig,
  MicroStoreCell,
  OidcDiscoveryTestResp,
  OidcPreset,
  OverviewTelemetryBands,
  QosPipeStats,
  ReadWritePoint,
  ReadWriteSeries,
  ScimRotateTokenResp,
  WorkloadMix,
} from '@/lib/types';

export type {
  CapacityWaterfall,
  MicroStoreCell,
  OidcDiscoveryTestResp,
  OidcPreset,
  QosPipeStats,
  ReadWritePoint,
  ReadWriteSeries,
  ScimRotateTokenResp,
  WorkloadMix,
};

export interface AdminViewsSharedProps {
  snapshot: ClusterSnapshot;
  telemetry: ClusterTelemetrySummary | null;
  /** Freshness of `telemetry`; on error the last good telemetry is kept as stale. */
  telemetrySync: SyncState;
  csrfToken: string;
  onOpenDetail: (target: DetailTarget) => void;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
  onRefresh: () => void;
  onNavigate: (page: AdminPage) => void;
}

export type ExtendedTelemetrySummary = ClusterTelemetrySummary & Partial<OverviewTelemetryBands>;

export type NormalizedExternalAuthState = Pick<ExternalAuthConfig, 'revision' | 'oidc' | 'updated_at_ms'> & {
  saml: { [K in keyof ExternalAuthConfig['saml']]: NonNullable<ExternalAuthConfig['saml'][K]> };
  scim: ExternalAuthConfig['scim'] & { scim_endpoint: string };
};

export interface TenantQuota {
  tenant_id: string;
  soft_bytes: number;
  hard_bytes: number;
  max_iops: number;
  max_bandwidth_bps: number;
  warn_at_pct: number;
}

export type IlmAction =
  | { action: 'transition_cold'; after_days: number }
  | { action: 'expire'; after_days: number };

export interface IlmRule {
  id: string;
  prefix: string;
  action: IlmAction;
  enabled: boolean;
}

export interface IlmPolicy {
  policy_id: string;
  dataset: string;
  rules: IlmRule[];
  updated_at_ms: number;
}

export interface SnapshotSchedule {
  schedule_id: string;
  dataset: string;
  interval_secs: number;
  keep_last: number;
  max_age_secs: number;
  enabled: boolean;
  last_run_ms?: number | null;
}

export type ExtendedErasureStatus = ErasureStatus;
