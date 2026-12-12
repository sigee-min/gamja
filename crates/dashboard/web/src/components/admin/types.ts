import type { AdminPage } from '@/components/layout/consoleNav';
import type { SyncState } from '@/hooks/useConsolePolling';
import type { DetailTarget } from '@/components/shared/DetailSheet';
import type {
  CapacityWaterfall,
  ClusterSnapshot,
  ClusterTelemetrySummary,
  ConsoleAdminOp,
  ErasureStatus,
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

export interface NormalizedExternalAuthState {
  revision: number | null;
  oidc: {
    enabled: boolean;
    preset: OidcPreset;
    issuer_url: string;
    client_id: string;
    client_secret_masked: string | null;
    admin_claim: string;
    admin_value: string;
  };
  saml: {
    enabled: boolean;
    idp_metadata_url: string;
    idp_metadata_xml: string;
    sp_entity_id: string;
    acs_url: string;
  };
  scim: {
    enabled: boolean;
    token_masked: string | null;
    scim_endpoint: string;
  };
  updated_at_ms: number;
}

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
