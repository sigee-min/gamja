import type { ShieldPolicy } from '@/lib/types';

export const DEFAULT_SHIELD_POLICY: ShieldPolicy = {
  enabled: true,
  compression_ratio_floor: 0.96,
  min_burst_ops: 32,
  min_burst_bytes: 1_048_576,
  window_secs: 30,
  auto_worm_freeze: true,
  auto_quarantine_principal: true,
  worm_retain_secs: 86_400,
  exempt_principals: [],
  exempt_buckets: [],
};
