import { classifyLoadError } from '@/lib/api';
import { t } from '@/lib/i18n';

/** Operator-facing explanation for a failed load, keyed by the error class. */
export function loadErrorDetail(error: unknown): string {
  return t(`state.error.${classifyLoadError(error)}`);
}

/** Short relative age, "12 s ago" to "39 days ago". */
export function ageText(updatedAt: number, now: number = Date.now()): string {
  const secs = Math.max(0, Math.floor((now - updatedAt) / 1000));
  if (secs < 5) return t('state.age.just_now');
  if (secs < 60) return t('state.age.seconds', { n: secs });
  if (secs < 3600) return t('state.age.minutes', { n: Math.floor(secs / 60) });
  if (secs < 48 * 3600) return t('state.age.hours', { n: Math.floor(secs / 3600) });
  return t('state.age.days', { n: Math.floor(secs / 86_400) });
}
