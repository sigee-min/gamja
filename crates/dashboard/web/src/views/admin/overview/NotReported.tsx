import { BarChart3 } from 'lucide-react';
import { EmptyState } from '@/components/shared/state';
import { t } from '@/lib/i18n';

/** Chart placeholder for a metric no source reports; never substituted with estimates. */
export function NotReportedChart({ hint }: { hint?: string }) {
  return (
    <EmptyState
      icon={BarChart3}
      title={t('state.not_reported')}
      description={hint}
      className="py-12"
    />
  );
}
