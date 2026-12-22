import { Lock, ShieldAlert, UserX } from 'lucide-react';
import { Card, CardContent } from '@/components/ui/card';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';

export interface ShieldSummaryCardsProps {
  alertsTotal: number;
  activeLocksCount: number;
  quarantinedCount: number;
}

export function ShieldSummaryCards({
  alertsTotal,
  activeLocksCount,
  quarantinedCount,
}: ShieldSummaryCardsProps) {
  const stats = [
    {
      key: 'alerts',
      label: t('shield.alerts_total'),
      value: alertsTotal,
      icon: <ShieldAlert className="h-3.5 w-3.5 text-bad" />,
    },
    {
      key: 'locks',
      label: t('shield.active_locks'),
      value: activeLocksCount,
      icon: <Lock className="h-3.5 w-3.5 text-ink3" />,
    },
    {
      key: 'quarantined',
      label: t('shield.quarantined_count'),
      value: quarantinedCount,
      icon: <UserX className="h-3.5 w-3.5 text-bad" />,
    },
  ];

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
      {stats.map((stat) => (
        <Card key={stat.key}>
          <CardContent className="p-4">
            <div className="flex items-center gap-2 text-sm text-ink3">
              {stat.icon}
              <span>{stat.label}</span>
            </div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {number(stat.value)}
            </div>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}
