import { StatusLabel } from '@/components/shared/StatusLabel';
import { Card, CardContent } from '@/components/ui/card';
import { byteText, number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ShieldStatusReply } from '@/lib/types';
import { spanText } from './PlainValues';

/** Is the protection on, and what does the policy that applies now do. */
export function ShieldStatusCard({ status }: { status: ShieldStatusReply }) {
  const { policy, suspected_alerts_total: alerts } = status;
  let effect = 'effect_report';
  if (policy.auto_worm_freeze && policy.auto_quarantine_principal) effect = 'effect_both';
  else if (policy.auto_worm_freeze) effect = 'effect_lock';
  else if (policy.auto_quarantine_principal) effect = 'effect_block';

  return (
    <Card>
      <CardContent className="space-y-2 text-sm">
        <StatusLabel
          state={policy.enabled ? 'ok' : 'warning'}
          label={t(`deliverySecurity.${policy.enabled ? 'shield_on' : 'shield_off'}`)}
          className="text-base font-semibold"
        />
        <p className="max-w-2xl text-pretty">
          {policy.enabled ? (
            <>
              {t('deliverySecurity.shield_watches', {
                ops: number(policy.min_burst_ops),
                bytes: byteText(policy.min_burst_bytes),
                window: spanText(policy.window_secs),
              })}{' '}
              {t(`deliverySecurity.${effect}`, { retain: spanText(policy.worm_retain_secs) })}
            </>
          ) : (
            t('deliverySecurity.shield_off_effect')
          )}
        </p>
        <p className="text-ink2">
          {alerts > 0
            ? t('deliverySecurity.alerts', { n: number(alerts) })
            : t('deliverySecurity.alerts_none')}
        </p>
      </CardContent>
    </Card>
  );
}
