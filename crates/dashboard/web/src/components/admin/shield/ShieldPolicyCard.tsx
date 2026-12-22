import type * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { byteText } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ShieldPolicy } from '@/lib/types';
import { spanText } from './PlainValues';

export interface ShieldPolicyCardProps {
  policyDraft: ShieldPolicy;
  /** Whether the protection is on now, before the draft is saved. */
  enabledNow: boolean;
  exemptPrincipalsText: string;
  exemptBucketsText: string;
  savingPolicy: boolean;
  onPatchPolicy: (patch: Partial<ShieldPolicy>) => void;
  onChangeExemptPrincipals: (raw: string) => void;
  onChangeExemptBuckets: (raw: string) => void;
  onSavePolicy: () => void;
}

const wholeNumber = (raw: string) => Math.max(1, Number(raw) || 1);

function RuleField({
  label,
  hint,
  ...input
}: { label: string; hint?: string } & React.ComponentProps<typeof Input>) {
  return (
    <FormField label={label}>
      {(control) => (
        <>
          <Input {...control} aria-describedby={hint && `${control.id}-hint`} {...input} />
          {hint && (
            <p id={`${control.id}-hint`} className="text-sm wrap-anywhere text-ink3">
              {hint}
            </p>
          )}
        </>
      )}
    </FormField>
  );
}

export function ShieldPolicyCard({
  policyDraft,
  enabledNow,
  exemptPrincipalsText,
  exemptBucketsText,
  savingPolicy,
  onPatchPolicy,
  onChangeExemptPrincipals,
  onChangeExemptBuckets,
  onSavePolicy,
}: ShieldPolicyCardProps) {
  const switches = [
    ['enabled', 'rule_on'],
    ['auto_worm_freeze', 'rule_lock'],
    ['auto_quarantine_principal', 'rule_block'],
  ] as const;

  return (
    <Card>
      <CardHeader>
        <div>
          <CardTitle>{t('deliverySecurity.rules_title')}</CardTitle>
          <p className="text-sm text-ink2">{t('deliverySecurity.rules_desc')}</p>
        </div>
      </CardHeader>
      <CardContent className="space-y-6">
        <div className="max-w-md space-y-3">
          {switches.map(([key, label]) => (
            <div key={key} className="flex items-center justify-between gap-4 text-sm">
              <span className="font-medium">{t(`deliverySecurity.${label}`)}</span>
              <Switch
                checked={policyDraft[key]}
                onCheckedChange={(checked) => onPatchPolicy({ [key]: checked })}
                aria-label={t(`deliverySecurity.${label}`)}
              />
            </div>
          ))}
          {enabledNow && !policyDraft.enabled && (
            <p className="text-sm font-medium text-warn">
              {t('deliverySecurity.rule_off_warning')}
            </p>
          )}
        </div>

        <div className="grid gap-x-4 gap-y-5 sm:grid-cols-2 lg:grid-cols-3">
          <RuleField
            label={t('deliverySecurity.rule_ops')}
            hint={t('deliverySecurity.rule_ops_hint')}
            type="number"
            min="1"
            value={policyDraft.min_burst_ops}
            onChange={(e) => onPatchPolicy({ min_burst_ops: wholeNumber(e.target.value) })}
          />
          <RuleField
            label={t('deliverySecurity.rule_bytes')}
            hint={t('deliverySecurity.rule_equals', {
              value: byteText(policyDraft.min_burst_bytes),
            })}
            type="number"
            min="1"
            value={policyDraft.min_burst_bytes}
            onChange={(e) => onPatchPolicy({ min_burst_bytes: wholeNumber(e.target.value) })}
          />
          <RuleField
            label={t('deliverySecurity.rule_window')}
            hint={
              policyDraft.window_secs < 60
                ? undefined
                : t('deliverySecurity.rule_equals', { value: spanText(policyDraft.window_secs) })
            }
            type="number"
            min="1"
            value={policyDraft.window_secs}
            onChange={(e) => onPatchPolicy({ window_secs: wholeNumber(e.target.value) })}
          />
          <RuleField
            label={t('deliverySecurity.rule_ratio')}
            hint={t('deliverySecurity.rule_ratio_hint')}
            type="number"
            step="0.01"
            min="0.01"
            max="1"
            value={policyDraft.compression_ratio_floor}
            onChange={(e) =>
              onPatchPolicy({ compression_ratio_floor: Number(e.target.value) || 0.96 })
            }
          />
          <RuleField
            label={t('deliverySecurity.rule_retain')}
            hint={t('deliverySecurity.rule_equals', {
              value: spanText(policyDraft.worm_retain_secs),
            })}
            type="number"
            min="1"
            value={policyDraft.worm_retain_secs}
            onChange={(e) => onPatchPolicy({ worm_retain_secs: wholeNumber(e.target.value) })}
          />
        </div>

        <div className="grid gap-x-4 gap-y-5 sm:grid-cols-2">
          <RuleField
            label={t('deliverySecurity.rule_accounts')}
            hint={t('deliverySecurity.rule_list_hint')}
            value={exemptPrincipalsText}
            onChange={(e) => onChangeExemptPrincipals(e.target.value)}
            placeholder="svc:backup, user:importer"
            className="font-code"
          />
          <RuleField
            label={t('deliverySecurity.rule_buckets')}
            hint={t('deliverySecurity.rule_list_hint')}
            value={exemptBucketsText}
            onChange={(e) => onChangeExemptBuckets(e.target.value)}
            placeholder="cold-archive, staging-tmp"
            className="font-code"
          />
        </div>

        <div className="flex justify-end">
          <Button variant="primary" onClick={onSavePolicy} loading={savingPolicy}>
            {t('deliverySecurity.save_rules')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
