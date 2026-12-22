import { ShieldCheck } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';
import type { ShieldPolicy } from '@/lib/types';

export interface ShieldPolicyCardProps {
  policyDraft: ShieldPolicy;
  exemptPrincipalsText: string;
  exemptBucketsText: string;
  savingPolicy: boolean;
  onPatchPolicy: (patch: Partial<ShieldPolicy>) => void;
  onChangeExemptPrincipals: (raw: string) => void;
  onChangeExemptBuckets: (raw: string) => void;
  onSavePolicy: () => void;
}

interface NumericPolicyField {
  key: keyof Pick<
    ShieldPolicy,
    | 'compression_ratio_floor'
    | 'min_burst_ops'
    | 'min_burst_bytes'
    | 'window_secs'
    | 'worm_retain_secs'
  >;
  label: string;
  min: string;
  max?: string;
  step?: string;
  parse: (raw: string) => number;
}

export function ShieldPolicyCard({
  policyDraft,
  exemptPrincipalsText,
  exemptBucketsText,
  savingPolicy,
  onPatchPolicy,
  onChangeExemptPrincipals,
  onChangeExemptBuckets,
  onSavePolicy,
}: ShieldPolicyCardProps) {
  const numericFields: NumericPolicyField[] = [
    {
      key: 'compression_ratio_floor',
      label: t('shield.ratio_floor'),
      step: '0.01',
      min: '0.01',
      max: '1',
      parse: (raw) => Number(raw) || 0.96,
    },
    {
      key: 'min_burst_ops',
      label: t('shield.min_ops'),
      min: '1',
      parse: (raw) => Math.max(1, Number(raw) || 1),
    },
    {
      key: 'min_burst_bytes',
      label: t('shield.min_bytes'),
      min: '1',
      parse: (raw) => Math.max(1, Number(raw) || 1),
    },
    {
      key: 'window_secs',
      label: t('shield.window_secs'),
      min: '1',
      parse: (raw) => Math.max(1, Number(raw) || 1),
    },
    {
      key: 'worm_retain_secs',
      label: t('shield.retain_secs'),
      min: '1',
      parse: (raw) => Math.max(1, Number(raw) || 1),
    },
  ];

  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-ink3" />
          <CardTitle>{t('shield.policy_title')}</CardTitle>
        </div>
        <div className="flex items-center gap-2">
          <span className="text-sm text-ink3">{t('shield.enabled')}</span>
          <Switch
            checked={policyDraft.enabled}
            onCheckedChange={(enabled) => onPatchPolicy({ enabled })}
            aria-label={t('shield.enabled')}
          />
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-6">
          <div className="flex items-center gap-2">
            <Switch
              checked={policyDraft.auto_worm_freeze}
              onCheckedChange={(auto_worm_freeze) => onPatchPolicy({ auto_worm_freeze })}
              aria-label={t('shield.auto_worm')}
            />
            <span className="text-sm font-medium text-ink">{t('shield.auto_worm')}</span>
          </div>
          <div className="flex items-center gap-2">
            <Switch
              checked={policyDraft.auto_quarantine_principal}
              onCheckedChange={(auto_quarantine_principal) =>
                onPatchPolicy({ auto_quarantine_principal })
              }
              aria-label={t('shield.auto_quarantine')}
            />
            <span className="text-sm font-medium text-ink">
              {t('shield.auto_quarantine')}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {numericFields.map((field) => (
            <div key={field.key} className="space-y-1">
              <label className="block text-sm font-medium text-ink3">{field.label}</label>
              <Input
                type="number"
                step={field.step}
                min={field.min}
                max={field.max}
                value={policyDraft[field.key]}
                onChange={(e) => onPatchPolicy({ [field.key]: field.parse(e.target.value) })}
                className="font-code"
                aria-label={field.label}
              />
            </div>
          ))}
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="space-y-1">
            <label
              htmlFor="shield-exempt-principals"
              className="block text-sm font-medium text-ink3"
            >
              {t('shield.exempt_principals')}
            </label>
            <Input
              id="shield-exempt-principals"
              type="text"
              value={exemptPrincipalsText}
              onChange={(e) => onChangeExemptPrincipals(e.target.value)}
              placeholder="svc:backup, user:importer"
              className="font-code"
              aria-label={t('shield.exempt_principals')}
            />
            <p className="text-xs text-ink3">{t('shield.exempt_principals_hint')}</p>
          </div>
          <div className="space-y-1">
            <label
              htmlFor="shield-exempt-buckets"
              className="block text-sm font-medium text-ink3"
            >
              {t('shield.exempt_buckets')}
            </label>
            <Input
              id="shield-exempt-buckets"
              type="text"
              value={exemptBucketsText}
              onChange={(e) => onChangeExemptBuckets(e.target.value)}
              placeholder="cold-archive, staging-tmp"
              className="font-code"
              aria-label={t('shield.exempt_buckets')}
            />
            <p className="text-xs text-ink3">{t('shield.exempt_buckets_hint')}</p>
          </div>
        </div>

        <div className="flex justify-end">
          <Button variant="primary" size="sm" onClick={onSavePolicy} loading={savingPolicy}>
            {t('shield.save_policy')}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
