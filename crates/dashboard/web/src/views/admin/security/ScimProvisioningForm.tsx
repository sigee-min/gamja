import { Check, Copy } from 'lucide-react';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { CopyField, ProviderSwitch } from './ProviderFields';

type ScimSettings = NormalizedExternalAuthState['scim'];

interface ScimProvisioningFormProps {
  scim: ScimSettings;
  rotatedToken: string | null;
  rotateBusy: boolean;
  copiedKey: string | null;
  editable: boolean;
  onChange: (updater: (prev: ScimSettings) => ScimSettings) => void;
  onCopy: (key: string, value: string) => void;
  onRotate: () => void;
}

export function ScimProvisioningForm({
  scim,
  rotatedToken,
  rotateBusy,
  copiedKey,
  editable,
  onChange,
  onCopy,
  onRotate,
}: ScimProvisioningFormProps) {
  return (
    <>
      <ProviderSwitch
        label={t('security.enable_scim')}
        hint={t('deliverySecurity.scim_hint')}
        checked={scim.enabled}
        disabled={!editable}
        onChange={(enabled) => onChange((prev) => ({ ...prev, enabled }))}
      />
      <CopyField
        label={t('deliverySecurity.scim_address')}
        value={scim.scim_endpoint}
        copied={copiedKey === 'scim-url'}
        onCopy={() => onCopy('scim-url', scim.scim_endpoint)}
      />
      <div className="flex items-end justify-between gap-4">
        <div className="min-w-0">
          <div className="text-sm font-medium">{t('deliverySecurity.scim_token')}</div>
          <div className="text-sm wrap-anywhere text-ink2">
            {scim.token_masked ? (
              <span className="font-code">{scim.token_masked}</span>
            ) : (
              t('deliverySecurity.scim_token_none')
            )}
          </div>
        </div>
        <ActionConfirmation
          action="scim"
          params={{ endpoint: scim.scim_endpoint }}
          disabled={!editable || rotateBusy}
          onConfirm={onRotate}
        >
          {(ask) => (
            <Button onClick={ask} disabled={!editable} loading={rotateBusy}>
              {t('deliverySecurity.rotate_token')}
            </Button>
          )}
        </ActionConfirmation>
      </div>

      {rotatedToken && (
        <div className="space-y-2 rounded-lg border border-warn bg-warn-soft p-3 text-sm">
          <p className="font-semibold text-warn">{t('deliverySecurity.token_once')}</p>
          <div className="font-code break-all">{rotatedToken}</div>
          <Button
            size="sm"
            onClick={() => onCopy('scim-tok', rotatedToken)}
            icon={copiedKey === 'scim-tok' ? Check : Copy}
          >
            {t('deliverySecurity.copy_token')}
          </Button>
        </div>
      )}
    </>
  );
}
