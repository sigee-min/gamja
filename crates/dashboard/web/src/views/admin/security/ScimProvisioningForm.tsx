import { Check, Copy, KeyRound } from 'lucide-react';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { ActionConfirmation } from '@/components/shared/ActionConfirmation';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';

interface ScimProvisioningFormProps {
  scim: NormalizedExternalAuthState['scim'];
  rotatedToken: string | null;
  rotateBusy: boolean;
  copiedKey: string | null;
  saving: boolean;
  editable: boolean;
  onChange: (updater: (prev: NormalizedExternalAuthState['scim']) => NormalizedExternalAuthState['scim']) => void;
  onCopy: (key: string, value: string) => void;
  onRotate: () => void;
  onSave: () => void;
}

export function ScimProvisioningForm({
  scim,
  rotatedToken,
  rotateBusy,
  copiedKey,
  saving,
  editable,
  onChange,
  onCopy,
  onRotate,
  onSave,
}: ScimProvisioningFormProps) {
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3 rounded-lg border border-line bg-canvas px-3 py-2">
        <span className="text-xs font-medium text-ink">{t('security.provider_enabled')}</span>
        <Switch
          disabled={!editable}
          checked={scim.enabled}
          onCheckedChange={(enabled) => onChange((prev) => ({ ...prev, enabled }))}
          aria-label={t('security.enable_scim')}
        />
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">{t('security.scim_endpoint')}</label>
          <div className="flex items-center gap-2">
            <Input
              readOnly
              value={scim.scim_endpoint}
              className="bg-canvas font-code"
            />
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => onCopy('scim-url', scim.scim_endpoint)}
              icon={copiedKey === 'scim-url' ? Check : Copy}
            >
              {t('user.copy')}
            </Button>
          </div>
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">{t('security.active_bearer_token')}</label>
          <div className="flex items-center gap-2">
            <Input
              readOnly
              value={scim.token_masked || t('security.no_active_token')}
              className="bg-canvas font-code"
            />
            <ActionConfirmation
              action="scim"
              params={{ endpoint: scim.scim_endpoint }}
              disabled={!editable || rotateBusy}
              onConfirm={onRotate}
            >
              {(ask) => (
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  onClick={ask}
                  icon={KeyRound}
                  disabled={!editable}
                  loading={rotateBusy}
                >
                  {t('security.rotate_token')}
                </Button>
              )}
            </ActionConfirmation>
          </div>
        </div>
      </div>

      {rotatedToken && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warn-line bg-warn-bg px-3 py-2 text-xs text-warn-strong">
          <div className="min-w-0 flex-1">
            <div className="font-semibold">{t('security.one_time_token')}</div>
            <div className="truncate font-code">{rotatedToken}</div>
          </div>
          <Button
            type="button"
            size="sm"
            variant="secondary"
            onClick={() => onCopy('scim-tok', rotatedToken)}
            icon={copiedKey === 'scim-tok' ? Check : Copy}
          >
            {t('security.copy_token')}
          </Button>
        </div>
      )}

      <div className="flex justify-end">
        <Button
          variant="primary"
          size="sm"
          onClick={onSave}
          disabled={!editable}
          loading={saving}
        >
          {t('common.save')}
        </Button>
      </div>
    </div>
  );
}
