import { Check, Copy } from 'lucide-react';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';

interface SamlProviderFormProps {
  saml: NormalizedExternalAuthState['saml'];
  copiedKey: string | null;
  saving: boolean;
  onChange: (updater: (prev: NormalizedExternalAuthState['saml']) => NormalizedExternalAuthState['saml']) => void;
  onCopy: (key: string, value: string) => void;
  onSave: () => void;
}

export function SamlProviderForm({
  saml,
  copiedKey,
  saving,
  onChange,
  onCopy,
  onSave,
}: SamlProviderFormProps) {
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3 rounded-lg border border-line bg-bg px-3 py-2">
        <span className="text-sm font-medium text-ink">{t('security.provider_enabled')}</span>
        <Switch
          checked={saml.enabled}
          onCheckedChange={(enabled) => onChange((prev) => ({ ...prev, enabled }))}
          aria-label={t('security.enable_saml')}
        />
      </div>
      <div className="space-y-1">
        <label className="block text-sm font-medium text-ink3">{t('security.idp_metadata_url')}</label>
        <Input
          type="url"
          value={saml.idp_metadata_url}
          onChange={(e) => onChange((prev) => ({ ...prev, idp_metadata_url: e.target.value }))}
          placeholder="https://idp.example.com/saml/metadata"
          className="font-code"
        />
      </div>

      <div className="space-y-1">
        <label className="block text-sm font-medium text-ink3">{t('security.idp_metadata_xml')}</label>
        <textarea
          rows={4}
          value={saml.idp_metadata_xml}
          onChange={(e) => onChange((prev) => ({ ...prev, idp_metadata_xml: e.target.value }))}
          placeholder="<EntityDescriptor ...>"
          spellCheck={false}
          className="w-full rounded-lg border border-control bg-card px-3 py-2 font-code text-sm text-ink placeholder:text-ink3 transition"
        />
      </div>

      <div className="space-y-1">
        <label className="block text-sm font-medium text-ink3">{t('security.sp_entity_id')}</label>
        <Input
          value={saml.sp_entity_id}
          onChange={(e) => onChange((prev) => ({ ...prev, sp_entity_id: e.target.value }))}
          placeholder="https://console.example.com/auth/saml/metadata"
          className="font-code"
        />
      </div>

      <div className="space-y-1">
        <label className="block text-sm font-medium text-ink3">{t('security.acs_url')}</label>
        <div className="flex items-center gap-2">
          <Input
            readOnly
            value={saml.acs_url}
            className="bg-bg font-code"
          />
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => onCopy('acs', saml.acs_url)}
              icon={copiedKey === 'acs' ? Check : Copy}
            >
              {t('user.copy')}
            </Button>
        </div>
      </div>

      <div className="flex justify-end pt-1">
        <Button
          variant="primary"
          size="sm"
          onClick={onSave}
          loading={saving}
        >
          {t('common.save')}
        </Button>
      </div>
    </div>
  );
}
