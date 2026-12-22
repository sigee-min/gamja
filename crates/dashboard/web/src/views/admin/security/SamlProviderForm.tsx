import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { FormField } from '@/components/shared/FormField';
import { t } from '@/lib/i18n';
import { CopyField, ProviderSwitch, TextField } from './ProviderFields';

type SamlSettings = NormalizedExternalAuthState['saml'];

interface SamlProviderFormProps {
  saml: SamlSettings;
  copiedKey: string | null;
  onChange: (updater: (prev: SamlSettings) => SamlSettings) => void;
  onCopy: (key: string, value: string) => void;
}

export function SamlProviderForm({ saml, copiedKey, onChange, onCopy }: SamlProviderFormProps) {
  const patch = (next: Partial<SamlSettings>) => onChange((prev) => ({ ...prev, ...next }));
  return (
    <>
      <ProviderSwitch
        label={t('security.enable_saml')}
        hint={t('deliverySecurity.saml_hint')}
        checked={saml.enabled}
        onChange={(enabled) => patch({ enabled })}
      />
      <TextField
        label={t('deliverySecurity.saml_metadata_url')}
        type="url"
        value={saml.idp_metadata_url}
        onChange={(idp_metadata_url) => patch({ idp_metadata_url })}
        placeholder="https://idp.example.com/saml/metadata"
      />
      <FormField label={t('deliverySecurity.saml_metadata_xml')}>
        {(control) => (
          <textarea
            {...control}
            rows={4}
            value={saml.idp_metadata_xml}
            onChange={(e) => patch({ idp_metadata_xml: e.target.value })}
            placeholder="<EntityDescriptor ...>"
            spellCheck={false}
            className="w-full rounded-md border border-control bg-card px-3 py-2 font-code text-sm text-ink transition placeholder:text-ink3 disabled:border-line disabled:bg-sunk disabled:text-ink3 phone:text-base"
          />
        )}
      </FormField>
      <TextField
        label={t('deliverySecurity.saml_entity_id')}
        value={saml.sp_entity_id}
        onChange={(sp_entity_id) => patch({ sp_entity_id })}
        placeholder="https://console.example.com/auth/saml/metadata"
      />
      <CopyField
        label={t('deliverySecurity.saml_acs_url')}
        value={saml.acs_url}
        copied={copiedKey === 'acs'}
        onCopy={() => onCopy('acs', saml.acs_url)}
      />
    </>
  );
}
