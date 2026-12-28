import type { NormalizedExternalAuthState } from '@/components/admin/types';
import type { OidcPreset } from '@/lib/types';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { t } from '@/lib/i18n';
import { FormField } from '@/components/shared/FormField';
import { ProviderSwitch, TextField } from './ProviderFields';

type OidcSettings = NormalizedExternalAuthState['oidc'];

interface OidcProviderFormProps {
  oidc: OidcSettings;
  secretInput: string;
  issuerMissing: boolean;
  discoveryBusy: boolean;
  onChange: (updater: (prev: OidcSettings) => OidcSettings) => void;
  onSecretInputChange: (value: string) => void;
  onTestDiscovery: () => void;
}

export function OidcProviderForm({
  oidc,
  secretInput,
  issuerMissing,
  discoveryBusy,
  onChange,
  onSecretInputChange,
  onTestDiscovery,
}: OidcProviderFormProps) {
  const patch = (next: Partial<OidcSettings>) => onChange((prev) => ({ ...prev, ...next }));
  return (
    <>
      <ProviderSwitch
        label={t('security.enable_oidc')}
        hint={t('deliverySecurity.oidc_hint')}
        checked={oidc.enabled}
        onChange={(enabled) => patch({ enabled })}
      />
      <FormField label={t('deliverySecurity.oidc_preset')}>
        {(control) => (
          <Select value={oidc.preset} onValueChange={(v) => patch({ preset: v as OidcPreset })}>
            <SelectTrigger {...control}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="okta">Okta</SelectItem>
              <SelectItem value="google">Google</SelectItem>
              <SelectItem value="entra">Entra ID</SelectItem>
              <SelectItem value="keycloak">Keycloak</SelectItem>
              <SelectItem value="custom">{t('deliverySecurity.oidc_preset_other')}</SelectItem>
            </SelectContent>
          </Select>
        )}
      </FormField>

      <div className="space-y-2">
        <TextField
          label={t('security.issuer_url')}
          error={issuerMissing ? t('security.toast_enter_issuer') : null}
          type="url"
          value={oidc.issuer_url}
          onChange={(issuer_url) => patch({ issuer_url })}
          placeholder="https://idp.example.com/realms/gamja"
        />
        <Button size="sm" onClick={onTestDiscovery} loading={discoveryBusy}>
          {t('deliverySecurity.check_issuer')}
        </Button>
      </div>

      <TextField
        label={t('security.client_id')}
        value={oidc.client_id}
        onChange={(client_id) => patch({ client_id })}
        placeholder="gamja-console"
      />
      <TextField
        label={t('deliverySecurity.client_secret')}
        type="password"
        autoComplete="new-password"
        value={secretInput}
        onChange={onSecretInputChange}
        placeholder={oidc.client_secret_masked || t('security.client_secret_placeholder')}
      />

      <div className="space-y-2">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <TextField
            label={t('deliverySecurity.admin_claim')}
            value={oidc.admin_claim}
            onChange={(admin_claim) => patch({ admin_claim })}
            placeholder="groups"
          />
          <TextField
            label={t('deliverySecurity.admin_value')}
            value={oidc.admin_value}
            onChange={(admin_value) => patch({ admin_value })}
            placeholder="gamja-admins"
          />
        </div>
        <p className="text-sm text-ink3">{t('deliverySecurity.admin_claim_hint')}</p>
      </div>
    </>
  );
}
