import { RefreshCw } from 'lucide-react';
import type {
  NormalizedExternalAuthState,
  OidcDiscoveryTestResp,
  OidcPreset,
} from '@/components/admin/types';
import { Button } from '@/components/ui/button';
import { t } from '@/lib/i18n';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';

interface OidcProviderFormProps {
  oidc: NormalizedExternalAuthState['oidc'];
  secretInput: string;
  discoveryResult: OidcDiscoveryTestResp | null;
  discoveryBusy: boolean;
  saving: boolean;
  onChange: (updater: (prev: NormalizedExternalAuthState['oidc']) => NormalizedExternalAuthState['oidc']) => void;
  onSecretInputChange: (value: string) => void;
  onTestDiscovery: () => void;
  onSave: () => void;
}

export function OidcProviderForm({
  oidc,
  secretInput,
  discoveryResult,
  discoveryBusy,
  saving,
  onChange,
  onSecretInputChange,
  onTestDiscovery,
  onSave,
}: OidcProviderFormProps) {
  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-3 rounded-lg border border-line bg-canvas px-3 py-2">
        <span className="text-xs font-medium text-ink">{t('security.provider_enabled')}</span>
        <Switch
          checked={oidc.enabled}
          onCheckedChange={(enabled) => onChange((prev) => ({ ...prev, enabled }))}
          aria-label={t('security.enable_oidc')}
        />
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">{t('security.provider_preset')}</label>
          <Select
            value={oidc.preset}
            onValueChange={(v) => onChange((prev) => ({ ...prev, preset: v as OidcPreset }))}
          >
            <SelectTrigger aria-label={t('security.oidc_preset_label')}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="okta">Okta</SelectItem>
              <SelectItem value="google">Google</SelectItem>
              <SelectItem value="entra">Entra ID</SelectItem>
              <SelectItem value="keycloak">Keycloak</SelectItem>
              <SelectItem value="custom">{t('security.preset_custom')}</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">{t('security.client_id')}</label>
          <Input
            value={oidc.client_id}
            onChange={(e) => onChange((prev) => ({ ...prev, client_id: e.target.value }))}
            placeholder="gamja-console"
            className="font-code"
          />
        </div>
      </div>

      <div className="space-y-1">
        <label className="block text-xs font-medium text-muted">{t('security.issuer_url')}</label>
        <Input
          type="url"
          value={oidc.issuer_url}
          onChange={(e) => onChange((prev) => ({ ...prev, issuer_url: e.target.value }))}
          placeholder="https://idp.example.com/realms/gamja"
          className="font-code"
        />
      </div>

      <div className="space-y-1">
        <label className="block text-xs font-medium text-muted">{t('security.client_secret')}</label>
        <Input
          type="password"
          autoComplete="new-password"
          value={secretInput}
          onChange={(e) => onSecretInputChange(e.target.value)}
          placeholder={oidc.client_secret_masked || t('security.client_secret_placeholder')}
          className="font-code"
        />
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">{t('security.admin_claim')}</label>
          <Input
            value={oidc.admin_claim}
            onChange={(e) => onChange((prev) => ({ ...prev, admin_claim: e.target.value }))}
            placeholder="groups"
            className="font-code"
          />
        </div>
        <div className="space-y-1">
          <label className="block text-xs font-medium text-muted">{t('security.admin_claim_value')}</label>
          <Input
            value={oidc.admin_value}
            onChange={(e) => onChange((prev) => ({ ...prev, admin_value: e.target.value }))}
            placeholder="gamja-admins"
            className="font-code"
          />
        </div>
      </div>

      {discoveryResult && (
        <div
          className={
            discoveryResult.ok
              ? 'rounded-lg border border-success-line bg-success-bg p-2.5 text-xs text-success-strong'
              : 'rounded-lg border border-danger-line bg-danger-bg p-2.5 text-xs text-danger-strong'
          }
        >
          {discoveryResult.ok ? (
            <div className="space-y-0.5 break-all font-code">
              <div>{t('security.discovery_issuer', { value: discoveryResult.issuer ?? '' })}</div>
              <div>{t('security.discovery_jwks', { value: discoveryResult.jwks_uri || '-' })}</div>
            </div>
          ) : (
            <div>
              {t('security.discovery_error', {
                error: discoveryResult.error || t('security.discovery_failed_short'),
              })}
            </div>
          )}
        </div>
      )}

      <div className="flex flex-wrap items-center justify-end gap-2 pt-1">
        <Button
          variant="secondary"
          size="sm"
          onClick={onTestDiscovery}
          icon={RefreshCw}
          loading={discoveryBusy}
        >
          {t('security.test_discovery')}
        </Button>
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
