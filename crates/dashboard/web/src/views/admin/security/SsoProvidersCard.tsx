import { Pencil } from 'lucide-react';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { t } from '@/lib/i18n';

export type SsoProvider = 'oidc' | 'saml' | 'scim';

interface ProviderRow {
  id: SsoProvider;
  name: string;
  enabled: boolean;
  detail: string;
}

function rows(state: NormalizedExternalAuthState): ProviderRow[] {
  return [
    {
      id: 'oidc',
      name: t('security.oidc_title'),
      enabled: state.oidc.enabled,
      detail: state.oidc.issuer_url,
    },
    {
      id: 'saml',
      name: t('security.saml_title'),
      enabled: state.saml.enabled,
      detail: state.saml.idp_metadata_url || state.saml.sp_entity_id,
    },
    {
      id: 'scim',
      name: t('security.scim_title'),
      enabled: state.scim.enabled,
      detail: state.scim.scim_endpoint,
    },
  ];
}

export interface SsoProvidersCardProps {
  state: NormalizedExternalAuthState;
  onEdit: (provider: SsoProvider) => void;
}

/** One line per identity integration; each edits in its own sheet. */
export function SsoProvidersCard({ state, onEdit }: SsoProvidersCardProps) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('security.providers_title')}</CardTitle>
      </CardHeader>
      <ul className="divide-y divide-line-soft border-t border-line-soft">
        {rows(state).map((row) => (
          <li key={row.id} className="flex items-center gap-4 px-4 py-3">
            <div className="min-w-0 flex-1">
              <div className="text-sm font-medium text-ink">{row.name}</div>
              {row.detail ? (
                <div className="break-all font-code text-2xs text-muted">{row.detail}</div>
              ) : (
                <div className="text-2xs text-subtle">{t('security.not_configured')}</div>
              )}
            </div>
            <StatusLabel
              state={row.enabled ? 'active' : 'disabled'}
              label={row.enabled ? t('security.enabled') : t('security.disabled')}
            />
            <Button
              size="sm"
              variant="secondary"
              icon={Pencil}
              aria-label={`${t('op.edit')} ${row.name}`}
              onClick={() => onEdit(row.id)}
            >
              {t('op.edit')}
            </Button>
          </li>
        ))}
      </ul>
    </Card>
  );
}
