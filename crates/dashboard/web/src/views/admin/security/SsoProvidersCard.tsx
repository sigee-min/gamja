import type * as React from 'react';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';

export type SsoProvider = 'oidc' | 'saml' | 'scim';

interface ProviderRow {
  id: SsoProvider;
  name: string;
  enabled: boolean;
  detail: string;
  /** Without this setting an enabled provider cannot work. */
  complete: boolean;
}

function rows({ oidc, saml, scim }: NormalizedExternalAuthState): ProviderRow[] {
  return [
    {
      id: 'oidc',
      name: t('security.oidc_title'),
      enabled: oidc.enabled,
      detail: oidc.issuer_url,
      complete: !!oidc.issuer_url && !!oidc.client_id,
    },
    {
      id: 'saml',
      name: t('security.saml_title'),
      enabled: saml.enabled,
      detail: saml.idp_metadata_url || saml.sp_entity_id,
      complete: !!saml.idp_metadata_url || !!saml.idp_metadata_xml,
    },
    {
      id: 'scim',
      name: t('security.scim_title'),
      enabled: scim.enabled,
      detail: scim.scim_endpoint,
      complete: !!scim.token_masked,
    },
  ];
}

export interface SsoProvidersCardProps {
  state: NormalizedExternalAuthState;
  onEdit: (provider: SsoProvider) => void;
  refresh: React.ReactNode;
}

/** One line per identity integration; each edits in its own sheet. */
export function SsoProvidersCard({ state, onEdit, refresh }: SsoProvidersCardProps) {
  const providers = rows(state);
  const on = providers.filter((row) => row.enabled).length;
  return (
    <Card>
      <CardHeader>
        <CardTitle>
          {t(`deliverySecurity.${on ? 'providers_on' : 'providers_off'}`, {
            n: number(on),
            total: number(providers.length),
          })}
        </CardTitle>
        {refresh}
      </CardHeader>
      <ul className="divide-y divide-line">
        {providers.map((row) => {
          const incomplete = row.enabled && !row.complete;
          let label = t(`deliverySecurity.${row.enabled ? 'on' : 'off'}`);
          if (incomplete) label = t('deliverySecurity.incomplete');
          return (
            <li key={row.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1 basis-60 text-sm wrap-anywhere">
                <div className="font-medium">{row.name}</div>
                <div className="text-ink2">
                  {t(`deliverySecurity.${row.id}_${incomplete ? 'incomplete' : 'hint'}`)}
                </div>
                {row.detail && <div className="font-code text-xs text-ink3">{row.detail}</div>}
              </div>
              <StatusLabel
                state={incomplete ? 'warning' : row.enabled ? 'ok' : 'disabled'}
                label={label}
                className="w-28 phone:flex-1"
              />
              <Button
                size="sm"
                aria-label={`${t('op.edit')} ${row.name}`}
                onClick={() => onEdit(row.id)}
              >
                {t('op.edit')}
              </Button>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}
