import { ShieldSection } from '@/components/admin/ShieldSection';
import { StatusLabel } from '@/components/shared/StatusLabel';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { ResourceView } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import type { AdminPage } from '@/components/layout/consoleNav';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { t } from '@/lib/i18n';
import { ControllerPage } from './NeedsController';
import { AuditChainTab } from './security/AuditChainTab';
import { OidcProviderForm } from './security/OidcProviderForm';
import { PkiMtlsTab } from './security/PkiMtlsTab';
import { SamlProviderForm } from './security/SamlProviderForm';
import { ScimProvisioningForm } from './security/ScimProvisioningForm';
import { SsoProvidersCard } from './security/SsoProvidersCard';
import { useExternalAuth } from './security/useExternalAuth';

export function SecurityView({
  page,
  snapshot,
  csrfToken,
  signal,
}: AdminViewsSharedProps & { page: AdminPage; signal: AbortSignal }) {
  switch (page) {
    case 'security/pki':
      return <PkiMtlsTab snapshot={snapshot} />;
    case 'security/audit':
      return <AuditChainTab snapshot={snapshot} />;
    case 'security/shield':
      return (
        <ControllerPage says="opsView.needs_controller.shield">
          <ShieldSection signal={signal} csrfToken={csrfToken} />
        </ControllerPage>
      );
    default:
      return (
        <ControllerPage says="opsView.needs_controller.sso">
          <ExternalAuthEditor key={csrfToken} csrfToken={csrfToken} />
        </ControllerPage>
      );
  }
}

function ExternalAuthEditor({ csrfToken }: { csrfToken: string }) {
  const {
    resource, draft, edit, change, close, save, busy, saving, ready, editable, conflict, reconcile,
    oidcSecretInput, setOidcSecretInput, issuerMissing, discoveryBusy, handleTestDiscovery,
    rotatedToken, rotateBusy, handleRotateScim, copiedKey, copy,
  } = useExternalAuth(csrfToken);
  const refresh = (
    <Button size="sm" variant="secondary" disabled={busy} onClick={() => void resource.reload()}>
      {t('security.refresh_settings')}
    </Button>
  );

  return (
    <ResourceView resource={resource} subject={t('security.providers_title')}>
      {({ settings, issuers }) => (
        <div className="space-y-4">
          <fieldset className="min-w-0" disabled={!ready}>
            <SsoProvidersCard state={settings} onEdit={edit} refresh={refresh} />
          </fieldset>
          <Card className="overflow-hidden">
            <CardHeader>
              <div>
                <CardTitle>{t('deliverySecurity.issuers_title')}</CardTitle>
                <p className="text-sm text-ink2">{t('deliverySecurity.issuers_desc')}</p>
              </div>
            </CardHeader>
            {issuers.length === 0 && <p className="p-4 text-sm">{t('security.no_issuers')}</p>}
            <ul className="divide-y divide-line">
              {issuers.map(issuer => (
                <li key={issuer.name} className="flex items-start justify-between gap-4 px-4 py-3 text-sm">
                  <div className="min-w-0 wrap-anywhere">
                    <div className="font-medium">{issuer.name}</div>
                    <div className="font-code text-xs text-ink3">{issuer.issuer_url}</div>
                    {!!issuer.audiences?.length && (
                      <div className="text-xs text-ink2">
                        {t('deliverySecurity.issuer_audiences', { list: issuer.audiences.join(', ') })}
                      </div>
                    )}
                  </div>
                  <StatusLabel
                    state={issuer.enabled ? 'ok' : 'disabled'}
                    label={t(`deliverySecurity.${issuer.enabled ? 'on' : 'off'}`)}
                  />
                </li>
              ))}
            </ul>
          </Card>
          {draft && (
            <Sheet open onOpenChange={open => { if (!open && !busy) close(); }}>
              <SheetContent size="master-detail">
                <SheetHeader>
                  <SheetTitle>{t(`security.${draft.section}_title`)}</SheetTitle>
                  <SheetDescription>{t('security.provider_sheet_description')}</SheetDescription>
                </SheetHeader>
                <SheetBody className="space-y-4">
                  {refresh}
                  {resource.refreshing && <p role="status">{t('state.loading')}</p>}
                  {conflict && ready && (
                    <div className="space-y-2 rounded-lg border border-warn bg-warn-soft p-3 text-sm">
                      <p role="alert" className="text-warn">{t('security.settings_conflict')}</p>
                      <details>
                        <summary>{t('security.current_settings')}</summary>
                        <pre className="max-h-48 overflow-auto text-sm">
                          {JSON.stringify(settings[draft.section], null, 2)}
                        </pre>
                      </details>
                      <div className="flex flex-wrap gap-2">
                        <Button size="sm" onClick={() => reconcile(false)}>{t('security.use_current')}</Button>
                        <Button size="sm" onClick={() => reconcile(true)}>{t('security.keep_draft')}</Button>
                      </div>
                    </div>
                  )}
                  <fieldset
                    className="min-w-0 space-y-4"
                    disabled={draft.section !== 'scim' && !editable}
                  >
                    {draft.section === 'oidc' && (
                      <OidcProviderForm
                        oidc={draft.settings.oidc}
                        secretInput={oidcSecretInput}
                        issuerMissing={issuerMissing}
                        discoveryBusy={discoveryBusy}
                        onChange={update => change('oidc', update)}
                        onSecretInputChange={setOidcSecretInput}
                        onTestDiscovery={handleTestDiscovery}
                      />
                    )}
                    {draft.section === 'saml' && (
                      <SamlProviderForm
                        saml={draft.settings.saml}
                        copiedKey={copiedKey}
                        onChange={update => change('saml', update)}
                        onCopy={(key, value) => void copy(value, key)}
                      />
                    )}
                    {draft.section === 'scim' && (
                      <ScimProvisioningForm
                        scim={{ ...settings.scim, enabled: draft.settings.scim.enabled }}
                        rotatedToken={rotatedToken}
                        rotateBusy={rotateBusy}
                        copiedKey={copiedKey}
                        editable={editable}
                        onChange={update => change('scim', update)}
                        onCopy={(key, value) => void copy(value, key)}
                        onRotate={() => void handleRotateScim()}
                      />
                    )}
                  </fieldset>
                  <div className="flex justify-end">
                    <Button
                      variant="primary"
                      onClick={() => void save()}
                      disabled={!editable}
                      loading={saving}
                    >
                      {t('common.save')}
                    </Button>
                  </div>
                </SheetBody>
              </SheetContent>
            </Sheet>
          )}
        </div>
      )}
    </ResourceView>
  );
}
