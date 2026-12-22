import * as React from 'react';
import { ShieldSection } from '@/components/admin/ShieldSection';
import type { AdminViewsSharedProps } from '@/components/admin/types';
import { ResourceView } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import { PageTabs } from '@/components/layout/PageTabs';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet';
import { TabsContent } from '@/components/ui/tabs';
import { t } from '@/lib/i18n';
import { AuditChainTab } from './security/AuditChainTab';
import { OidcProviderForm } from './security/OidcProviderForm';
import { PkiMtlsTab } from './security/PkiMtlsTab';
import { SamlProviderForm } from './security/SamlProviderForm';
import { ScimProvisioningForm } from './security/ScimProvisioningForm';
import { SsoProvidersCard } from './security/SsoProvidersCard';
import { useExternalAuth } from './security/useExternalAuth';

export function SecurityView({
  snapshot,
  csrfToken,
  signal,
}: AdminViewsSharedProps & { signal: AbortSignal }) {
  const [tab, setTab] = React.useState<'sso' | 'pki' | 'audit' | 'shield'>('sso');
  return (
    <PageTabs
      value={tab}
      onValueChange={setTab}
      label={t('security.sections')}
      tabs={[
        { value: 'sso', label: t('security.tab_sso') },
        { value: 'pki', label: t('security.tab_pki') },
        { value: 'audit', label: t('security.tab_audit') },
        { value: 'shield', label: t('shield.tab') },
      ]}
    >
      <TabsContent value="sso" className="space-y-4">
        <ExternalAuthEditor key={csrfToken} csrfToken={csrfToken} />
      </TabsContent>

      <TabsContent value="pki" className="space-y-4">
        <PkiMtlsTab snapshot={snapshot} />
      </TabsContent>

      <TabsContent value="audit" className="space-y-4">
        <AuditChainTab snapshot={snapshot} />
      </TabsContent>

      <TabsContent value="shield" className="space-y-4">
        <ShieldSection signal={signal} csrfToken={csrfToken} />
      </TabsContent>
    </PageTabs>
  );
}

function ExternalAuthEditor({ csrfToken }: { csrfToken: string }) {
  const {
    resource, draft, edit, change, close, save, busy, saving, ready, editable, conflict, reconcile,
    oidcSecretInput, setOidcSecretInput, discoveryResult, discoveryBusy, handleTestDiscovery,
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
            <SsoProvidersCard state={settings} onEdit={edit} />
          </fieldset>
          <Card>
            <CardHeader>
              <CardTitle>{t('security.workload_issuers')}</CardTitle>
              {refresh}
            </CardHeader>
            {issuers.length === 0 && <p className="px-4 pb-3 text-sm">{t('security.no_issuers')}</p>}
            <ul className="divide-y divide-line-soft">
              {issuers.map(issuer => (
                <li key={issuer.name} className="flex flex-wrap items-center gap-3 px-4 py-3 text-sm">
                  <span>{issuer.name}</span>
                  <span className="break-all font-code text-xs">{issuer.issuer_url}</span>
                  <span>{issuer.enabled ? t('security.enabled') : t('security.disabled')}</span>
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
                <SheetBody>
                  <div className="mb-3 space-y-2">
                    {refresh}
                    {resource.refreshing && <p role="status">{t('state.loading')}</p>}
                    {resource.error && <p role="alert">{resource.error.message}</p>}
                    {conflict && ready && (
                      <div className="space-y-2 rounded-lg bg-warn-bg p-3 text-sm text-warn-strong">
                        <p role="alert">{t('security.settings_conflict')}</p>
                        <details>
                          <summary>{t('security.current_settings')}</summary>
                          <pre className="max-h-48 overflow-auto text-xs">
                            {JSON.stringify(settings[draft.section], null, 2)}
                          </pre>
                        </details>
                        <div className="flex gap-2">
                          <Button size="sm" onClick={() => reconcile(false)}>{t('security.use_current')}</Button>
                          <Button size="sm" variant="secondary" onClick={() => reconcile(true)}>
                            {t('security.keep_draft')}
                          </Button>
                        </div>
                      </div>
                    )}
                  </div>
                  <fieldset className="min-w-0" disabled={draft.section !== 'scim' && !editable}>
                    {draft.section === 'oidc' && (
                      <OidcProviderForm
                        oidc={draft.settings.oidc}
                        secretInput={oidcSecretInput}
                        discoveryResult={discoveryResult}
                        discoveryBusy={discoveryBusy}
                        saving={saving}
                        onChange={update => change('oidc', update)}
                        onSecretInputChange={setOidcSecretInput}
                        onTestDiscovery={handleTestDiscovery}
                        onSave={() => void save()}
                      />
                    )}
                    {draft.section === 'saml' && (
                      <SamlProviderForm
                        saml={draft.settings.saml}
                        copiedKey={copiedKey}
                        saving={saving}
                        onChange={update => change('saml', update)}
                        onCopy={(key, value) => void copy(value, { key })}
                        onSave={() => void save()}
                      />
                    )}
                    {draft.section === 'scim' && (
                      <ScimProvisioningForm
                        scim={{ ...settings.scim, enabled: draft.settings.scim.enabled }}
                        rotatedToken={rotatedToken}
                        rotateBusy={rotateBusy}
                        copiedKey={copiedKey}
                        saving={saving}
                        editable={editable}
                        onChange={update => change('scim', update)}
                        onCopy={(key, value) => void copy(value, { key })}
                        onRotate={() => void handleRotateScim()}
                        onSave={() => void save()}
                      />
                    )}
                  </fieldset>
                </SheetBody>
              </SheetContent>
            </Sheet>
          )}
        </div>
      )}
    </ResourceView>
  );
}
