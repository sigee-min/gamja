import * as React from 'react';
import { ShieldSection } from '@/components/admin/ShieldSection';
import type { AdminViewsSharedProps } from '@/components/admin/types';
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
import { type SsoProvider, SsoProvidersCard } from './security/SsoProvidersCard';
import { useExternalAuth } from './security/useExternalAuth';

export function SecurityView({
  snapshot,
  csrfToken,
  signal,
}: AdminViewsSharedProps & { signal: AbortSignal }) {
  const [tab, setTab] = React.useState<'sso' | 'pki' | 'audit' | 'shield'>('sso');
  const [editing, setEditing] = React.useState<SsoProvider | null>(null);
  const {
    authState,
    loadError,
    setAuthState,
    oidcSecretInput,
    setOidcSecretInput,
    discoveryResult,
    discoveryBusy,
    savingSection,
    rotatedToken,
    rotateBusy,
    copiedKey,
    handleCopy,
    handleTestDiscovery,
    handleSaveSection,
    handleRotateScim,
  } = useExternalAuth(csrfToken);

  async function saveAndClose(section: SsoProvider) {
    if (await handleSaveSection(section)) setEditing(null);
  }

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
        {loadError && <p role="alert">{loadError.message}</p>}
        {!loadError && authState.revision !== null && <SsoProvidersCard state={authState} onEdit={setEditing} />}
        <Sheet open={authState.revision !== null && editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
          <SheetContent size="master-detail">
            <SheetHeader>
              <SheetTitle>{editing ? t(`security.${editing}_title`) : ''}</SheetTitle>
              <SheetDescription>{t('security.provider_sheet_description')}</SheetDescription>
            </SheetHeader>
            <SheetBody>
              {editing === 'oidc' && (
                <OidcProviderForm
                  oidc={authState.oidc}
                  secretInput={oidcSecretInput}
                  discoveryResult={discoveryResult}
                  discoveryBusy={discoveryBusy}
                  saving={savingSection === 'oidc'}
                  onChange={(updater) =>
                    setAuthState((prev) => ({ ...prev, oidc: updater(prev.oidc) }))
                  }
                  onSecretInputChange={setOidcSecretInput}
                  onTestDiscovery={() => void handleTestDiscovery()}
                  onSave={() => void saveAndClose('oidc')}
                />
              )}
              {editing === 'saml' && (
                <SamlProviderForm
                  saml={authState.saml}
                  copiedKey={copiedKey}
                  saving={savingSection === 'saml'}
                  onChange={(updater) =>
                    setAuthState((prev) => ({ ...prev, saml: updater(prev.saml) }))
                  }
                  onCopy={(key, val) => void handleCopy(key, val)}
                  onSave={() => void saveAndClose('saml')}
                />
              )}
              {editing === 'scim' && (
                <ScimProvisioningForm
                  scim={authState.scim}
                  rotatedToken={rotatedToken}
                  rotateBusy={rotateBusy}
                  copiedKey={copiedKey}
                  saving={savingSection === 'scim'}
                  refreshError={loadError}
                  onChange={(updater) =>
                    setAuthState((prev) => ({ ...prev, scim: updater(prev.scim) }))
                  }
                  onCopy={(key, val) => void handleCopy(key, val)}
                  onRotate={() => void handleRotateScim()}
                  onSave={() => void saveAndClose('scim')}
                />
              )}
            </SheetBody>
          </SheetContent>
        </Sheet>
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
