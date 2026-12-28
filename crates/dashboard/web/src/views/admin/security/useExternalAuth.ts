import * as React from 'react';
import { loadExternalAuthState, saveExternalAuthState } from '@/components/admin/adminApi';
import type { NormalizedExternalAuthState } from '@/components/admin/types';
import { useNotifications } from '@/components/shared/notifications';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { useResource } from '@/hooks/useResource';
import { ApiError, rotateAdminScimToken, testAdminOidcDiscovery } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { SsoProvider } from './SsoProvidersCard';

interface Draft {
  section: SsoProvider;
  settings: NormalizedExternalAuthState;
  conflict: boolean;
}

// The editor is mounted once per CSRF session. Only the resource owns confirmed
// settings and issuers. Refreshes never replace a draft, even at the same revision.
export function useExternalAuth(csrfToken: string) {
  const { done, failed } = useNotifications();
  const resource = useResource(loadExternalAuthState, [], { key: csrfToken });
  const current = resource.data?.settings;
  const [draft, setDraft] = React.useState<Draft | null>(null);
  const [oidcSecretInput, setOidcSecretInput] = React.useState('');
  const discovery = useLatestRequest();
  const [issuerMissing, setIssuerMissing] = React.useState(false);
  const [discoveryBusy, setDiscoveryBusy] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [rotatedToken, setRotatedToken] = React.useState<string | null>(null);
  const [rotateBusy, setRotateBusy] = React.useState(false);
  const { copiedKey, copy } = useCopyToClipboard();
  const busy = saving || rotateBusy;
  const ready = resource.status === 'ready' && !resource.refreshing && !busy;
  const conflict = !!draft && (draft.conflict || current?.revision !== draft.settings.revision);
  const editable = ready && !!draft && !conflict;

  function clearDiscovery() {
    discovery.invalidate();
    setDiscoveryBusy(false);
    setIssuerMissing(false);
  }

  function close() {
    clearDiscovery();
    setDraft(null);
    setOidcSecretInput('');
    setRotatedToken(null);
  }

  function edit(section: SsoProvider) {
    if (ready && current && !draft) setDraft({ section, settings: current, conflict: false });
  }

  function change<K extends SsoProvider>(
    section: K,
    update: (previous: NormalizedExternalAuthState[K]) => NormalizedExternalAuthState[K],
  ) {
    if (!editable || draft?.section !== section) return;
    if (section === 'oidc') clearDiscovery();
    setDraft(prev => prev && ({
      ...prev,
      settings: { ...prev.settings, [section]: update(prev.settings[section]) },
    }));
  }

  function reconcile(keep: boolean) {
    if (!ready || !draft || !current || !conflict) return;
    clearDiscovery();
    if (!keep) setOidcSecretInput('');
    const settings = { ...current };
    if (keep) {
      const { oidc, saml, scim } = draft.settings;
      switch (draft.section) {
        case 'oidc':
          settings.oidc = { ...oidc, client_secret_masked: current.oidc.client_secret_masked };
          break;
        case 'saml':
          settings.saml = { ...saml, acs_url: current.saml.acs_url };
          break;
        case 'scim':
          settings.scim = { ...current.scim, enabled: scim.enabled };
      }
    }
    setDraft({ section: draft.section, settings, conflict: false });
  }

  function handleTestDiscovery() {
    if (!editable || draft?.section !== 'oidc') return;
    const issuer = draft.settings.oidc.issuer_url.trim();
    setIssuerMissing(!issuer);
    if (!issuer) return;
    const operation = {
      action: t('deliverySecurity.check_issuer'),
      target: issuer,
      reads: true,
    };
    setDiscoveryBusy(true);
    void discovery.run(
      () => testAdminOidcDiscovery(issuer, csrfToken),
      resp => {
        if (!resp.ok) {
          failed(operation, null, { note: t('deliverySecurity.issuer_bad'), detail: resp.error ?? undefined });
          return;
        }
        done(operation, {
          rows: [
            [t('deliverySecurity.issuer_name'), resp.issuer || '-'],
            [t('deliverySecurity.issuer_keys'), resp.jwks_uri || '-'],
          ],
        });
      },
      err => failed(operation, err),
      () => setDiscoveryBusy(false),
    );
  }

  async function save() {
    if (!editable || !draft || !resource.scope.isCurrent()) return;
    const { section, settings } = draft;
    const operation = { action: t('deliverySecurity.save_provider'), target: section.toUpperCase() };
    setSaving(true);
    try {
      const updated = await saveExternalAuthState(section, settings, oidcSecretInput, csrfToken);
      if (!resource.scope.isCurrent()) return;
      resource.mutate(() => updated);
      close();
      done(operation);
    } catch (err) {
      if (!resource.scope.isCurrent()) return;
      if (err instanceof ApiError && (err.status === 409 || err.status === 412)) {
        setDraft({ ...draft, conflict: true });
      }
      failed(operation, err);
      // A failed response can follow a committed write. Read before any retry.
      await resource.reload();
    } finally {
      if (resource.scope.isCurrent()) setSaving(false);
    }
  }

  async function handleRotateScim() {
    if (!editable || draft?.section !== 'scim' || !resource.scope.isCurrent()) return;
    const operation = { action: t('confirm.scim_action'), target: 'SCIM' };
    setRotateBusy(true);
    try {
      const resp = await rotateAdminScimToken(csrfToken);
      if (!resource.scope.isCurrent()) return;
      setRotatedToken(resp.token);
      done(operation);
      await resource.reload();
    } catch (err) {
      if (!resource.scope.isCurrent()) return;
      failed(operation, err);
    } finally {
      if (resource.scope.isCurrent()) setRotateBusy(false);
    }
  }

  return {
    resource, draft, edit, change, close, save, busy, saving, ready, editable, conflict, reconcile,
    oidcSecretInput, setOidcSecretInput, issuerMissing, discoveryBusy, handleTestDiscovery,
    rotatedToken, rotateBusy, handleRotateScim, copiedKey, copy,
  };
}
