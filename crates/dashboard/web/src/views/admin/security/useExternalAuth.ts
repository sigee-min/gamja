import * as React from 'react';
import {
  loadExternalAuthState,
  rotateScimToken,
  saveExternalAuthState,
  testOidcDiscovery,
} from '@/components/admin/adminApi';
import type { NormalizedExternalAuthState, OidcDiscoveryTestResp } from '@/components/admin/types';
import { useToast } from '@/components/shared/notifications';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { useResource } from '@/hooks/useResource';
import { ApiError } from '@/lib/api';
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
  const { toast } = useToast();
  const resource = useResource(loadExternalAuthState, [], { key: csrfToken });
  const current = resource.data?.settings;
  const [draft, setDraft] = React.useState<Draft | null>(null);
  const [oidcSecretInput, setOidcSecretInput] = React.useState('');
  const discovery = useLatestRequest();
  const [discoveryResult, setDiscoveryResult] = React.useState<OidcDiscoveryTestResp | null>(null);
  const [discoveryBusy, setDiscoveryBusy] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [rotatedToken, setRotatedToken] = React.useState<string | null>(null);
  const [rotateBusy, setRotateBusy] = React.useState(false);
  const { copiedKey, copy } = useCopyToClipboard({
    onSuccess: () => toast(t('security.toast_copied'), 'success'),
    onError: () => toast(t('security.toast_clipboard_unavailable'), 'error'),
  });
  const busy = saving || rotateBusy;
  const ready = resource.status === 'ready' && !resource.refreshing && !busy;
  const conflict = !!draft && (draft.conflict || current?.revision !== draft.settings.revision);
  const editable = ready && !!draft && !conflict;

  function clearDiscovery() {
    discovery.invalidate();
    setDiscoveryBusy(false);
    setDiscoveryResult(null);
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
    if (!issuer) {
      toast(t('security.toast_enter_issuer'), 'warning');
      return;
    }
    setDiscoveryBusy(true);
    setDiscoveryResult(null);
    void discovery.run(
      () => testOidcDiscovery(issuer, csrfToken),
      resp => {
        setDiscoveryResult(resp);
        toast(
          resp.ok
            ? t('security.toast_discovery_verified')
            : t('security.toast_discovery_failed', { error: resp.error || t('security.unknown_error') }),
          resp.ok ? 'success' : 'error',
        );
      },
      err => {
        setDiscoveryResult({
          ok: false,
          error: err instanceof ApiError ? `HTTP ${err.status}` : t('security.discovery_request_failed'),
        });
        toast(t('security.toast_oidc_discovery_request_failed'), 'error');
      },
      () => setDiscoveryBusy(false),
    );
  }

  async function save() {
    if (!editable || !draft || !resource.scope.isCurrent()) return;
    const { section, settings } = draft;
    setSaving(true);
    try {
      const updated = await saveExternalAuthState(section, settings, oidcSecretInput, csrfToken);
      if (!resource.scope.isCurrent()) return;
      resource.mutate(() => updated);
      close();
      toast(t('security.toast_saved_section', { section: section.toUpperCase() }), 'success');
    } catch (err) {
      if (!resource.scope.isCurrent()) return;
      if (err instanceof ApiError && (err.status === 409 || err.status === 412)) {
        setDraft({ ...draft, conflict: true });
      } else {
        toast(
          err instanceof ApiError
            ? t('common.save_failed_status', { status: err.status })
            : t('security.toast_save_section_failed', { section: section.toUpperCase() }),
          'error',
        );
      }
      // A failed response can follow a committed write. Read before any retry.
      await resource.reload();
    } finally {
      if (resource.scope.isCurrent()) setSaving(false);
    }
  }

  async function handleRotateScim() {
    if (!editable || draft?.section !== 'scim' || !resource.scope.isCurrent()) return;
    setRotateBusy(true);
    try {
      const resp = await rotateScimToken(csrfToken);
      if (!resource.scope.isCurrent()) return;
      setRotatedToken(resp.token);
      toast(t('security.toast_rotated'), 'success');
      await resource.reload();
    } catch (err) {
      if (!resource.scope.isCurrent()) return;
      toast(
        err instanceof ApiError
          ? t('security.toast_rotate_failed_status', { status: err.status })
          : t('security.toast_rotate_failed'),
        'error',
      );
    } finally {
      if (resource.scope.isCurrent()) setRotateBusy(false);
    }
  }

  return {
    resource, draft, edit, change, close, save, busy, saving, ready, editable, conflict, reconcile,
    oidcSecretInput, setOidcSecretInput, discoveryResult, discoveryBusy, handleTestDiscovery,
    rotatedToken, rotateBusy, handleRotateScim, copiedKey, copy,
  };
}
