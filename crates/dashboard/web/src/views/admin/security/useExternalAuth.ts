import { t } from '@/lib/i18n';
import * as React from 'react';
import {
  loadExternalAuthState,
  rotateScimToken,
  saveExternalAuthState,
  testOidcDiscovery,
} from '@/components/admin/adminApi';
import type {
  NormalizedExternalAuthState,
  OidcDiscoveryTestResp,
} from '@/components/admin/types';
import { useToast } from '@/components/shared/notifications';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { ApiError } from '@/lib/api';

const INITIAL_AUTH_STATE: NormalizedExternalAuthState = {
  revision: null,
  oidc: {
    enabled: false,
    preset: 'custom',
    issuer_url: '',
    client_id: '',
    client_secret_masked: null,
    admin_claim: 'groups',
    admin_value: '',
  },
  saml: {
    enabled: false,
    idp_metadata_url: '',
    idp_metadata_xml: '',
    sp_entity_id: '',
    acs_url: '/auth/saml/acs',
  },
  scim: {
    enabled: false,
    token_masked: null,
    scim_endpoint: '/scim/v2',
  },
  updated_at_ms: 0,
};

export function useExternalAuth(csrfToken: string) {
  const { toast } = useToast();
  const [loadError, setLoadError] = React.useState<Error | null>(null);
  const [authState, setAuthState] = React.useState<NormalizedExternalAuthState>(INITIAL_AUTH_STATE);
  const [oidcSecretInput, setOidcSecretInput] = React.useState('');
  const [discoveryResult, setDiscoveryResult] = React.useState<OidcDiscoveryTestResp | null>(null);
  const [discoveryBusy, setDiscoveryBusy] = React.useState(false);
  const [savingSection, setSavingSection] = React.useState<'oidc' | 'saml' | 'scim' | null>(null);
  const [rotatedToken, setRotatedToken] = React.useState<string | null>(null);
  const [rotateBusy, setRotateBusy] = React.useState(false);
  const { copiedKey, copy } = useCopyToClipboard({
    onSuccess: () => toast(t('security.toast_copied'), 'success'),
    onError: () => toast(t('security.toast_clipboard_unavailable'), 'error'),
  });

  React.useEffect(() => {
    let active = true;
    setAuthState(INITIAL_AUTH_STATE);
    setLoadError(null);
    setRotatedToken(null);
    setOidcSecretInput('');
    void loadExternalAuthState().then((state) => {
      if (active) setAuthState(state);
    }).catch((error: unknown) => {
      if (active) setLoadError(error instanceof Error ? error : new Error(String(error)));
    });
    return () => {
      active = false;
    };
  }, [csrfToken]);

  function handleCopy(key: string, value: string) {
    return copy(value, { key });
  }

  async function handleTestDiscovery() {
    if (!authState.oidc.issuer_url.trim()) {
      toast(t('security.toast_enter_issuer'), 'warning');
      return;
    }
    setDiscoveryBusy(true);
    setDiscoveryResult(null);
    try {
      const resp = await testOidcDiscovery(authState.oidc.issuer_url, csrfToken);
      setDiscoveryResult(resp);
      toast(
        resp.ok
          ? t('security.toast_discovery_verified')
          : t('security.toast_discovery_failed', { error: resp.error || t('security.unknown_error') }),
        resp.ok ? 'success' : 'error',
      );
    } catch (err) {
      setDiscoveryResult({
        ok: false,
        error: err instanceof ApiError ? `HTTP ${err.status}` : t('security.discovery_request_failed'),
      });
      toast(t('security.toast_oidc_discovery_request_failed'), 'error');
    } finally {
      setDiscoveryBusy(false);
    }
  }

  async function handleSaveSection(section: 'oidc' | 'saml' | 'scim'): Promise<boolean> {
    if (loadError || rotateBusy || authState.revision === null) return false;
    setSavingSection(section);
    try {
      const updated = await saveExternalAuthState(
        section,
        authState,
        section === 'oidc' ? oidcSecretInput : '',
        csrfToken,
      );
      setAuthState(updated);
      if (section === 'oidc') setOidcSecretInput('');
      toast(t('security.toast_saved_section', { section: section.toUpperCase() }), 'success');
      return true;
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('common.save_failed_status', { status: err.status })
          : t('security.toast_save_section_failed', { section: section.toUpperCase() }),
        'error',
      );
      return false;
    } finally {
      setSavingSection(null);
    }
  }

  async function handleRotateScim() {
    setRotateBusy(true);
    try {
      const resp = await rotateScimToken(csrfToken);
      setRotatedToken(resp.token);
      setAuthState(prev => ({ ...prev, scim: { ...prev.scim, token_masked: resp.token_masked } }));
      try {
        setAuthState(await loadExternalAuthState());
      } catch (error) {
        setLoadError(error instanceof Error ? error : new Error(String(error)));
      }
      toast(t('security.toast_rotated'), 'success');
    } catch (err) {
      toast(
        err instanceof ApiError
          ? t('security.toast_rotate_failed_status', { status: err.status })
          : t('security.toast_rotate_failed'),
        'error',
      );
    } finally {
      setRotateBusy(false);
    }
  }

  return {
    loadError,
    authState,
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
  };
}
