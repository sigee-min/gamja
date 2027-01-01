import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AdminApp } from '@/apps/AdminApp';
import { UserApp } from '@/apps/UserApp';
import * as api from '@/lib/api';
import {
  ADMIN_SESSION,
  CONFIGURED_AUTOPILOT_STATUS,
  FULL_CLUSTER_SNAPSHOT,
  FULL_TELEMETRY,
} from './fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getSession: vi.fn(),
    getAuthStatus: vi.fn(),
    getClusterSnapshot: vi.fn(),
    getOpsTelemetry: vi.fn(),
    getAutopilotStatus: vi.fn(),
    getSnapshot: vi.fn(),
    getCatalog: vi.fn(),
    getUserUsage: vi.fn(),
    containerCommand: vi.fn(),
    getUserTables: vi.fn(),
    getShares: vi.fn(),
    getRegistry: vi.fn(),
    getUserVolumes: vi.fn(),
  };
});

function nonEmptyHeadStyles(): HTMLStyleElement[] {
  return Array.from(document.head.querySelectorAll('style')).filter(
    (el) => (el.textContent ?? '').trim().length > 0 || (el.sheet?.cssRules?.length ?? 0) > 0,
  );
}

describe('Hash routing (#/user/*, #/credentials) & User/Admin app isolation', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.location.hash = '#/admin/overview';
    document.head.querySelectorAll('style').forEach((el) => el.remove());

    vi.mocked(api.getSession).mockResolvedValue(ADMIN_SESSION);
    vi.mocked(api.getAuthStatus).mockResolvedValue({
      rbac_configured: true,
      rbac_scopes: ['admin'],
      rbac_revision: 'r1',
      oidc_configured: false,
      oidc_issuer: null,
      saml_configured: false,
      saml_label: null,
      saml_entity_id: null,
      scim_configured: false,
      local_admin_initialized: true,
      local_admin_disabled: false,
    });
    vi.mocked(api.getClusterSnapshot).mockResolvedValue(FULL_CLUSTER_SNAPSHOT);
    vi.mocked(api.getOpsTelemetry).mockResolvedValue(FULL_TELEMETRY);
    vi.mocked(api.getAutopilotStatus).mockResolvedValue(CONFIGURED_AUTOPILOT_STATUS);
    vi.mocked(api.getSnapshot).mockRejectedValue(new Error('not needed'));
    vi.mocked(api.getCatalog).mockImplementation(async (params) =>
      params?.bucket
        ? { prefixes: [], objects: [] }
        : { buckets: ['ml-data'], endpoint: 'https://s3.gamja.local' },
    );
    vi.mocked(api.getUserUsage).mockResolvedValue({ spaces: [], summary: null });
    vi.mocked(api.containerCommand).mockResolvedValue({ containers: [], can_create: true });
    vi.mocked(api.getUserTables).mockResolvedValue({ tables: [] });
    vi.mocked(api.getShares).mockResolvedValue({ shares: [] });
    vi.mocked(api.getRegistry).mockResolvedValue({ configured: false, items: [] });
    vi.mocked(api.getUserVolumes).mockResolvedValue({ volumes: [] });
  });

  it('redirects non-admin sessions on AdminApp entry to /console/user/ preserving deep links', async () => {
    window.location.hash = '#/credentials';
    vi.mocked(api.getSession).mockResolvedValue({
      ...ADMIN_SESSION,
      principal: 'alice',
      role: 'member',
      is_admin: false,
    });
    const onPortalRedirect = vi.fn();
    render(<AdminApp onPortalRedirect={onPortalRedirect} />);

    await waitFor(() => {
      expect(onPortalRedirect).toHaveBeenCalledWith('/console/user/#/credentials');
    });
  });

  it('redirects admin sessions opening user deep links like #/credentials to /console/user/', async () => {
    window.location.hash = '#/credentials';
    const onPortalRedirect = vi.fn();
    render(<AdminApp onPortalRedirect={onPortalRedirect} />);

    await waitFor(() => {
      expect(onPortalRedirect).toHaveBeenCalledWith('/console/user/#/credentials');
    });
  });

  it('renders CredentialsView in UserApp for #/credentials deep link', async () => {
    window.location.hash = '#/credentials';
    vi.mocked(api.getSession).mockResolvedValue({
      ...ADMIN_SESSION,
      principal: 'alice',
      role: 'member',
      is_admin: false,
    });
    render(<UserApp />);

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1, name: 'Credentials' })).toBeInTheDocument();
    });
  });

  it('renders UserApp on #/user/browser without mounting PilotWidget or admin polling', async () => {
    window.location.hash = '#/user/browser';
    render(<UserApp />);

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1, name: 'Data browser' })).toBeInTheDocument();
    });
    expect(await screen.findByRole('navigation', {name:'Data sources'})).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Open Pilot' })).toBeNull();
    expect(screen.queryByRole('region', { name: /Pilot/i })).toBeNull();

    const user = userEvent.setup();
    const openCredentials = async () => {
      await user.click(screen.getByRole('button', { name: /Account menu/i }));
      await user.click(await screen.findByRole('menuitem', { name: 'Credentials' }));
      expect(screen.getByRole('heading', { level: 1, name: 'Credentials' })).toBeInTheDocument();
      expect(window.location.hash).toBe('#/credentials');
    };
    await openCredentials();
    act(() => window.history.back());
    expect(await screen.findByRole('heading', { level: 1, name: 'Data browser' })).toBeInTheDocument();
    // The location already names the page, so no hashchange follows the action.
    window.history.replaceState(null, '', '#/credentials');
    await openCredentials();
    expect(api.getClusterSnapshot).not.toHaveBeenCalled();
  });

  it('routes AdminApp across admin pages and opens account menu without injecting <style> tags (strict CSP)', async () => {
    const user = userEvent.setup();
    const onPortalRedirect = vi.fn();
    const { unmount } = render(<AdminApp onPortalRedirect={onPortalRedirect} />);

    expect(await screen.findByRole('heading', { level: 1, name: 'Status' })).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: 'Open Pilot' })).toBeInTheDocument();

    act(() => {
      window.location.hash = '#/admin/topology';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
    });

    await waitFor(() => {
      expect(screen.getByRole('heading', { level: 1, name: 'Nodes' })).toBeInTheDocument();
    });

    await user.click(screen.getByRole('button', { name: /Account menu/i }));
    expect(nonEmptyHeadStyles()).toHaveLength(0);
    await user.keyboard('{Escape}');

    // A nested page has one route for the link, the heading, the marked entry and history.
    await user.click(screen.getByRole('link', { name: 'Audit log' }));
    expect(window.location.hash).toBe('#/admin/security/audit');
    expect(await screen.findByRole('heading', { level: 1, name: 'Audit log' })).toBeInTheDocument();
    expect(screen.getByRole('link', { current: 'page' })).toHaveTextContent('Audit log');
    act(() => window.history.back());
    expect(await screen.findByRole('heading', { level: 1, name: 'Nodes' })).toBeInTheDocument();
    expect(screen.getByRole('link', { current: 'page' })).toHaveTextContent('Nodes');

    // A foreign route is handed over once with its deep link, and never after the app is gone.
    const leave = () => {
      window.history.replaceState(null, '', '#/files?share=s1');
      act(() => void window.dispatchEvent(new HashChangeEvent('hashchange')));
    };
    leave();
    expect(onPortalRedirect.mock.calls).toEqual([['/console/user/#/files?share=s1']]);
    expect(screen.getByRole('heading', { level: 1, name: 'Nodes' })).toBeInTheDocument();
    unmount();
    leave();
    expect(onPortalRedirect).toHaveBeenCalledTimes(1);
  });
});
