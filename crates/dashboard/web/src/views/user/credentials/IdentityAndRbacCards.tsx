import { Shield, UserCheck } from 'lucide-react';
import { KeyValueRow } from '@/components/shared/KeyValueRow';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { utcTimestamp } from '@/lib/format';
import type { Session } from '@/lib/types';
import { t } from '@/lib/i18n';

export interface IdentityAndRbacCardsProps {
  session: Session;
}

export function IdentityAndRbacCards({ session }: IdentityAndRbacCardsProps) {
  const vr = session.viewer_range;
  const roles =
    session.role ||
    (vr?.roles?.length
      ? vr.roles.join(', ')
      : session.is_admin
        ? t('credentials.role_admin')
        : t('credentials.role_user'));
  const groups = vr?.groups?.length ? vr.groups.join(', ') : '-';
  const directoryState = vr?.scim_managed
    ? vr.scim_active
      ? t('credentials.scim_active')
      : t('credentials.scim_suspended')
    : t('credentials.direct_local');

  const bucketsScope = vr?.spaces?.buckets
    ? t('credentials.scope_count', {
        count: vr.spaces.buckets.count,
        state: vr.spaces.buckets.accessible ? t('credentials.accessible') : t('credentials.none'),
      })
    : '-';
  const filesScope = vr?.spaces?.files
    ? t('credentials.scope_count', {
        count: vr.spaces.files.count,
        state: vr.spaces.files.accessible ? t('credentials.accessible') : t('credentials.none'),
      })
    : '-';
  const registryScope = vr?.spaces?.registry
    ? vr.spaces.registry.accessible
      ? vr.spaces.registry.can_push
        ? t('credentials.pull_push')
        : t('credentials.pull_only')
      : t('credentials.none')
    : '-';

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <UserCheck className="h-4 w-4 text-ink3" />
            <span>{t('credentials.principal_identity')}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="py-2">
          <KeyValueRow
            label={t('credentials.principal_id')}
            value={session.principal || '-'}
            mono
            valueClassName="font-semibold"
            className="items-center py-3"
          />
          {vr?.display_name && (
            <KeyValueRow
              label={t('credentials.display_name')}
              value={vr.display_name}
              className="items-center py-3"
            />
          )}
          {vr?.email && (
            <KeyValueRow
              label={t('credentials.email')}
              value={vr.email}
              mono
              className="items-center py-3"
            />
          )}
          <KeyValueRow
            label={t('credentials.provider')}
            value={vr?.provider || session.provider || 'local'}
            mono
            valueClassName="uppercase"
            className="items-center py-3"
          />
          <KeyValueRow
            label={t('credentials.directory')}
            value={directoryState}
            className="items-center py-3"
          />
          <KeyValueRow
            label={t('credentials.session_expires')}
            value={utcTimestamp(session.expires_at * 1000)}
            mono
            className="items-center py-3"
          />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Shield className="h-4 w-4 text-ink3" />
            <span>{t('credentials.rbac_scopes')}</span>
          </CardTitle>
        </CardHeader>
        <CardContent className="py-2">
          <KeyValueRow
            label={t('credentials.access_level')}
            value={vr?.access_level || (session.is_admin ? 'full_admin' : 'user')}
            mono
            valueClassName="font-semibold"
            className="items-center py-3"
          />
          <KeyValueRow label={t('credentials.roles')} value={roles} mono className="items-center py-3" />
          <KeyValueRow label={t('credentials.groups')} value={groups} mono className="items-center py-3" />
          <KeyValueRow
            label={t('credentials.buckets_scope')}
            value={bucketsScope}
            mono
            className="items-center py-3"
          />
          <KeyValueRow
            label={t('credentials.shares_scope')}
            value={filesScope}
            mono
            className="items-center py-3"
          />
          <KeyValueRow
            label={t('credentials.registry_scope')}
            value={registryScope}
            mono
            className="items-center py-3"
          />
        </CardContent>
      </Card>
    </div>
  );
}
