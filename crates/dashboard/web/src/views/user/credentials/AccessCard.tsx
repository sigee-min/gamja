import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Facts } from '@/components/user/Facts';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { Session, ViewerSpace } from '@/lib/types';
import { localTime } from '../localTime';

const spaceWord = (space?: ViewerSpace) =>
  !space ? '-' : space.accessible ? number(space.count) : t('userView.no_access');

/** Who is signed in and what that person may do. A temporary key never gets more than this. */
export function AccessCard({ session }: { session: Session }) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const vr = session.viewer_range;
  const rules = vr?.rules ?? [];
  const paged = paginateSlice(rules, page, pageSize);
  const level = vr?.access_level || (session.is_admin ? 'full_admin' : 'user');
  const registry = vr?.spaces?.registry;

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <CardTitle>{t('userView.your_access')}</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm">
        {vr?.scim_managed && !vr.scim_active && (
          <StatusLabel state="warning" label={t('userView.directory_suspended')} />
        )}
        <Facts
          items={[
            [t('userView.signed_in_as'), vr?.display_name || session.principal || '-'],
            [t('credentials.access_level'), t(`userView.level_${level}`, level.replaceAll('_', ' '))],
            [t('credentials.roles'), session.role || vr?.roles?.join(', ') || '-'],
            [t('credentials.groups'), vr?.groups?.join(', ') || '-'],
            [t('usage.buckets_logical'), spaceWord(vr?.spaces?.buckets)],
            [t('usage.shares_logical'), spaceWord(vr?.spaces?.files)],
            [
              t('usage.registry_logical'),
              !registry
                ? '-'
                : t(
                    !registry.accessible
                      ? 'userView.no_access'
                      : registry.can_push
                        ? 'userView.pull_push'
                        : 'userView.pull_only',
                  ),
            ],
            [t('userView.session_ends'), localTime(session.expires_at * 1000)],
            [t('credentials.principal_id'), session.principal || '-'],
            [t('credentials.email'), vr?.email || '-'],
            [t('userView.signed_in_with'), vr?.provider || session.provider || 'local'],
          ]}
        />
      </CardContent>
      {rules.length > 0 && (
        <>
          <Table aria-label={t('userView.access_rules')}>
            <TableHeader>
              <TableRow>
                {['resource', 'action', 'object', 'effect', 'source'].map((h) => (
                  <TableHead key={h}>{t(h === 'action' ? 'common.action' : `credentials.col_${h}`)}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {paged.rows.map((rule, idx) => (
                <TableRow key={`${rule.resource}-${rule.action}-${rule.object}-${idx}`}>
                  <TableCell className="font-code wrap-anywhere">{rule.resource}</TableCell>
                  <TableCell className="font-code wrap-anywhere">{rule.action}</TableCell>
                  <TableCell className="font-code wrap-anywhere">{rule.object}</TableCell>
                  <TableCell>{t(`userView.effect_${rule.effect.toLowerCase()}`, rule.effect)}</TableCell>
                  <TableCell className="wrap-anywhere">{rule.source || '-'}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <PaginationBar
            total={rules.length}
            page={paged.window.page}
            pageSize={pageSize}
            onPageChange={setPage}
            onPageSizeChange={setPageSize}
            ariaLabel={t('credentials.rules_pagination')}
          />
        </>
      )}
    </Card>
  );
}
