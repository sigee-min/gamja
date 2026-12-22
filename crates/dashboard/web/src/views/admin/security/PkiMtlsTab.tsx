import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number, utcTimestamp } from '@/lib/format';
import type { ClusterSnapshot } from '@/lib/types';

export function PkiMtlsTab({ snapshot }: { snapshot: ClusterSnapshot }) {
  const [peerPage, setPeerPage] = React.useState(1);
  const [peerPageSize, setPeerPageSize] = React.useState(5);
  const [spiffePage, setSpiffePage] = React.useState(1);
  const [spiffePageSize, setSpiffePageSize] = React.useState(10);

  const pagedPeers = paginateSlice(snapshot.controllers, peerPage, peerPageSize);
  const pagedSpiffe = paginateSlice(snapshot.agents, spiffePage, spiffePageSize);

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card>
          <CardContent className="p-4">
            <div className="text-sm text-ink3">{t('pki.ca_pin')}</div>
            <div className="mt-1 truncate font-code text-sm font-semibold text-ink">
              {snapshot.ca_sha256_pin || '-'}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-sm text-ink3">{t('pki.issued_certs')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {number(snapshot.issued_certs_count)}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="p-4">
            <div className="text-sm text-ink3">{t('topology.active_join_tokens')}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-ink">
              {number(snapshot.active_join_tokens)}
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{t('pki.peers_title')}</CardTitle>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('pki.col_node_id')}</TableHead>
                <TableHead>{t('pki.col_endpoint')}</TableHead>
                <TableHead>{t('common.role')}</TableHead>
                <TableHead>{t('pki.col_durable_order')}</TableHead>
                <TableHead>{t('common.status')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedPeers.rows.length === 0 ? (
                <TableEmptyRow colSpan={5} message={t('empty.controller_peers')} />
              ) : (
                pagedPeers.rows.map((peer) => (
                  <TableRow key={peer.node_id}>
                    <TableCell className="font-code font-medium">{peer.node_id}</TableCell>
                    <TableCell className="font-code text-sm">{peer.addr}</TableCell>
                    <TableCell className="text-sm">
                      {peer.is_leader ? t('pki.leader') : t('pki.follower')}
                    </TableCell>
                    <TableCell className="tabular-nums">
                      {number(peer.durable_order)}
                    </TableCell>
                    <TableCell>
                      <StatusLabel state={peer.reachable ? 'ready' : 'unreachable'} />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={snapshot.controllers.length}
            page={pagedPeers.window.page}
            pageSize={peerPageSize}
            onPageChange={setPeerPage}
            onPageSizeChange={setPeerPageSize}
            ariaLabel={t('pki.peers_pagination')}
          />
        </div>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t('pki.spiffe_title')}</CardTitle>
        </CardHeader>
        <div className="overflow-hidden">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>{t('topology.col_node')}</TableHead>
                <TableHead>{t('pki.col_spiffe_identity')}</TableHead>
                <TableHead>{t('common.role')}</TableHead>
                <TableHead>{t('pki.col_last_heartbeat')}</TableHead>
                <TableHead>{t('topology.col_state')}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedSpiffe.rows.length === 0 ? (
                <TableEmptyRow colSpan={5} message={t('empty.node_identities')} />
              ) : (
                pagedSpiffe.rows.map((agent) => (
                  <TableRow key={agent.node_id}>
                    <TableCell className="font-code font-medium">{agent.node_id}</TableCell>
                    <TableCell className="font-code text-sm">
                      spiffe://gamja.cluster/{agent.role || 'agent'}/{agent.node_id}
                    </TableCell>
                    <TableCell className="font-code text-sm">{agent.role}</TableCell>
                    <TableCell className="tabular-nums text-sm">
                      {utcTimestamp(agent.last_heartbeat_ms)}
                    </TableCell>
                    <TableCell>
                      <StatusLabel state={agent.node_state} />
                    </TableCell>
                  </TableRow>
                ))
              )}
            </TableBody>
          </Table>
          <PaginationBar
            total={snapshot.agents.length}
            page={pagedSpiffe.window.page}
            pageSize={spiffePageSize}
            onPageChange={setSpiffePage}
            onPageSizeChange={setSpiffePageSize}
            ariaLabel={t('pki.spiffe_pagination')}
          />
        </div>
      </Card>
    </div>
  );
}
