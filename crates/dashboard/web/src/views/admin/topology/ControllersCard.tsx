import { StatusLabel } from '@/components/shared/StatusLabel';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ControllerPeerStatus } from '@/lib/types';

/** Durable orders a controller is behind the one reachable leader, or null when they cannot be compared. */
function ordersBehind(peer: ControllerPeerStatus, controllers: ControllerPeerStatus[]): number | null {
  const [leader, ...others] = controllers.filter((c) => c.is_leader && c.reachable);
  if (!leader || others.length > 0 || !peer.reachable) return null;
  if (![leader, peer].every((c) => Number.isSafeInteger(c.durable_order))) return null;
  const behind = leader.durable_order - peer.durable_order;
  return behind >= 0 ? behind : null;
}

/** The controllers that keep the cluster's own state, and whether enough of them answer. */
export function ControllersCard({
  controllers,
  quorumSize,
}: {
  controllers: ControllerPeerStatus[];
  quorumSize: number;
}) {
  const reachable = controllers.filter((peer) => peer.reachable).length;
  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <CardTitle>{t('opsView.controllers')}</CardTitle>
        {controllers.length > 0 && (
          <span className={reachable < quorumSize ? 'font-semibold text-bad' : 'text-ink3'}>
            {t('opsView.controllers_reachable', {
              reachable,
              total: controllers.length,
              quorum: quorumSize,
            })}
          </span>
        )}
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('opsView.controller')}</TableHead>
            <TableHead>{t('topology.col_state')}</TableHead>
            <TableHead>{t('common.role')}</TableHead>
            <TableHead>{t('opsView.orders_behind')}</TableHead>
            <TableHead>{t('opsView.address')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {controllers.length === 0 ? (
            <TableEmptyRow colSpan={5} message={t('empty.controller_peers')} />
          ) : (
            controllers.map((peer) => {
              const behind = ordersBehind(peer, controllers);
              return (
                <TableRow key={peer.replica_id}>
                  <TableCell className="font-code font-semibold">{peer.node_id}</TableCell>
                  <TableCell>
                    <StatusLabel state={peer.reachable ? 'ready' : 'unreachable'} />
                  </TableCell>
                  <TableCell>{t(peer.is_leader ? 'topology.col_leader' : 'opsView.follower')}</TableCell>
                  <TableCell className="tabular-nums">
                    {behind === null ? t('opsView.unknown') : number(behind)}
                  </TableCell>
                  <TableCell className="font-code">{peer.addr}</TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>
    </Card>
  );
}
