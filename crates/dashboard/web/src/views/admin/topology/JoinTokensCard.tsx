import { t } from '@/lib/i18n';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { CircleX } from 'lucide-react';
import * as React from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { Button } from '@/components/ui/button';
import { Card, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { number, utcTimestamp } from '@/lib/format';
import type { ConsoleAdminOp, JoinTokenSummary } from '@/lib/types';

export interface JoinTokensCardProps {
  tokens: JoinTokenSummary[];
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

export function JoinTokensCard({ tokens, onTriggerAdminOp }: JoinTokensCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const paged = paginateSlice(tokens, page, pageSize);

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t('topology.active_join_tokens')}</CardTitle>
      </CardHeader>
      <div className="overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('topology.token_id')}</TableHead>
              <TableHead>{t('common.role')}</TableHead>
              <TableHead>{t('topology.uses')}</TableHead>
              <TableHead>{t('topology.expires')}</TableHead>
              <TableHead>{t('common.status')}</TableHead>
              <TableHead className="text-right">{t('common.action')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={6} message={t('empty.join_tokens')} />
            ) : (
              paged.rows.map((tok) => (
                <TableRow key={tok.token_id}>
                  <TableCell className="font-code">{tok.token_id}</TableCell>
                  <TableCell className="font-code">{tok.role}</TableCell>
                  <TableCell className="tabular-nums">
                    {number(tok.used_count)} / {number(tok.max_uses)}
                  </TableCell>
                  <TableCell className="tabular-nums text-sm">
                    {utcTimestamp(tok.expires_at_ms)}
                  </TableCell>
                  <TableCell>
                    <StatusLabel state={tok.revoked ? 'disabled' : 'active'} />
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={tok.revoked}
                      onClick={() =>
                        onTriggerAdminOp({
                          action: 'join_token_revoke',
                          token_id: tok.token_id,
                        })
                      }
                     icon={CircleX}>
                      {t('common.revoke')}
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
        <PaginationBar
          total={tokens.length}
          page={paged.window.page}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={setPageSize}
          ariaLabel={t('topology.join_tokens_pagination')}
        />
      </div>
    </Card>
  );
}
