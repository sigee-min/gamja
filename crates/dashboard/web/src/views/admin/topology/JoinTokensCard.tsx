import * as React from 'react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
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
import { t } from '@/lib/i18n';
import type { ConsoleAdminOp, JoinTokenSummary } from '@/lib/types';

export interface JoinTokensCardProps {
  tokens: JoinTokenSummary[];
  capturedAtMs: number;
  onTriggerAdminOp: (op: ConsoleAdminOp) => void;
}

/** Why a token no longer admits a node, or `ready` while it still does. */
function tokenState(token: JoinTokenSummary, atMs: number): 'ready' | 'used' | 'expired' | 'revoked' {
  if (token.revoked) return 'revoked';
  if (token.expires_at_ms && token.expires_at_ms <= atMs) return 'expired';
  return token.used_count >= token.max_uses ? 'used' : 'ready';
}

export function JoinTokensCard({ tokens, capturedAtMs, onTriggerAdminOp }: JoinTokensCardProps) {
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(5);
  const usable = (token: JoinTokenSummary) => tokenState(token, capturedAtMs) === 'ready';
  const paged = paginateSlice(
    [...tokens].sort((a, b) => Number(usable(b)) - Number(usable(a))),
    page,
    pageSize,
  );

  return (
    <Card className="overflow-hidden">
      <CardHeader>
        <div>
          <CardTitle>{t('opsView.tokens.title')}</CardTitle>
          <p className="text-ink3">{t('opsView.tokens.hint')}</p>
        </div>
        <Button
          variant="primary"
          onClick={() =>
            onTriggerAdminOp({
              action: 'join_token_issue',
              role: 'agent',
              ttl_secs: 3600,
              max_uses: 1,
            })
          }
        >
          {t('opsView.tokens.issue')}
        </Button>
      </CardHeader>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{t('topology.token_id')}</TableHead>
            <TableHead>{t('topology.col_state')}</TableHead>
            <TableHead>{t('topology.uses')}</TableHead>
            <TableHead>{t('topology.expires')}</TableHead>
            <TableHead>{t('common.role')}</TableHead>
            <TableHead className="text-right">{t('common.action')}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {paged.rows.length === 0 ? (
            <TableEmptyRow colSpan={6} message={t('empty.join_tokens')} />
          ) : (
            paged.rows.map((token) => {
              const state = tokenState(token, capturedAtMs);
              return (
                <TableRow key={token.token_id}>
                  <TableCell className="font-code text-xs">{token.token_id}</TableCell>
                  <TableCell>
                    <StatusLabel
                      state={state === 'ready' ? 'ready' : 'disabled'}
                      label={t(`opsView.tokens.${state}`)}
                    />
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {number(token.used_count)} / {number(token.max_uses)}
                  </TableCell>
                  <TableCell className="whitespace-normal! tabular-nums">
                    {/* The token is shown whole first, so the time may move below the date. */}
                    {utcTimestamp(token.expires_at_ms)
                      .split(/ (.+)/, 2)
                      .map((part) => (
                        <React.Fragment key={part}>
                          <span className="whitespace-nowrap">{part}</span>{' '}
                        </React.Fragment>
                      ))}
                  </TableCell>
                  <TableCell className="font-code">{token.role}</TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      disabled={token.revoked}
                      aria-label={t('opsView.tokens.revoke', { token: token.token_id })}
                      onClick={() =>
                        onTriggerAdminOp({ action: 'join_token_revoke', token_id: token.token_id })
                      }
                    >
                      {t('common.revoke')}
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })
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
    </Card>
  );
}
