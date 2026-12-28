import * as React from 'react';
import {
  CopyButton,
  CopyHash,
  leftText,
} from '@/components/admin/shield/PlainValues';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { Name } from '@/components/shared/Name';
import { PaginationBar, paginateSlice } from '@/components/shared/PaginationBar';
import { TableEmptyRow } from '@/components/shared/TableEmptyRow';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { ClusterSnapshot } from '@/lib/types';

/** The controller lists certificates only for the `cli_admin` role; see certificate-revocation.md. */
const LIST_COMMAND =
  'gamja cert list --active --controller https://<controller>:7443 --pki-dir <cli-admin-pki>';

export function PkiMtlsTab({ snapshot }: { snapshot: ClusterSnapshot }) {
  const { copied, copy } = useCopyToClipboard();
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSize] = React.useState(10);
  const now = Date.now();
  // A token that is used up, revoked or over cannot let anyone in any more.
  const tokens = snapshot.join_tokens
    .filter(
      (token) =>
        !token.revoked &&
        token.used_count < token.max_uses &&
        (!token.expires_at_ms || token.expires_at_ms > now),
    )
    .sort((a, b) => (a.expires_at_ms ?? Infinity) - (b.expires_at_ms ?? Infinity));
  const paged = paginateSlice(tokens, page, pageSize);

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>{t('deliverySecurity.certs_title')}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="max-w-2xl text-pretty">{t('deliverySecurity.certs_unknown')}</p>
          <div className="flex items-center gap-2 rounded-lg bg-sunk py-2 pr-2 pl-3">
            <code className="min-w-0 flex-1 font-code">
              {LIST_COMMAND.split(' ').map((word) => (
                <React.Fragment key={word}>
                  <span className="inline-block">{word}</span>{' '}
                </React.Fragment>
              ))}
            </code>
            <CopyButton
              copied={copied}
              name={t('deliverySecurity.command')}
              onCopy={() => void copy(LIST_COMMAND)}
            />
          </div>
          <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-[auto_1fr]">
            <dt className="text-ink3">{t('deliverySecurity.certs_issued')}</dt>
            <dd className="tabular-nums">{number(snapshot.issued_certs_count)}</dd>
            <dt className="text-ink3 sm:self-center">{t('deliverySecurity.ca_pin')}</dt>
            <dd>
              {snapshot.ca_sha256_pin ? (
                <CopyHash
                  value={snapshot.ca_sha256_pin}
                  name={t('deliverySecurity.ca_pin')}
                />
              ) : (
                t('deliverySecurity.not_reported')
              )}
            </dd>
          </dl>
          <a className="inline-block py-1 text-accent underline phone:py-3" href="#/admin/security/audit?q=cert_">
            {t('deliverySecurity.certs_audit')}
          </a>
        </CardContent>
      </Card>

      <Card className="overflow-hidden">
        <CardHeader>
          <div>
            <CardTitle>
              {t(`deliverySecurity.${tokens.length ? 'tokens_title' : 'tokens_none_title'}`, {
                n: number(tokens.length),
              })}
            </CardTitle>
            <p className="max-w-2xl text-pretty text-sm text-ink2">{t('deliverySecurity.tokens_desc')}</p>
          </div>
        </CardHeader>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>{t('deliverySecurity.ends')}</TableHead>
              <TableHead>{t('deliverySecurity.token_lets_in')}</TableHead>
              <TableHead>{t('deliverySecurity.token_uses')}</TableHead>
              <TableHead>{t('topology.token_id')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {paged.rows.length === 0 ? (
              <TableEmptyRow colSpan={4} message={t('deliverySecurity.tokens_none')} />
            ) : (
              paged.rows.map((token) => (
                <TableRow key={token.token_id}>
                  <TableCell className="tabular-nums">
                    {token.expires_at_ms ? (
                      <>
                        <div className="font-medium">{leftText(token.expires_at_ms, now)}</div>
                        <div className="text-xs text-ink3">{utcTimestamp(token.expires_at_ms)}</div>
                      </>
                    ) : (
                      t('deliverySecurity.not_reported')
                    )}
                  </TableCell>
                  <TableCell className="*:wrap-anywhere">
                    {token.role === 'cli_admin' ? (
                      <StatusLabel
                        state="warning"
                        label={t('deliverySecurity.token_admin')}
                      />
                    ) : (
                      token.role
                    )}
                    {token.node_hint && (
                      <div className="font-code text-xs text-ink3">{token.node_hint}</div>
                    )}
                  </TableCell>
                  <TableCell className="tabular-nums">
                    {t('deliverySecurity.token_uses_value', {
                      used: number(token.used_count),
                      max: number(token.max_uses),
                    })}
                  </TableCell>
                  <TableCell><Name>{token.token_id}</Name></TableCell>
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
        {tokens.length > 0 && (
          <p className="border-t border-line px-4 py-3 text-sm">
            <a className="inline-block py-1 text-accent underline phone:py-3" href="#/admin/topology">
              {t('deliverySecurity.tokens_manage')}
            </a>
          </p>
        )}
      </Card>
    </div>
  );
}
