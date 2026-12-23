import { useState } from 'react';
import { StatusLabel } from '@/components/admin/StatusLabel';
import { Name } from '@/components/shared/Name';
import { EmptyState, ErrorState } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { CommandBlock } from '@/components/user/CommandBlock';
import { Facts } from '@/components/user/Facts';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { toError } from '@/lib/api/client';
import { replayDenial, type Denial, type Replay, type Trace, type Source } from '@/lib/api/denials';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';

function visible(source: Source) {
  return source.hidden ? [] : (source.statements ?? []);
}
/** Words for the names of the server; a name this console does not know is shown as it is. */
const label = (source: Source) =>
  t(`userView.policy_${source.source}`, source.source.replaceAll('_', ' '));
export const reasonWord = (reason: string) => t(`userView.reason_${reason}`, reason.replaceAll('_', ' '));
const resultWord = (result: string) => t(`userView.result_${result}`, result.replaceAll('_', ' '));

function explain(record: Denial) {
  const { trace, action, resource, deny_reason } = record;
  const decision = trace.decision;
  const reason =
    decision === 'allow'
      ? 'allow'
      : typeof decision.deny === 'string'
        ? decision.deny
        : decision.deny.kind;
  for (const source of trace.sources) {
    const deny = visible(source).find(
      (s) => s.effect === 'Deny' && ['denied', 'matched', 'blocked'].includes(s.outcome),
    );
    if (deny)
      return {
        summary: t(deny.sid ? 'userView.explicit_deny_sid' : 'userView.explicit_deny_in', {
          source: label(source),
          policy: source.policy_arn,
          sid: deny.sid ?? '',
        }),
      };
  }
  if (reason === 'authoring_boundary' || trace.deciding_stage === 'authoring_boundary') {
    // The explicit-deny pass can visit unrelated SCPs before the authoring check.
    const scps = trace.sources.filter((source) => source.source === 'scp');
    const evaluated = scps.filter((source) => visible(source).some((st) => st.effect === 'Allow'));
    const [candidate] = evaluated;
    if (
      !record.truncated &&
      !trace.truncated &&
      !scps.some((source) => source.hidden) &&
      evaluated.length === 1 &&
      candidate?.policy_arn &&
      visible(candidate).every((st) => st.effect !== 'Allow' || st.outcome === 'not_matched')
    )
      return { summary: t('userView.blocked_by', { source: 'SCP', policy: candidate.policy_arn }) };
    return { summary: t('userView.blocked_authoring') };
  }
  const boundary = trace.sources.find(
    (s) =>
      ['permission_boundary', 'session_policy', 'scp'].includes(s.source) &&
      (s.source === reason ||
        s.source === trace.deciding_stage ||
        visible(s).some((st) => st.outcome === 'blocked')),
  );
  if (boundary)
    return {
      summary: t('userView.blocked_by', { source: label(boundary), policy: boundary.policy_arn }),
    };
  if (
    reason !== 'implicit_deny' ||
    deny_reason !== reason ||
    trace.deciding_stage !== 'final_decision'
  ) {
    return {
      summary:
        deny_reason === 'explicit_deny'
          ? reasonWord(deny_reason)
          : t('userView.denied_at', {
              stage: trace.deciding_stage.replaceAll('_', ' '),
              reason: reasonWord(deny_reason),
            }),
    };
  }
  const summary = t('userView.no_allow', { action, resource });
  // Literal object names may contain glob characters or policy variables.
  // Never turn such a request, or incomplete evidence, into a broader grant.
  if (
    record.truncated ||
    trace.truncated ||
    !action ||
    !resource ||
    /[*?]|\$\{/.test(action + resource) ||
    trace.sources.some(
      (s) =>
        (!['identity', 'resource'].includes(s.source) &&
          (!visible(s).length ||
            visible(s).some((st) => st.effect !== 'Deny' || st.outcome !== 'not_matched'))) ||
        visible(s).some((st) => ['blocked', 'denied'].includes(st.outcome)),
    )
  )
    return { summary };
  return {
    summary,
    suggestion: JSON.stringify({ Effect: 'Allow', Action: action, Resource: resource }, null, 2),
  };
}

function Statements({ trace }: { trace: Trace }) {
  if (!trace.sources.length) return <EmptyState title={t('userView.no_policies')} />;
  return (
    <div className="overflow-hidden rounded-lg border border-line bg-card">
      <Table aria-label={t('userView.checked_policies')}>
        <TableHeader>
          <TableRow>
            {['policy', 'statement', 'result', 'conditions'].map((h) => (
              <TableHead key={h}>{t(`userView.${h}`)}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {trace.sources.map((source, i) => {
            const statements = visible(source);
            const name = (
              <TableCell>
                <span className="block font-semibold">{label(source)}</span>
                {source.policy_arn && <Name>{source.policy_arn}</Name>}
              </TableCell>
            );
            if (!statements.length)
              return (
                <TableRow key={i}>
                  {name}
                  <TableCell colSpan={3} className="text-ink2">
                    {source.hidden ? t('userView.hidden_policy') : t('userView.no_statements')}
                  </TableCell>
                </TableRow>
              );
            return statements.map((s, j) => (
              <TableRow key={i + '-' + j}>
                {name}
                <TableCell className="wrap-anywhere">
                  {s.effect} {s.sid}
                </TableCell>
                <TableCell>
                  <StatusLabel
                    state={['denied', 'blocked'].includes(s.outcome) ? 'failed' : 'info'}
                    label={resultWord(s.outcome)}
                  />
                  {!s.action_match && <div>{t('userView.action_mismatch')}</div>}
                  {!s.resource_match && <div>{t('userView.resource_mismatch')}</div>}
                  {s.principal_match === false && <div>{t('userView.principal_mismatch')}</div>}
                </TableCell>
                <TableCell className="space-y-1 wrap-anywhere">
                  {s.conditions?.length
                    ? s.conditions.map((c, k) => {
                        const actual =
                          c.actual === undefined
                            ? t('userView.value_missing')
                            : c.actual === 'redacted'
                              ? t('userView.value_redacted')
                              : 'value' in c.actual
                                ? c.actual.value
                                : c.actual.same_account;
                        return (
                          <div
                            key={k}
                            className={c.result !== 'matched' ? 'rounded-md bg-bad-soft px-2 py-1 text-bad' : ''}
                          >
                            {c.key} {c.operator} ({resultWord(c.result)})
                            <div>{t('userView.expected', { value: c.expected.join(', ') })}</div>
                            <div>{t('userView.actual', { value: actual })}</div>
                          </div>
                        );
                      })
                    : '-'}
                </TableCell>
              </TableRow>
            ));
          })}
        </TableBody>
      </Table>
    </div>
  );
}

function Simulate({ id, csrf }: { id: string; csrf: string }) {
  const latest = useLatestRequest();
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Replay>();
  const [error, setError] = useState<Error | null>(null);
  function run() {
    setBusy(true);
    setResult(undefined);
    setError(null);
    void latest.run(
      () => replayDenial(id, csrf),
      setResult,
      (e) => setError(toError(e)),
      () => setBusy(false),
    );
  }
  return (
    <section className="space-y-3">
      <h3 className="text-base font-semibold">{t('userView.simulate_title')}</h3>
      <p className="text-ink2">{t('userView.simulate_hint')}</p>
      <Button variant="primary" loading={busy} onClick={run}>
        {t('userView.simulate')}
      </Button>
      {error && <ErrorState subject={t('userView.simulate_result')} error={error} />}
      {result && (
        <div aria-live="polite" className="space-y-3">
          <StatusLabel
            state={result.decision === 'allow' ? 'ok' : 'failed'}
            label={result.decision === 'allow' ? t('userView.allow') : t('userView.deny')}
          />
          {result.unreproduced.length > 0 && (
            <p role="alert" className="rounded-md bg-warn-soft px-3 py-2 text-warn">
              {t('userView.may_differ', { inputs: result.unreproduced.join(', ') })}
            </p>
          )}
          <Statements trace={result.trace} />
        </div>
      )}
    </section>
  );
}

export function DenialDetail({
  record,
  csrf,
}: {
  record: Denial & { is_owner?: boolean };
  csrf: string;
}) {
  const { summary, suggestion } = explain(record);
  return (
    <article className="space-y-6">
      <header className="space-y-4">
        <h2 className="text-base font-semibold wrap-anywhere">{summary}</h2>
        <Facts
          items={[
            [t('common.action'), record.action, true],
            [t('credentials.col_resource'), record.resource, true],
            [t('userView.who'), record.principal_arn, true],
            [t('userView.time'), utcTimestamp(record.at_ms)],
          ]}
        />
      </header>
      {suggestion ? (
        <section className="space-y-3">
          <h3 className="text-base font-semibold">{t('userView.fix_title')}</h3>
          <CommandBlock
            label={t('userView.fix_hint')}
            text={suggestion}
            copyLabel={t('userView.copy_json')}
          />
        </section>
      ) : (
        <p className="text-ink2">{t('userView.ask_admin')}</p>
      )}
      {record.is_owner === true && <Simulate id={record.request_id} csrf={csrf} />}
      <section className="space-y-3">
        <h3 className="text-base font-semibold">{t('userView.checked_policies')}</h3>
        {(record.truncated || record.trace.truncated) && (
          <p className="rounded-md bg-warn-soft px-3 py-2 text-warn">{t('userView.trace_truncated')}</p>
        )}
        <Statements trace={record.trace} />
      </section>
    </article>
  );
}
