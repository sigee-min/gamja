import { useState } from 'react';
import { useToast } from '@/components/shared/notifications';
import { EmptyState, ErrorState } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { toError } from '@/lib/api/client';
import { replayDenial, type Denial, type Replay, type Trace, type Source } from '@/lib/api/denials';

function visible(source: Source) {
  return source.hidden ? [] : (source.statements ?? []);
}
function label(source: Source) {
  return source.source === 'scp' ? 'SCP' : source.source.replaceAll('_', ' ');
}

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
        summary: `Explicit deny in ${label(source)} policy ${source.policy_arn}${deny.sid ? `, statement Sid ${deny.sid}` : ''}`,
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
      return { summary: `Blocked by SCP ${candidate.policy_arn}` };
    return { summary: 'Blocked by an authoring boundary' };
  }
  const boundary = trace.sources.find(
    (s) =>
      ['permission_boundary', 'session_policy', 'scp'].includes(s.source) &&
      (s.source === reason ||
        s.source === trace.deciding_stage ||
        visible(s).some((st) => st.outcome === 'blocked')),
  );
  if (boundary) return { summary: `Blocked by ${label(boundary)} ${boundary.policy_arn}` };
  if (
    reason !== 'implicit_deny' ||
    deny_reason !== reason ||
    trace.deciding_stage !== 'final_decision'
  ) {
    return {
      summary:
        deny_reason === 'explicit_deny'
          ? 'Explicit deny'
          : `Denied at ${trace.deciding_stage.replaceAll('_', ' ')} (${deny_reason})`,
    };
  }
  const summary = `No statement allows ${action} on ${resource}`;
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
  if (!trace.sources.length) return <EmptyState title="No policy sources recorded" />;
  return (
    <div className="overflow-auto">
      <Table>
        <TableHeader>
          <TableRow>
            {['Source', 'Statement', 'Result', 'Conditions'].map((title) => (
              <TableHead key={title}>{title}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {trace.sources.map((source, i) => {
            const statements = visible(source);
            const name = (
              <>
                <strong>{label(source)}</strong>
                <div className="break-all">{source.policy_arn}</div>
              </>
            );
            if (!statements.length)
              return (
                <TableRow key={i}>
                  <TableCell>{name}</TableCell>
                  <TableCell colSpan={3}>
                    {source.hidden ? 'Hidden policy' : 'No statements recorded'}
                  </TableCell>
                </TableRow>
              );
            return statements.map((s, j) => (
              <TableRow key={i + '-' + j}>
                <TableCell>{name}</TableCell>
                <TableCell>
                  {s.effect} {s.sid}
                </TableCell>
                <TableCell>
                  {s.outcome}
                  {!s.action_match && <div>Action mismatch</div>}
                  {!s.resource_match && <div>Resource mismatch</div>}
                  {s.principal_match === false && <div>Principal mismatch</div>}
                </TableCell>
                <TableCell>
                  {s.conditions?.map((c, k) => {
                    const actual =
                      c.actual === undefined
                        ? 'Missing'
                        : c.actual === 'redacted'
                          ? 'Redacted'
                          : 'value' in c.actual
                            ? c.actual.value
                            : c.actual.same_account;
                    return (
                      <div
                        key={k}
                        className={
                          c.result !== 'matched'
                            ? 'rounded bg-danger-bg p-1 text-danger-strong'
                            : ''
                        }
                      >
                        {c.key} {c.operator} ({c.result})
                        <div>Expected: {c.expected.join(', ')}</div>
                        <div>Actual: {actual}</div>
                      </div>
                    );
                  })}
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
    <div className="space-y-2">
      <Button loading={busy} disabled={busy} onClick={run}>
        Simulate again
      </Button>
      {error && <ErrorState subject="Simulation result" error={error} />}
      {result && (
        <section aria-live="polite">
          <strong>{result.decision === 'allow' ? 'Allow' : 'Deny'}</strong>
          {result.unreproduced.length > 0 && (
            <p role="alert">
              Result may differ. Unreproduced inputs: {result.unreproduced.join(', ')}
            </p>
          )}
          <Statements trace={result.trace} />
        </section>
      )}
    </div>
  );
}

export function DenialDetail({
  record,
  csrf,
}: {
  record: Denial & { is_owner?: boolean };
  csrf: string;
}) {
  const { toast } = useToast();
  const { copy, copied } = useCopyToClipboard({ onError: () => toast('Copy failed', 'error') });
  const { summary, suggestion } = explain(record);
  return (
    <article className="space-y-4 break-words">
      <header>
        <h2 className="text-base font-semibold">{summary}</h2>
        <p className="text-muted">
          {record.principal_arn} · {new Date(record.at_ms).toLocaleString()}
        </p>
        {record.deny_reason !== 'implicit_deny' && (
          <p>
            {record.action} · {record.resource}
          </p>
        )}
      </header>
      {(record.truncated || record.trace.truncated) && <p>Trace truncated</p>}
      <Statements trace={record.trace} />
      {suggestion && (
        <section className="space-y-2 rounded-lg bg-soft p-3">
          <h3 className="font-medium">Suggested statement</h3>
          <pre className="overflow-auto font-code text-xs">{suggestion}</pre>
          <Button variant="secondary" onClick={() => void copy(suggestion)}>
            {copied ? 'Copied' : 'Copy JSON'}
          </Button>
        </section>
      )}
      {record.is_owner === true && <Simulate id={record.request_id} csrf={csrf} />}
    </article>
  );
}
