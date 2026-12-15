import * as React from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { useLatestRequest } from '@/hooks/useLatestRequest';
import { jsonPost } from '@/lib/api/client';
import type { Locale } from '@/lib/types';
import type { DataSourceContainer, DataSourceCollection, DataSourcePageResult, DataSourceValue } from '@/lib/types/rdb';

type Cell = Extract<DataSourceValue, { type: 'bytes' | 'string' }>;
type Detail = [
  { value: string }, { value: string }, { value: Cell[] }, { value?: string }, { value: boolean }
];

function display(cell: Cell) {
  return cell.type === 'bytes'
    ? '0x' + cell.value.map(b => b.toString(16).padStart(2, '0')).join('')
    : cell.value || '""';
}

export default function UserKvView({ csrfToken, locale }: { csrfToken: string; locale: Locale }) {
  const ko = locale === 'ko';
  const [clusters, setClusters] = React.useState<DataSourceContainer[]>([]);
  const [databases, setDatabases] = React.useState<DataSourceCollection[]>([]);
  const [cluster, setCluster] = React.useState('');
  const [db, setDb] = React.useState('0');
  const [pattern, setPattern] = React.useState('*');
  const [page, setPage] = React.useState<DataSourcePageResult>();
  const [selected, setSelected] = React.useState<Cell>();
  const [detail, setDetail] = React.useState<Detail | null>();
  const [error, setError] = React.useState('');
  const [busy, setBusy] = React.useState(true);
  const guard = useLatestRequest();
  const load = React.useCallback(<T,>(path: string, body: unknown, done: (result: T) => void) => {
    setBusy(true);
    setError('');
    void guard.run(
      () => jsonPost<T>('/console/api/user/kv/' + path, body, csrfToken, { timeoutMs: 16000 }),
      done, err => setError(String(err)), () => setBusy(false),
    );
  }, [csrfToken, guard]);

  React.useEffect(() => {
    load<{ containers: DataSourceContainer[] }>('containers', {}, res => setClusters(res.containers));
  }, [load]);

  function reset() {
    setPage(undefined);
    setSelected(undefined);
    setDetail(undefined);
    setError('');
  }
  function choose(id: string) {
    reset();
    setCluster(id);
    setDatabases([]);
    setDb('0');
    load<{ collections: DataSourceCollection[] }>('collections', { cluster: id }, res => setDatabases(res.collections));
  }
  function scan(cursor?: string) {
    reset();
    load<DataSourcePageResult>('page', { cluster, db: Number(db), pattern, limit: 100, cursor }, setPage);
  }
  function open(key: Cell, cursor?: string) {
    setSelected(key);
    setDetail(undefined);
    load<{ item: Detail | null }>('item', { cluster, db: Number(db), key, cursor }, res => setDetail(res.item));
  }

  const paired = detail && ['hash', 'zset'].includes(detail[0].value);
  return (
    <section aria-busy={busy} className="space-y-4 text-sm">
      <form className="flex flex-wrap items-center gap-2" onSubmit={event => { event.preventDefault(); if (!busy && databases.length) scan(); }}>
        <Select value={cluster} onValueChange={choose} disabled={busy || !clusters.length}>
          <SelectTrigger aria-label={ko ? '클러스터' : 'Cluster'} className="w-52">
            <SelectValue placeholder={ko ? '클러스터 선택' : 'Choose cluster'} />
          </SelectTrigger>
          <SelectContent>{clusters.map(c => <SelectItem key={c.id} value={c.id}>{c.name}</SelectItem>)}</SelectContent>
        </Select>
        <Select value={db} onValueChange={id => { reset(); setDb(id); }} disabled={busy || !databases.length}>
          <SelectTrigger aria-label="DB" className="w-28"><SelectValue /></SelectTrigger>
          <SelectContent>{databases.map(d => <SelectItem key={d.id} value={d.id}>{d.name}</SelectItem>)}</SelectContent>
        </Select>
        <Input aria-label="MATCH" className="min-w-40 flex-1 font-mono" value={pattern} disabled={busy}
          onChange={e => { reset(); setPattern(e.target.value); }} />
        <Button variant="primary" type="submit" loading={busy} disabled={!databases.length}>{ko ? '키 검색' : 'Scan keys'}</Button>
      </form>
      {error && <p role="alert" className="text-danger">{error}</p>}
      {!busy && !error && !clusters.length && <p>{ko ? '접근 가능한 클러스터가 없습니다.' : 'No accessible clusters.'}</p>}
      {page && <div className="grid gap-4 md:grid-cols-[minmax(12rem,1fr)_2fr]">
        <div className="space-y-2 rounded-lg border border-line bg-surface p-3">
          {!page.rows.length && <p className="text-muted">{ko ? '이 페이지에 일치하는 키가 없습니다.' : 'No matches on this page.'}</p>}
          {page.rows.map(([key], i) => (
            <Button key={i} disabled={busy} variant={key === selected ? 'secondary' : 'ghost'}
              className="w-full justify-start font-mono" onClick={() => open(key as Cell)}>
              <span className="truncate whitespace-pre">{display(key as Cell)}</span>
            </Button>
          ))}
          {page.next_cursor && <Button disabled={busy} onClick={() => scan(page.next_cursor)}>{ko ? '다음 키' : 'Next keys'}</Button>}
        </div>
        {selected && <article className="min-w-0 space-y-3 rounded-lg border border-line bg-surface p-4">
          <h2 className="break-all font-mono font-semibold">{display(selected)}</h2>
          {detail === null && <p>{ko ? '키가 없습니다.' : 'Key no longer exists.'}</p>}
          {detail && <>
            <p>{detail[0].value} · TTL {detail[1].value === '-1' ? (ko ? '만료 없음' : 'No expiry') : detail[1].value + ' ms'}</p>
            {paired && (
              <div className="grid grid-cols-2 gap-2 text-xs font-semibold text-muted">
                {detail[0].value === 'hash'
                  ? <><span>{ko ? '필드' : 'Field'}</span><span>{ko ? '값' : 'Value'}</span></>
                  : <><span>{ko ? '멤버' : 'Member'}</span><span>{ko ? '점수' : 'Score'}</span></>}
              </div>
            )}
            {detail[4].value && <p role="status">{ko ? '값이 256 KiB로 잘렸습니다.' : 'Values truncated at 256 KiB.'}</p>}
            <div className={paired ? 'grid grid-cols-2 gap-2' : 'space-y-2'}>
              {detail[2].value.map((cell, i) => <pre key={i} className="max-h-80 overflow-auto rounded-md bg-soft p-2 text-xs">{display(cell)}</pre>)}
            </div>
            {detail[3].value && <Button disabled={busy} onClick={() => open(selected, detail[3].value)}>{ko ? '다음 값' : 'Next values'}</Button>}
          </>}
        </article>}
      </div>}
    </section>
  );
}
