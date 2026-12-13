import * as React from 'react';
import { Clock, GitBranch, Plus, X } from 'lucide-react';
import { FormField } from '@/components/shared/FormField';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { ResourceView, SkeletonLines } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { useResource } from '@/hooks/useResource';
import { ApiError, createUserBranch, listUserBranches } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { BranchScope, Locale } from '@/lib/types';

export interface BranchTimeTravelBarProps {
  csrfToken: string;
  locale: Locale;
  scope: BranchScope;
  selectedBranch: string;
  onSelectBranch: (branch: string) => void;
  asOfInput: string;
  onAsOfInputChange: (val: string) => void;
}

export type ParsedAsOfMs =
  { kind: 'absent' } | { kind: 'valid'; value: number } | { kind: 'invalid'; message: string };

const AS_OF_INVALID_MESSAGE = 'As-Of must be a positive integer epoch timestamp in milliseconds';

export function parseAsOfMs(raw: string): ParsedAsOfMs {
  const trimmed = raw.trim();
  if (!trimmed) return { kind: 'absent' };
  if (!/^\d+$/.test(trimmed)) {
    return { kind: 'invalid', message: AS_OF_INVALID_MESSAGE };
  }
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value <= 0) {
    return { kind: 'invalid', message: AS_OF_INVALID_MESSAGE };
  }
  return { kind: 'valid', value };
}

export function BranchTimeTravelBar({
  csrfToken,
  locale,
  scope,
  selectedBranch,
  onSelectBranch,
  asOfInput,
  onAsOfInputChange,
}: BranchTimeTravelBarProps) {
  const { toast } = useToast();
  const [createOpen, setCreateOpen] = React.useState(false);
  const [newBranchId, setNewBranchId] = React.useState('');
  const [parentBranch, setParentBranch] = React.useState('main');
  const [createAsOf, setCreateAsOf] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const branches = useResource(() => listUserBranches(scope), [], {
    key: JSON.stringify([scope.kind, scope.target]),
  });
  const [formScope, setFormScope] = React.useState(branches.scope);
  if (formScope !== branches.scope) {
    setFormScope(branches.scope);
    setCreateOpen(false);
    setNewBranchId('');
    setParentBranch('main');
    setCreateAsOf('');
    setBusy(false);
  }
  const subject = t('branches.title', undefined, locale);

  const parsedBarAsOf = parseAsOfMs(asOfInput);
  const barAsOfError = parsedBarAsOf.kind === 'invalid' ? parsedBarAsOf.message : null;
  const parsedCreateAsOf = parseAsOfMs(createAsOf);
  const createAsOfError = parsedCreateAsOf.kind === 'invalid' ? parsedCreateAsOf.message : null;

  async function handleCreateBranch(event: React.FormEvent) {
    event.preventDefault();
    const id = newBranchId.trim();
    if (!id || busy) return;
    const parsedAsOf = parseAsOfMs(createAsOf);
    if (parsedAsOf.kind === 'invalid') {
      toast(parsedAsOf.message, 'error');
      return;
    }
    setBusy(true);
    try {
      const created = await createUserBranch(
        {
          branch_id: id,
          ...(parentBranch && parentBranch !== 'main' ? { parent_branch: parentBranch } : {}),
          scope,
          ...(parsedAsOf.kind === 'valid'
            ? { as_of: { kind: 'timestamp_ms', value: parsedAsOf.value } }
            : {}),
        },
        csrfToken,
      );
      toast(t('branches.toast_created', { id: created.branch_id }, locale), 'success');
      if (branches.scope.isCurrent()) {
        setCreateOpen(false);
        setNewBranchId('');
        setCreateAsOf('');
      }
      await branches.scope.invalidate();
      if (branches.scope.isCurrent()) onSelectBranch(created.branch_id);
    } catch (err) {
      toastFailure(
        toast,
        err instanceof ApiError
          ? t('branches.toast_create_failed_status', { status: err.status }, locale)
          : t('branches.toast_create_failed', undefined, locale),
        err,
      );
    } finally {
      if (branches.scope.isCurrent()) setBusy(false);
    }
  }

  const branchOptions = React.useMemo(() => {
    const names = new Set<string>(['main']);
    for (const b of branches.data ?? []) {
      if (b.status === 'active') names.add(b.branch_id);
    }
    if (selectedBranch) names.add(selectedBranch);
    return Array.from(names);
  }, [branches.data, selectedBranch]);

  return (
    <>
      <div className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-canvas px-3 py-2">
        <div className="flex items-center gap-1.5 text-xs font-medium text-muted">
          <GitBranch className="h-3.5 w-3.5" />
          <span>{t('branches.branch', undefined, locale)}</span>
        </div>
        <Select value={selectedBranch || 'main'} onValueChange={onSelectBranch}>
          <SelectTrigger
            size="sm"
            className="w-[170px] bg-white font-code text-xs"
            aria-label={t('branches.select', undefined, locale)}
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {branchOptions.map((name) => (
              <SelectItem key={name} value={name}>
                {name === 'main' ? t('branches.main', undefined, locale) : name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <div className="flex items-center gap-1.5">
          <Clock className="h-3.5 w-3.5 text-muted" />
          <Input
            value={asOfInput}
            onChange={(e) => onAsOfInputChange(e.target.value)}
            placeholder={t('branches.as_of_placeholder', undefined, locale)}
            aria-label={t('branches.as_of_aria', undefined, locale)}
            aria-invalid={barAsOfError !== null}
            className="h-8 w-40 bg-white font-code text-xs tabular-nums"
          />
          {asOfInput.trim() && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => onAsOfInputChange('')}
              aria-label={t('branches.clear_as_of_aria', undefined, locale)}
              icon={X}
            ></Button>
          )}
        </div>
        {barAsOfError && (
          <p role="alert" className="text-xs text-danger-strong">
            {barAsOfError}
          </p>
        )}

        <Button
          type="button"
          variant="secondary"
          size="sm"
          onClick={() => setCreateOpen(true)}
          icon={Plus}
        >
          {t('branches.new', undefined, locale)}
        </Button>
        {(branches.status !== 'ready' || branches.data?.length === 0) && (
          <ResourceView
            resource={branches}
            subject={subject}
            isEmpty={(list) => list.length === 0}
            empty={{
              title: t('branches.no_branches', undefined, locale),
              icon: GitBranch,
              className: 'py-2',
            }}
            loading={<SkeletonLines lines={1} />}
            className="basis-full"
          >
            {() => null}
          </ResourceView>
        )}
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('branches.create_title', undefined, locale)}</DialogTitle>
            <DialogDescription>
              {scope.kind}: {scope.target}
            </DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateBranch} className="space-y-3">
            <FormField label={t('branches.branch_id', undefined, locale)} className="space-y-1">
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={newBranchId}
                  onChange={(e) => setNewBranchId(e.target.value)}
                  placeholder="exp/feature-1"
                  className="font-code text-xs"
                />
              )}
            </FormField>
            <FormField label={t('branches.parent', undefined, locale)} className="space-y-1">
              {(control) => (
                <Select value={parentBranch} onValueChange={setParentBranch}>
                  <SelectTrigger {...control} className="font-code text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {branchOptions.map((name) => (
                      <SelectItem key={name} value={name}>
                        {name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </FormField>
            <FormField label={t('branches.as_of', undefined, locale)} className="space-y-1">
              {({ id }) => (
                <>
                  <Input
                    id={id}
                    value={createAsOf}
                    onChange={(e) => setCreateAsOf(e.target.value)}
                    placeholder={t('branches.as_of_placeholder', undefined, locale)}
                    aria-invalid={createAsOfError !== null}
                    className="font-code text-xs tabular-nums"
                  />
                  {createAsOfError && (
                    <p role="alert" className="text-xs text-danger-strong">
                      {createAsOfError}
                    </p>
                  )}
                </>
              )}
            </FormField>
            <DialogFooter>
              <Button type="button" variant="secondary" onClick={() => setCreateOpen(false)}>
                {t('op.cancel', undefined, locale)}
              </Button>
              <Button
                type="submit"
                variant="primary"
                disabled={busy || !newBranchId.trim() || createAsOfError !== null}
              >
                {t('user.create', undefined, locale)}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
