import * as React from 'react';
import { parseAsOfMs } from '@/lib/asOf';
import { FormField } from '@/components/shared/FormField';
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
import { t } from '@/lib/i18n';
import type { BranchRef, BranchScopeKind } from '@/lib/types';
import type { CreateBranchInput } from './useAdminBranches';

export interface BranchCreateDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  defaultScopeKind: BranchScopeKind;
  branches: BranchRef[];
  busy: boolean;
  onSubmit: (input: CreateBranchInput) => Promise<boolean>;
}

export function BranchCreateDialog({
  open,
  onOpenChange,
  defaultScopeKind,
  branches,
  busy,
  onSubmit,
}: BranchCreateDialogProps) {
  const [branchId, setBranchId] = React.useState('');
  const [parentBranch, setParentBranch] = React.useState('main');
  const [scopeKind, setScopeKind] = React.useState<BranchScopeKind>(defaultScopeKind);
  const [scopeTarget, setScopeTarget] = React.useState('');
  const [asOfRaw, setAsOfRaw] = React.useState('');
  const parsedAsOf = parseAsOfMs(asOfRaw);
  const asOfInvalid = parsedAsOf.kind === 'invalid';

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (asOfInvalid) return;
    const ok = await onSubmit({
      branchId,
      parentBranch,
      scopeKind,
      scopeTarget,
      asOfRaw,
    });
    if (ok) {
      onOpenChange(false);
      setBranchId('');
      setScopeTarget('');
      setAsOfRaw('');
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('adminDataView.branches.new')}</DialogTitle>
          <DialogDescription>{t('adminDataView.branches.create_desc')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={handleSubmit} className="space-y-3">
          <FormField label={t('adminDataView.branches.name')} className="space-y-1">
            {({ id }) => (
              <Input
                id={id}
                required
                value={branchId}
                onChange={(e) => setBranchId(e.target.value)}
                placeholder="exp/rag-v2"
                className="font-code text-sm"
              />
            )}
          </FormField>

          <div className="grid gap-3 sm:grid-cols-2">
            <FormField label={t('adminDataView.branches.scope_kind')} className="space-y-1">
              {(control) => (
                <Select value={scopeKind} onValueChange={(v) => setScopeKind(v as BranchScopeKind)}>
                  <SelectTrigger {...control}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {(['table', 'bucket', 'volume', 'namespace'] as const).map((kind) => (
                      <SelectItem key={kind} value={kind}>
                        {t(`adminDataView.kind.${kind}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              )}
            </FormField>
            <FormField label={t('adminDataView.branches.scope_target')} className="space-y-1">
              {({ id }) => (
                <Input
                  id={id}
                  required
                  value={scopeTarget}
                  onChange={(e) => setScopeTarget(e.target.value)}
                  placeholder="docs_rag"
                  className="font-code text-sm"
                />
              )}
            </FormField>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <FormField label={t('adminDataView.branches.start_from')} className="space-y-1">
              {(control) => (
                <Select value={parentBranch} onValueChange={setParentBranch}>
                  <SelectTrigger {...control}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="main">main</SelectItem>
                    {branches
                      .filter((b) => b.status === 'active')
                      .map((b) => (
                        <SelectItem key={b.branch_id} value={b.branch_id}>
                          {b.branch_id}
                        </SelectItem>
                      ))}
                  </SelectContent>
                </Select>
              )}
            </FormField>
            <FormField label={t('adminDataView.branches.as_of')} className="space-y-1">
              {({ id }) => (
                <>
                  <Input
                    id={id}
                    value={asOfRaw}
                    onChange={(e) => setAsOfRaw(e.target.value)}
                    placeholder={t('adminDataView.branches.as_of_now')}
                    aria-invalid={asOfInvalid}
                    className="font-code text-sm tabular-nums"
                  />
                  {asOfInvalid && (
                    <p role="alert" className="text-sm text-bad">
                      {t('adminDataView.branches.as_of_invalid')}
                    </p>
                  )}
                </>
              )}
            </FormField>
          </div>

          <DialogFooter>
            <Button type="button" variant="secondary" onClick={() => onOpenChange(false)}>
              {t('op.cancel')}
            </Button>
            <Button
              type="submit"
              variant="primary"
              disabled={busy || !branchId.trim() || !scopeTarget.trim() || asOfInvalid}
            >
              {t('adminDataView.branches.create')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
