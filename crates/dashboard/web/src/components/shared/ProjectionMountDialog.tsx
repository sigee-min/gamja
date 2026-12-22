import * as React from 'react';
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
import type { Locale } from '@/lib/types';

export interface ProjectionMountDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  locale: Locale;
  sourceKind: 's3_bucket' | 'oci_repository_tag';
  busy: boolean;
  projectionId: string;
  onProjectionIdChange: (val: string) => void;
  targetName: string;
  onTargetNameChange: (val: string) => void;
  prefixOrRef: string;
  onPrefixOrRefChange: (val: string) => void;
  exportPath: string;
  onExportPathChange: (val: string) => void;
  modeKind: 'read_only' | 'cow_branch_overlay';
  onModeKindChange: (val: 'read_only' | 'cow_branch_overlay') => void;
  branchId: string;
  onBranchIdChange: (val: string) => void;
  onSubmit: (event: React.FormEvent) => void;
}

export function ProjectionMountDialog({
  open,
  onOpenChange,
  locale,
  sourceKind,
  busy,
  projectionId,
  onProjectionIdChange,
  targetName,
  onTargetNameChange,
  prefixOrRef,
  onPrefixOrRefChange,
  exportPath,
  onExportPathChange,
  modeKind,
  onModeKindChange,
  branchId,
  onBranchIdChange,
  onSubmit,
}: ProjectionMountDialogProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange} modal={false}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('projections.dialog_title', undefined, locale)}</DialogTitle>
          <DialogDescription>{t('projections.dialog_desc', undefined, locale)}</DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="space-y-3">
          <FormField label={t('projections.id', undefined, locale)} className="space-y-1">
            {({ id }) => (
              <Input
                id={id}
                value={projectionId}
                onChange={(e) => onProjectionIdChange(e.target.value)}
                placeholder="proj-s3-lake"
                className="font-code text-sm"
                required
              />
            )}
          </FormField>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <FormField
              label={
                sourceKind === 's3_bucket'
                  ? t('projections.bucket', undefined, locale)
                  : t('projections.repository', undefined, locale)
              }
              className="space-y-1"
            >
              {({ id }) => (
                <Input
                  id={id}
                  value={targetName}
                  onChange={(e) => onTargetNameChange(e.target.value)}
                  placeholder={sourceKind === 's3_bucket' ? 'ml-data' : 'team-a/app'}
                  className="font-code text-sm"
                  required
                />
              )}
            </FormField>
            <FormField
              label={
                sourceKind === 's3_bucket'
                  ? t('projections.prefix', undefined, locale)
                  : t('projections.tag_ref', undefined, locale)
              }
              className="space-y-1"
            >
              {({ id }) => (
                <Input
                  id={id}
                  value={prefixOrRef}
                  onChange={(e) => onPrefixOrRefChange(e.target.value)}
                  placeholder={sourceKind === 's3_bucket' ? 'parquet/' : 'latest'}
                  className="font-code text-sm"
                  required={sourceKind === 'oci_repository_tag'}
                />
              )}
            </FormField>
          </div>

          <FormField label={t('projections.export_path', undefined, locale)} className="space-y-1">
            {({ id }) => (
              <Input
                id={id}
                value={exportPath}
                onChange={(e) => onExportPathChange(e.target.value)}
                placeholder="/s3/ml-data"
                className="font-code text-sm"
                required
              />
            )}
          </FormField>

          <FormField label={t('projections.mode', undefined, locale)} className="space-y-1">
            {(control) => (
              <Select
                value={modeKind}
                onValueChange={(v) =>
                  onModeKindChange(v === 'cow_branch_overlay' ? 'cow_branch_overlay' : 'read_only')
                }
              >
                <SelectTrigger {...control}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="read_only">
                    {t('projections.mode_ro', undefined, locale)}
                  </SelectItem>
                  <SelectItem value="cow_branch_overlay">
                    {t('projections.mode_cow', undefined, locale)}
                  </SelectItem>
                </SelectContent>
              </Select>
            )}
          </FormField>

          {modeKind === 'cow_branch_overlay' && (
            <FormField label={t('projections.branch', undefined, locale)} className="space-y-1">
              {({ id }) => (
                <Input
                  id={id}
                  value={branchId}
                  onChange={(e) => onBranchIdChange(e.target.value)}
                  placeholder="exp/mount-overlay"
                  className="font-code text-sm"
                  required
                />
              )}
            </FormField>
          )}

          <DialogFooter>
            <Button type="button" variant="secondary" onClick={() => onOpenChange(false)}>
              {t('op.cancel', undefined, locale)}
            </Button>
            <Button
              type="submit"
              variant="primary"
              disabled={busy || !projectionId.trim() || !exportPath.trim() || !targetName.trim()}
            >
              {t('projections.mount_submit', undefined, locale)}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
