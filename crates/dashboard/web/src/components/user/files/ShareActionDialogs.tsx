import * as React from 'react';
import { toastFailure, useToast } from '@/components/shared/notifications';
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { ApiError, containerCommand } from '@/lib/api';
import { t } from '@/lib/i18n';
import type { ContainerRecord, Locale } from '@/lib/types';

// The wire contract uses u32 IDs; share creation admits permission bits only (0o777).
const MAX_POSIX_ID = 0xffff_ffff;
const MAX_SHARE_MODE = 0o777;

const parseUnsigned = (text: string, radix: 8 | 10, max: number) => {
  if (!text.length || (radix === 8 ? /[^0-7]/ : /[^0-9]/).test(text)) return null;
  const value = Number.parseInt(text, radix);
  return value <= max ? value : null;
};

export function parseSharePosix(uidText: string, gidText: string, modeText: string):
  | { ok: true; values: { uid: number; gid: number; mode: number } }
  | { ok: false; field: 'uid' | 'gid' | 'mode' } {
  const uid = parseUnsigned(uidText, 10, MAX_POSIX_ID);
  if (uid === null) return { ok: false, field: 'uid' };
  const gid = parseUnsigned(gidText, 10, MAX_POSIX_ID);
  if (gid === null) return { ok: false, field: 'gid' };
  const mode = parseUnsigned(modeText, 8, MAX_SHARE_MODE);
  return mode === null ? { ok: false, field: 'mode' } : { ok: true, values: { uid, gid, mode } };
}

export interface ShareActionDialogsProps {
  createOpen: boolean;
  onCreateOpenChange: (open: boolean) => void;
  deleteTarget: ContainerRecord | null;
  onDeleteTargetChange: (target: ContainerRecord | null) => void;
  csrfToken: string;
  locale: Locale;
  onRefresh: () => Promise<void>;
}

export function ShareActionDialogs({ createOpen, onCreateOpenChange, deleteTarget, onDeleteTargetChange, csrfToken, locale, onRefresh }: ShareActionDialogsProps) {
  const { toast } = useToast();
  const posixId = React.useId();
  const [form, setForm] = React.useState({ name: '', uid: '1000', gid: '1000', mode: '0775', readOnly: false });
  const patch = (p: Partial<typeof form>) => setForm((prev) => ({ ...prev, ...p }));
  const createShare = useAsyncAction({
    mapError: (err) => t(err instanceof ApiError && err.status === 409 ? 'files.share_exists' : 'files.share_invalid', undefined, locale),
  });
  const deleteShare = useAsyncAction();
  const busy = createShare.loading || deleteShare.loading;

  async function handleCreateShare(event: React.FormEvent) {
    event.preventDefault();
    const name = form.name.trim();
    if (!name || busy) return;
    const posix = parseSharePosix(form.uid, form.gid, form.mode);
    if (!posix.ok) {
      createShare.setError(
        posix.field === 'mode'
          ? t('files.share_mode_invalid', { max: `0${MAX_SHARE_MODE.toString(8)}` }, locale)
          : t('files.share_id_invalid', { field: posix.field.toUpperCase(), max: MAX_POSIX_ID }, locale),
      );
      return;
    }
    await createShare.run(async () => {
      await containerCommand({ operation: 'create', kind: 'share', name, ...posix.values, read_only: form.readOnly }, csrfToken);
      onCreateOpenChange(false);
      patch({ name: '' });
      toast(t('files.share_created', { name }, locale), 'success');
      await onRefresh();
    });
  }

  async function handleDeleteShare() {
    if (!deleteTarget || busy) return;
    const target = deleteTarget;
    await deleteShare.run(
      async () => {
        await containerCommand({ operation: 'delete', kind: 'share', name: target.name, revision: target.revision }, csrfToken);
        toast(t('files.share_deleted', { name: target.name }, locale), 'success');
        onDeleteTargetChange(null);
        await onRefresh();
      },
      { onError: (err) => toastFailure(toast, t('files.share_not_empty', undefined, locale), err) },
    );
  }

  const posixFields: Array<['uid' | 'gid' | 'mode', string, string?]> = [
    ['uid', 'UID'],
    ['gid', 'GID'],
    ['mode', t('files.mode', undefined, locale), 'font-code'],
  ];

  return (
    <>
      <Dialog open={createOpen} onOpenChange={onCreateOpenChange}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('user.new_share', undefined, locale)}</DialogTitle>
            <DialogDescription>{t('files.share_create_desc', undefined, locale)}</DialogDescription>
          </DialogHeader>
          <form onSubmit={handleCreateShare} className="space-y-3">
            <div className="space-y-1">
              <label className="text-xs font-medium text-ink">{t('user.col_name', undefined, locale)}</label>
              <Input value={form.name} onChange={(e) => patch({ name: e.target.value })} placeholder="team-files" minLength={3} maxLength={63} required />
            </div>
            <div className="grid grid-cols-3 gap-2">
              {posixFields.map(([key, label, className]) => (
                <div key={key} className="space-y-1">
                  <label htmlFor={`${posixId}-${key}`} className="text-xs font-medium text-ink">{label}</label>
                  <Input id={`${posixId}-${key}`} inputMode="numeric" value={form[key]} onChange={(e) => patch({ [key]: e.target.value })} className={className} />
                </div>
              ))}
            </div>
            <div className="flex items-center justify-between rounded-lg border border-line-soft px-3 py-2">
              <span className="text-xs font-medium text-ink">{t('files.read_only', undefined, locale)}</span>
              <Switch checked={form.readOnly} onCheckedChange={(readOnly) => patch({ readOnly })} />
            </div>
            {createShare.error && (
              <div role="alert" className="rounded-md border border-danger-line bg-danger-bg px-3 py-2 text-xs text-danger-strong">
                {createShare.error}
              </div>
            )}
            <DialogFooter>
              <Button variant="secondary" onClick={() => onCreateOpenChange(false)}>{t('op.cancel', undefined, locale)}</Button>
              <Button type="submit" variant="primary" disabled={busy || !form.name.trim()}>{t('user.create', undefined, locale)}</Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog open={Boolean(deleteTarget)} onOpenChange={(open) => { if (!open) onDeleteTargetChange(null); }}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('files.delete_share_title', undefined, locale)}</AlertDialogTitle>
            <AlertDialogDescription>{t('files.delete_share_confirm', { name: deleteTarget?.name ?? '' }, locale)}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('op.cancel', undefined, locale)}</AlertDialogCancel>
            <AlertDialogAction variant="danger" onClick={() => void handleDeleteShare()}>{t('user.delete', undefined, locale)}</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
