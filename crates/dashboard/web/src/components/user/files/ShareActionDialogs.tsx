import * as React from 'react';
import { FormField } from '@/components/shared/FormField';
import { useNotifications } from '@/components/shared/notifications';
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { useAsyncAction } from '@/hooks/useAsyncAction';
import { containerCommand } from '@/lib/api';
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
  const { done, failed } = useNotifications();
  const [form, setForm] = React.useState({ name: '', uid: '1000', gid: '1000', mode: '0775', readOnly: false });
  const invalidId = React.useId();
  const patch = (p: Partial<typeof form>) => setForm((prev) => ({ ...prev, ...p }));
  const [invalid, setInvalid] = React.useState<'uid' | 'gid' | 'mode' | null>(null);
  const createShare = useAsyncAction();
  const deleteShare = useAsyncAction();
  const busy = createShare.loading || deleteShare.loading;

  async function handleCreateShare(event: React.FormEvent) {
    event.preventDefault();
    const name = form.name.trim();
    if (!name || busy) return;
    const posix = parseSharePosix(form.uid, form.gid, form.mode);
    setInvalid(posix.ok ? null : posix.field);
    if (!posix.ok) return;
    const operation = { action: t('user.new_share', undefined, locale), target: name };
    await createShare.run(async () => {
      await containerCommand({ operation: 'create', kind: 'share', name, ...posix.values, read_only: form.readOnly }, csrfToken);
      onCreateOpenChange(false);
      patch({ name: '' });
      done(operation);
      await onRefresh();
    }, { onError: (err) => failed(operation, err) });
  }

  async function handleDeleteShare() {
    if (!deleteTarget || busy) return;
    const target = deleteTarget;
    const operation = { action: t('files.delete_share_title', undefined, locale), target: target.name };
    await deleteShare.run(
      async () => {
        await containerCommand({ operation: 'delete', kind: 'share', name: target.name, revision: target.revision }, csrfToken);
        done(operation);
        onDeleteTargetChange(null);
        await onRefresh();
      },
      { onError: (err) => failed(operation, err) },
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
          <form onSubmit={handleCreateShare} className="space-y-4 text-sm">
            <FormField label={t('user.col_name', undefined, locale)}>
              {(field) => <Input {...field} value={form.name} onChange={(e) => patch({ name: e.target.value })} placeholder="team-files" minLength={3} maxLength={63} required />}
            </FormField>
            <fieldset className="space-y-2">
              <legend className="mb-2 text-ink2">{t('userView.share_owner', undefined, locale)}</legend>
              <div className="grid grid-cols-3 gap-2">
                {posixFields.map(([key, label, className]) => (
                  <FormField key={key} label={label}>
                    {(field) => <Input {...field} aria-invalid={invalid === key} aria-describedby={invalid === key ? invalidId : undefined} inputMode="numeric" value={form[key]} onChange={(e) => patch({ [key]: e.target.value })} className={className} />}
                  </FormField>
                ))}
              </div>
              {invalid && (
                <p id={invalidId} role="alert" className="text-bad">
                  {invalid === 'mode'
                    ? t('files.share_mode_invalid', { max: `0${MAX_SHARE_MODE.toString(8)}` }, locale)
                    : t('files.share_id_invalid', { field: invalid.toUpperCase(), max: MAX_POSIX_ID }, locale)}
                </p>
              )}
            </fieldset>
            <label className="flex min-h-9 items-center justify-between gap-3 font-medium phone:min-h-11">
              {t('files.read_only', undefined, locale)}
              <Switch checked={form.readOnly} onCheckedChange={(readOnly) => patch({ readOnly })} />
            </label>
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
            <AlertDialogDescription className="wrap-anywhere">{t('files.delete_share_confirm', { name: deleteTarget?.name ?? '' }, locale)}</AlertDialogDescription>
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
