import { Check, Copy, Eye, EyeOff } from 'lucide-react';
import * as React from 'react';
import { flushSync } from 'react-dom';
import { KeyValueRow } from '@/components/shared/KeyValueRow';
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Button } from '@/components/ui/button';
import { useCopyToClipboard } from '@/hooks/useCopyToClipboard';
import { number, utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { IssuedJoinToken } from '@/lib/types';

/** One function for every render, so that it runs only when the element appears. */
const intoView = (element: HTMLElement | null) => element?.scrollIntoView({ block: 'nearest' });

/**
 * Shows a new join token, the only time that it can be shown. The token is in the page only while
 * a person has it shown; closing and leaving the page end this dialog, and its owner forgets it.
 */
export function IssuedJoinTokenDialog({
  issued: { token, summary },
  onClose,
}: {
  issued: IssuedJoinToken;
  onClose: () => void;
}) {
  const [shown, setShown] = React.useState(false);
  const [refused, setRefused] = React.useState(false);
  const { copied, copy } = useCopyToClipboard(() => setRefused(true));
  const valueRef = React.useRef<HTMLElement>(null);
  const mask = '•'.repeat(token.length);

  // What closes leaves a copy of its nodes on the screen for a moment. This runs before it is taken.
  React.useLayoutEffect(
    () => () => {
      if (valueRef.current) valueRef.current.textContent = mask;
    },
    [mask],
  );

  const closeRef = React.useRef(onClose);
  closeRef.current = onClose;
  // Registered once: the console renders in the middle of this event, and a listener that is
  // replaced by that never hears it.
  React.useEffect(() => {
    // The browser can keep a page as it was left, so this cannot wait for the next render.
    const leave = () => flushSync(closeRef.current);
    window.addEventListener('hashchange', leave);
    window.addEventListener('pagehide', leave);
    return () => {
      window.removeEventListener('hashchange', leave);
      window.removeEventListener('pagehide', leave);
    };
  }, []);

  return (
    <AlertDialog open onOpenChange={(open) => open || onClose()}>
      <AlertDialogContent
        // On a button, a second Enter from the confirmation would close this or copy the token.
        onOpenAutoFocus={(event) => {
          event.preventDefault();
          (event.currentTarget as HTMLElement).focus();
        }}
        // From the last button to the first the focus goes without scrolling to it.
        onFocus={({ target }) => intoView(target)}
      >
        <AlertDialogHeader>
          <AlertDialogTitle>{t('op.join_token.title')}</AlertDialogTitle>
          <AlertDialogDescription>{t('op.join_token.once')}</AlertDialogDescription>
        </AlertDialogHeader>

        <div className="space-y-3">
          <code
            ref={valueRef}
            className={`block rounded-md bg-sunk px-3 py-2 font-code text-sm break-all ${shown ? 'select-all' : 'text-ink3 select-none'}`}
            {...(shown
              ? {
                  role: 'textbox',
                  'aria-readonly': true,
                  'aria-label': t('op.join_token.title'),
                  // Selected, so that a keyboard can copy it without the button.
                  tabIndex: 0,
                  onFocus: (event) => getSelection()?.selectAllChildren(event.currentTarget),
                }
              : { 'aria-hidden': true })}
          >
            {shown ? token : mask}
          </code>
          {!shown && <span className="sr-only">{t('op.join_token.hidden')}</span>}
          <div className="flex flex-wrap gap-2">
            <Button
              variant="primary"
              icon={copied ? Check : Copy}
              className="phone:grow"
              onClick={() => {
                setRefused(false);
                void copy(token);
              }}
            >
              {t('op.join_token.copy')}
            </Button>
            <Button
              icon={shown ? EyeOff : Eye}
              className="phone:grow"
              onClick={() => setShown(!shown)}
            >
              {t(shown ? 'op.join_token.hide' : 'op.join_token.show')}
            </Button>
          </div>
          {refused && (
            <p ref={intoView} role="alert" className="text-sm text-bad">
              {t('op.join_token.copy_refused')}
            </p>
          )}
          <p className="text-sm text-ink2">{t('op.join_token.use')}</p>
          <div className="rounded-lg border border-line px-3 py-1">
            <KeyValueRow label={t('common.role')} value={summary.role} mono />
            <KeyValueRow
              label={t('op.join_token.node')}
              value={summary.node_hint ?? t('op.join_token.any_node')}
              mono={Boolean(summary.node_hint)}
            />
            <KeyValueRow label={t('topology.expires')} value={utcTimestamp(summary.expires_at_ms)} />
            <KeyValueRow label={t('topology.uses')} value={number(summary.max_uses)} />
            <KeyValueRow label={t('topology.token_id')} value={summary.token_id} mono />
          </div>
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel>{t('common.close')}</AlertDialogCancel>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
