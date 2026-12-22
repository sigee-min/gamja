import * as React from 'react';
import { DOCK_CLASS } from '@/components/shared/notifications';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import { cn } from '@/lib/utils';
import type { PilotMessage } from './pilotTypes';

interface MessageListProps {
  messages: readonly PilotMessage[];
  loading: boolean;
  locale: Locale;
  scrollEndRef: React.RefObject<HTMLDivElement | null>;
}

/** Where an answer came from: the model, its effort, and the audit entry that proves it. */
function sourceLine(msg: PilotMessage, locale: Locale): string {
  return [
    msg.model,
    msg.escalated && t('opsView.pilot.deep', undefined, locale),
    msg.steps && t('opsView.pilot.steps', { n: msg.steps }, locale),
    msg.auditSeq != null && t('opsView.pilot.audit', { seq: msg.auditSeq }, locale),
  ]
    .filter(Boolean)
    .join(' · ');
}

const MessageRow = React.memo(function MessageRow({
  msg,
  locale,
}: {
  msg: PilotMessage;
  locale: Locale;
}) {
  const source = msg.role === 'assistant' ? sourceLine(msg, locale) : '';
  return (
    <div
      data-pilot-message-id={msg.id}
      className={cn(
        'flex flex-col gap-1',
        msg.role === 'user' ? 'items-end' : 'items-start',
      )}
    >
      <div
        className={cn(
          'whitespace-pre-wrap wrap-anywhere',
          msg.role === 'user' && 'max-w-[88%] rounded-lg bg-accent-soft px-3 py-2',
        )}
      >
        {msg.text}
      </div>
      {source && <span className="text-xs text-ink3">{source}</span>}
    </div>
  );
});

export const MessageList = React.memo(function MessageList({
  messages,
  loading,
  locale,
  scrollEndRef,
}: MessageListProps) {
  return (
    <div
      className={cn(
        DOCK_CLASS.panelMessages,
        'min-h-0 flex-1 space-y-3 overflow-y-auto p-4',
      )}
    >
      {messages.length === 0 ? (
        <p className="text-ink3">
          {t('autopilot.empty_conversation', undefined, locale)}
        </p>
      ) : (
        messages.map((msg) => <MessageRow key={msg.id} msg={msg} locale={locale} />)
      )}
      {loading && (
        <p role="status" className="text-ink3">
          {t('pilot.analyzing_cluster', undefined, locale)}
        </p>
      )}
      <div ref={scrollEndRef} />
    </div>
  );
});
