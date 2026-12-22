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

const MessageRow = React.memo(function MessageRow({ msg }: { msg: PilotMessage }) {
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
          'max-w-[88%] rounded-lg px-3 py-2 text-sm leading-relaxed whitespace-pre-wrap',
          msg.role === 'user'
            ? 'bg-ink text-onaction'
            : 'border border-line bg-card text-ink',
        )}
      >
        {msg.text}
      </div>
      {msg.role === 'assistant' &&
        (msg.model || msg.auditSeq != null || msg.decisionStatus) && (
          <span className="px-1 font-code text-xs text-ink3">
            {[
              msg.model || null,
              msg.escalated ? 'deep' : null,
              typeof msg.steps === 'number' && msg.steps > 0 ? `${msg.steps} steps` : null,
              msg.decisionStatus ? msg.decisionStatus : null,
              msg.auditSeq != null ? `BLAKE3 #${msg.auditSeq}` : null,
            ]
              .filter(Boolean)
              .join(' · ')}
          </span>
        )}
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
        'min-h-0 flex-1 space-y-3 overflow-y-auto bg-bg p-4',
      )}
    >
      {messages.length === 0 ? (
        <p className="px-1 pt-1 text-sm text-ink3">
          {t('autopilot.empty_conversation', undefined, locale)}
        </p>
      ) : (
        messages.map((msg) => <MessageRow key={msg.id} msg={msg} />)
      )}
      {loading && (
        <div className="flex items-start">
          <div className="rounded-lg border border-line bg-card px-3 py-2 text-sm text-ink3">
            {t('pilot.analyzing_cluster', undefined, locale)}
          </div>
        </div>
      )}
      <div ref={scrollEndRef} />
    </div>
  );
});
