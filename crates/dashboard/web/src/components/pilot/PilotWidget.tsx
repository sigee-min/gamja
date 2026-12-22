import * as React from 'react';
import { AlertTriangle } from 'lucide-react';
import { DecisionAiCardDrawer } from '@/components/pilot/DecisionAiCardDrawer';
import {
  DOCK_CLASS,
  type DockNotificationState,
  useDockFootprint,
} from '@/components/shared/notifications';
import { StaleNotice } from '@/components/shared/state';
import { t } from '@/lib/i18n';
import { cn } from '@/lib/utils';
import { Header, PilotDecisionBar } from './Header';
import { createPilotDraftStore, InputBar } from './InputBar';
import { MessageList } from './MessageList';
import { PrescriptionsSection } from './PrescriptionsSection';
import { isAutopilotActive, type PilotWidgetProps } from './pilotTypes';
import { usePilotSession } from './usePilotSession';

export { isAutopilotActive };

export function PilotWidget(props: PilotWidgetProps) {
  const { workspace, isAdmin, autopilotStatus, autopilotSync, open } = props;
  const active = isAutopilotActive(autopilotStatus);
  const syncError = autopilotSync?.status === 'error' ? autopilotSync.error : null;
  const visible = workspace === 'admin' && isAdmin && (active || Boolean(syncError));
  const dockNotifications = useDockFootprint(!visible ? 'none' : open ? 'panel' : 'launcher');

  if (!visible) {
    return null;
  }

  return (
    <PilotWidgetSession
      {...props}
      dockNotifications={dockNotifications}
    />
  );
}

interface PilotWidgetSessionProps extends PilotWidgetProps {
  dockNotifications: DockNotificationState;
}

function PilotWidgetSession(props: PilotWidgetSessionProps) {
  const {
    autopilotStatus,
    autopilotSync,
    dockNotifications,
    attachedTarget,
    open,
    onOpenChange,
    onClearAttachedTarget,
    onAfterAction,
    csrfToken,
    locale,
  } = props;

  const session = usePilotSession(props);
  const [draftStore] = React.useState(createPilotDraftStore);
  const active = isAutopilotActive(autopilotStatus);
  const syncError = autopilotSync?.status === 'error' ? autopilotSync.error : null;

  const isLlmEnabled =
    autopilotStatus?.llm_enabled !== undefined
      ? autopilotStatus.llm_enabled
      : autopilotStatus !== null &&
        autopilotStatus.mode !== 'disabled' &&
        autopilotStatus.mode !== 'native_only' &&
        autopilotStatus.mode !== 'native' &&
        Boolean(autopilotStatus.configured);

  const modeLabel = !autopilotStatus
    ? ''
    : isLlmEnabled
      ? t('autopilot.mode_hybrid', undefined, locale)
      : t('autopilot.mode_native', undefined, locale);

  // Keep the inspector session (including unresolved outcomes) alive while the
  // panel is collapsed to its launcher, but close its action lifetime.
  const drawer = (
    <DecisionAiCardDrawer
      open={open && session.drawerOpen}
      onOpenChange={session.setDrawerOpen}
      card={session.inspectedCard}
      prescription={session.inspectedRx}
      autopilotSync={autopilotSync}
      locale={locale}
      csrfToken={csrfToken}
      onAfterDecision={() => void onAfterAction()}
    />
  );

  if (!open) {
    return (
      <>
        <div className={cn('launcher-enter', DOCK_CLASS.launcher)}>
          <button
            type="button"
            onClick={() => onOpenChange(true)}
            aria-label={t('pilot.open', undefined, locale)}
            data-sync-status={syncError ? 'error' : autopilotSync?.status}
            className={cn(
              DOCK_CLASS.launcherTrigger,
              'inline-flex items-center gap-2 rounded-full border border-line bg-nav px-4 text-sm font-medium text-ink transition hover:-translate-y-px hover:bg-line active:scale-95',
            )}
          >
            <img src="/console/assets/brand/mark-inverse.svg" alt="" className="h-4 w-4 shrink-0" />
            <span>Pilot</span>
            {syncError && <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-warn" aria-hidden />}
            {session.pendingCount > 0 && (
              <span className="text-ink2 tabular-nums">{session.pendingCount}</span>
            )}
          </button>
        </div>
        {drawer}
      </>
    );
  }

  return (
    <>
      <section
        aria-label={t('autopilot.title', undefined, locale)}
        data-dock-notifications={dockNotifications}
        className={cn(
          'panel-pop',
          DOCK_CLASS.panel,
          'flex flex-col overflow-hidden rounded-lg border border-line bg-card text-ink',
        )}
      >
        <Header
          modeLabel={modeLabel}
          attachedTarget={attachedTarget}
          busy={session.busy || !active}
          analyzing={session.analyzing}
          locale={locale}
          onClearAttachedTarget={onClearAttachedTarget}
          onRunAnalyze={() => void session.handleRunAnalyze()}
          onClose={() => onOpenChange(false)}
        />

        {active && (
          <PilotDecisionBar
            tier2Mode={session.tier2Mode}
            modeBusy={session.modeBusy}
            modeError={session.modeError}
            modeTimedOut={session.modeTimedOut}
            breaker={session.effectiveBreaker}
            locale={locale}
            onTier2ModeChange={(nextMode) => void session.handleTier2ModeChange(nextMode)}
          />
        )}

        {syncError && (
          <StaleNotice
            error={syncError}
            subject={t('autopilot.title', undefined, locale)}
            updatedAt={autopilotSync?.updatedAt ?? null}
            onRetry={() => void onAfterAction()}
            className="shrink-0 rounded-none border-x-0 border-t-0"
          />
        )}

        {active && (
          <>
            <PrescriptionsSection
              open={session.prescriptionsOpen}
              totalCount={session.activePrescriptions.length}
              visiblePrescriptions={session.visiblePrescriptions}
              extraCards={session.extraCards}
              cardsById={session.cardsById}
              prescriptionsByCardId={session.prescriptionsByCardId}
              confirmVerb={session.confirmVerb}
              disabled={session.busy || session.analyzing}
              locale={locale}
              onToggleOpen={() => session.setPrescriptionsOpen((prev) => !prev)}
              onSendPrompt={(text) => void session.sendPrompt(text)}
              onInspect={session.openInspector}
            />

            <MessageList
              messages={session.messages}
              loading={session.busy || session.analyzing}
              locale={locale}
              scrollEndRef={session.scrollEndRef}
            />

            <InputBar
              draftStore={draftStore}
              suggestedChips={session.suggestedChips}
              disabled={session.busy || session.analyzing}
              locale={locale}
              onSendPrompt={(text) => void session.sendPrompt(text)}
            />
          </>
        )}
      </section>

      {drawer}
    </>
  );
}
