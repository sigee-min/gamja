import * as React from 'react';
import { AlertTriangle } from 'lucide-react';
import { DecisionAiCardDrawer } from '@/components/pilot/DecisionAiCardDrawer';
import {
  DOCK_CLASS,
  type DockNotificationState,
  useDockFootprint,
} from '@/components/shared/notifications';
import { useMediaQuery } from '@/components/layout/useMediaQuery';
import { StaleNotice } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import { Surface } from '@/components/ui/motion';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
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
  const dockNotifications = useDockFootprint(visible && open ? 'panel' : 'none');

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
      ? t('opsView.pilot.mode_model', undefined, locale)
      : t('opsView.pilot.mode_rules', undefined, locale);

  // Keep the inspector session (including unresolved outcomes) alive while the
  // panel is closed, but close its action lifetime.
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

  const isWide = useMediaQuery('(min-width: 80rem)');
  const buttonRef = React.useRef<HTMLButtonElement>(null);
  const panelRef = React.useRef<HTMLElement>(null);
  const close = () => {
    onOpenChange(false);
    buttonRef.current?.focus();
  };
  React.useEffect(() => {
    if (open && isWide) panelRef.current?.focus();
  }, [open, isWide]);

  const button = (
    <Button
      ref={buttonRef}
      onClick={() => (open ? close() : onOpenChange(true))}
      aria-expanded={open}
      aria-label={open ? undefined : t('pilot.open', undefined, locale)}
      data-sync-status={syncError ? 'error' : autopilotSync?.status}
    >
      Pilot
      {syncError && <AlertTriangle className="h-4 w-4 shrink-0 text-warn" aria-hidden />}
      {session.pendingCount > 0 && (
        <span className="rounded-md bg-accent-soft px-1.5 text-xs font-semibold text-accent tabular-nums">
          {session.pendingCount}
        </span>
      )}
    </Button>
  );

  const panel = (
    <section
      ref={panelRef}
      tabIndex={-1}
      aria-label={t('autopilot.title', undefined, locale)}
      className="flex min-h-0 flex-1 flex-col outline-none"
    >
      <Header
        modeLabel={modeLabel}
        attachedTarget={attachedTarget}
        busy={session.busy || !active}
        analyzing={session.analyzing}
        locale={locale}
        onClearAttachedTarget={onClearAttachedTarget}
        onRunAnalyze={() => void session.handleRunAnalyze()}
        onClose={close}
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
            talking={session.messages.length > 0}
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
  );

  return (
    <>
      {button}
      {isWide ? (
        open && (
          <Surface
            move="right"
            data-dock-notifications={dockNotifications}
            onKeyDown={(event) => {
              if (event.key === 'Escape' && !event.defaultPrevented) close();
            }}
            className={cn(DOCK_CLASS.panel, 'z-20 flex flex-col border-l border-line bg-card')}
          >
            {panel}
          </Surface>
        )
      ) : (
        <Sheet open={open} onOpenChange={onOpenChange}>
          <SheetContent
            aria-describedby={undefined}
            data-dock-notifications={dockNotifications}
            // The sheet mounts after the session's own scroll to the newest message.
            onOpenAutoFocus={() => session.scrollEndRef.current?.scrollIntoView()}
            onCloseAutoFocus={(event) => {
              event.preventDefault();
              // A window that became wide shows the panel beside the page: focus stays in it.
              (panelRef.current ?? buttonRef.current)?.focus();
            }}
            className={cn(DOCK_CLASS.panel, '[&>button]:hidden')}
          >
            <SheetTitle className="sr-only">
              {t('autopilot.title', undefined, locale)}
            </SheetTitle>
            {panel}
          </SheetContent>
        </Sheet>
      )}
      {drawer}
    </>
  );
}
