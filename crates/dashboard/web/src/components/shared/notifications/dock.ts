import * as React from 'react';

/**
 * What a docked widget currently occupies at the right edge. The shared static
 * CSS dock tokens and layout rules in `styles/globals.css` are the single geometry
 * authority; widgets report their footprint here and consume whether notifications are
 * active so compact viewports reserve space instead of overlapping panel controls.
 */
export type DockFootprint = 'none' | 'panel';

export type DockNotificationState = 'idle' | 'active';

/** Shared CSS hooks backed by the single geometry authority in `styles/globals.css`. */
export const DOCK_CLASS = {
  notifications: 'dock-notifications',
  notificationsList: 'dock-notifications-list',
  panel: 'dock-panel',
  panelHeader: 'dock-panel-header',
  panelDecisionBar: 'dock-panel-decision-bar',
  panelPrescriptionsSection: 'dock-panel-prescriptions-section',
  panelPrescriptionsToggle: 'dock-panel-prescriptions-toggle',
  panelPrescriptions: 'dock-panel-prescriptions',
  panelMessages: 'dock-panel-messages',
  panelInput: 'dock-panel-input',
  panelChips: 'dock-panel-chips',
} as const;

export interface DockContextValue {
  reportFootprint: (footprint: DockFootprint) => void;
  notifications: DockNotificationState;
}

export const DockContext = React.createContext<DockContextValue | null>(null);

/**
 * Report the caller's footprint while mounted and observe whether the
 * notification dock currently has visible items. Returns `'idle'` outside
 * `NotificationProvider`, so docked widgets remain renderable on their own.
 */
export function useDockFootprint(footprint: DockFootprint): DockNotificationState {
  const ctx = React.useContext(DockContext);
  const reportFootprint = ctx?.reportFootprint;
  React.useEffect(() => {
    if (!reportFootprint) return undefined;
    reportFootprint(footprint);
    return () => reportFootprint('none');
  }, [reportFootprint, footprint]);
  return ctx?.notifications ?? 'idle';
}
