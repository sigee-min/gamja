import type { ReactElement } from 'react';
import { render as renderBare } from '@testing-library/react';
import { NotificationProvider } from '@/components/shared/notifications';

/** Renders inside the notification stack, as both consoles do. */
export const render = (ui: ReactElement) => renderBare(ui, { wrapper: NotificationProvider });
