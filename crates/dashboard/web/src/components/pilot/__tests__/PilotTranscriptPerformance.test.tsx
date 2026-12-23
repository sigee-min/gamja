import * as React from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MessageList } from '@/components/pilot/MessageList';
import { render } from '@/__tests__/renderWithNotifications';
import { PilotWidget } from '@/components/pilot/PilotWidget';
import {
  appendBoundedPilotMessage,
  derivePrescriptionSnapshot,
  PILOT_TRANSCRIPT_MAX_MESSAGES,
} from '@/components/pilot/pilotDerivedState';
import type { PilotMessage } from '@/components/pilot/pilotTypes';
import * as api from '@/lib/api';
import { t } from '@/lib/i18n';
import type { DecisionPrescription } from '@/lib/types';
import { CONFIGURED_AUTOPILOT_STATUS, SAMPLE_PRESCRIPTIONS } from '@/__tests__/fixtures';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    askAutopilot: vi.fn(),
    runAutopilotDecide: vi.fn(),
  };
});

function makeMessage(index: number): PilotMessage {
  return {
    id: `msg-${index}`,
    role: index % 2 === 0 ? 'user' : 'assistant',
    text: `message-${index}`,
  };
}

describe('Pilot transcript retention policy and render isolation (#1316)', () => {
  const originalScrollIntoView = HTMLElement.prototype.scrollIntoView;
  let scrollIntoViewSpy: ReturnType<typeof vi.fn<(arg?: boolean | ScrollIntoViewOptions) => void>>;

  beforeEach(() => {
    vi.clearAllMocks();
    scrollIntoViewSpy = vi.fn<(arg?: boolean | ScrollIntoViewOptions) => void>();
    HTMLElement.prototype.scrollIntoView = scrollIntoViewSpy;
  });

  afterEach(() => {
    HTMLElement.prototype.scrollIntoView = originalScrollIntoView;
  });

  it('bounds transcript history FIFO at PILOT_TRANSCRIPT_MAX_MESSAGES', () => {
    let transcript: PilotMessage[] = [];
    const total = PILOT_TRANSCRIPT_MAX_MESSAGES + 12;
    for (let i = 0; i < total; i += 1) {
      transcript = appendBoundedPilotMessage(transcript, makeMessage(i));
    }

    expect(transcript).toHaveLength(PILOT_TRANSCRIPT_MAX_MESSAGES);
    expect(transcript[0]?.id).toBe('msg-12');
    expect(transcript[transcript.length - 1]?.id).toBe(`msg-${total - 1}`);

    // Clamps non-positive caps safely to 1 message.
    const clamped = appendBoundedPilotMessage(transcript, makeMessage(999), 0);
    expect(clamped).toHaveLength(1);
    expect(clamped[0]?.id).toBe('msg-999');
  });

  it('caps retained DOM messages across prompts, errors, and analyze outcomes and preserves transcript across collapse/reopen', async () => {
    const user = userEvent.setup();
    let turnCounter = 0;
    vi.mocked(api.askAutopilot).mockImplementation(async (prompt) => {
      turnCounter += 1;
      return {
        configured: true,
        mode: 'enabled',
        answer: `Reply #${turnCounter} for ${prompt}`,
        model_used: 'gpt-4o-mini',
        escalated_to_deep: false,
        steps_taken: 1,
        audit_seq: turnCounter,
        decision_status: 'advisory',
      };
    });
    vi.mocked(api.runAutopilotDecide).mockResolvedValue({
      prescription: {
        ...SAMPLE_PRESCRIPTIONS[0]!,
        prescription_id: 'rx-analyze-cap',
        title: 'Analyze cap verification',
      },
      executed_tier1: [],
      blocked_cards: [],
      suppressed_by_maintenance: false,
    });

    function PilotHarness() {
      const [open, setOpen] = React.useState(true);
      return (
        <PilotWidget
          workspace="admin"
          isAdmin
          autopilotStatus={CONFIGURED_AUTOPILOT_STATUS}
          activeViewLabel="Overview"
          attachedTarget={null}
          open={open}
          onOpenChange={setOpen}
          onClearAttachedTarget={vi.fn()}
          onAfterAction={vi.fn()}
          csrfToken="csrf-admin"
          locale="en"
        />
      );
    }

    render(<PilotHarness />);
    const panel = await screen.findByRole('region', { name: 'Pilot' });

    const turns = Math.ceil(PILOT_TRANSCRIPT_MAX_MESSAGES / 2) + 3;
    const input = within(panel).getByRole('textbox');
    const form = input.closest('form');
    expect(form).not.toBeNull();

    for (let i = 1; i <= turns; i += 1) {
      fireEvent.change(input, { target: { value: `Prompt #${i}` } });
      fireEvent.submit(form!);
      await within(panel).findByText(`Reply #${i} for Prompt #${i}`);
    }

    // Trigger an error message append as well.
    vi.mocked(api.askAutopilot).mockRejectedValueOnce(new Error('network down'));
    fireEvent.change(input, { target: { value: 'Prompt error check' } });
    fireEvent.submit(form!);
    await within(panel).findByText(t('pilot.no_answer', undefined, 'en'));

    // Trigger an analyze outcome append as well.
    await user.click(within(panel).getByRole('button', { name: 'Analyze' }));
    await within(panel).findByText(/Analyze cap verification \(rx-analyze-cap\)/);

    const messageNodes = panel.querySelectorAll('[data-pilot-message-id]');
    expect(messageNodes).toHaveLength(PILOT_TRANSCRIPT_MAX_MESSAGES);
    expect(within(panel).queryByText('Prompt #1')).toBeNull();
    expect(within(panel).queryByText('Reply #1 for Prompt #1')).toBeNull();
    expect(within(panel).getByText(`Reply #${turns} for Prompt #${turns}`)).toBeInTheDocument();
    expect(scrollIntoViewSpy).toHaveBeenCalledWith({ behavior: 'smooth' });

    // Type an unsent draft, collapse widget, and reopen: both bounded transcript and draft survive.
    fireEvent.change(input, { target: { value: 'unsent draft across collapse' } });
    expect(input).toHaveValue('unsent draft across collapse');

    scrollIntoViewSpy.mockClear();
    await user.click(
      within(panel).getByRole('button', { name: t('pilot.close', undefined, 'en') }),
    );
    expect(screen.queryByRole('region', { name: 'Pilot' })).toBeNull();
    expect(scrollIntoViewSpy).not.toHaveBeenCalled();

    // Reopen widget: bounded transcript and unsent draft are preserved and scrolled into view.
    await user.click(screen.getByRole('button', { name: t('pilot.open', undefined, 'en') }));
    const reopenedPanel = await screen.findByRole('region', { name: 'Pilot' });
    expect(reopenedPanel.querySelectorAll('[data-pilot-message-id]')).toHaveLength(
      PILOT_TRANSCRIPT_MAX_MESSAGES,
    );
    expect(
      within(reopenedPanel).getByText(/Analyze cap verification \(rx-analyze-cap\)/),
    ).toBeInTheDocument();
    expect(within(reopenedPanel).getByRole('textbox')).toHaveValue('unsent draft across collapse');
    expect(scrollIntoViewSpy).toHaveBeenCalledWith({ behavior: 'smooth' });
  });

  it('does not re-sort unchanged prescriptions or re-render MessageList while typing', async () => {
    const user = userEvent.setup();
    let createdAtReads = 0;
    const trackedPrescriptions: DecisionPrescription[] = SAMPLE_PRESCRIPTIONS.map((rx) => {
      const value = rx.created_at_ms;
      const clone: DecisionPrescription = { ...rx };
      Object.defineProperty(clone, 'created_at_ms', {
        enumerable: true,
        configurable: true,
        get() {
          createdAtReads += 1;
          return value;
        },
      });
      return clone;
    });
    vi.mocked(api.askAutopilot).mockResolvedValue({
      configured: true,
      mode: 'enabled',
      answer: 'Cluster is healthy.',
      model_used: 'gpt-4o-mini',
      escalated_to_deep: false,
      steps_taken: 1,
      audit_seq: 7,
      decision_status: 'advisory',
    });

    const statusWithTrackedPrescriptions = {
      ...CONFIGURED_AUTOPILOT_STATUS,
      prescriptions: trackedPrescriptions,
    };

    render(
      <PilotWidget
        workspace="admin"
        isAdmin
        autopilotStatus={statusWithTrackedPrescriptions}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );

    const panel = await screen.findByRole('region', { name: 'Pilot' });
    const input = within(panel).getByRole('textbox');

    // Seed history with one turn first.
    await user.type(input, 'status{enter}');
    await within(panel).findByText('Cluster is healthy.');
    expect(createdAtReads).toBeGreaterThan(0);

    const existingNodesBefore = Array.from(panel.querySelectorAll('[data-pilot-message-id]'));
    expect(existingNodesBefore).toHaveLength(2);

    const readsBeforeTyping = createdAtReads;
    scrollIntoViewSpy.mockClear();

    await user.type(input, 'diagnose tail latency on node-2');

    expect(input).toHaveValue('diagnose tail latency on node-2');
    expect(createdAtReads).toBe(readsBeforeTyping);
    expect(scrollIntoViewSpy).not.toHaveBeenCalled();

    const existingNodesAfter = Array.from(panel.querySelectorAll('[data-pilot-message-id]'));
    expect(existingNodesAfter).toHaveLength(2);
    expect(existingNodesAfter[0]).toBe(existingNodesBefore[0]);
    expect(existingNodesAfter[1]).toBe(existingNodesBefore[1]);

    // Toggling prescriptions drawer also must not re-sort unchanged prescriptions.
    await user.click(within(panel).getByRole('button', { name: /Suggestions/i }));
    expect(createdAtReads).toBe(readsBeforeTyping);
  });

  it('skips MessageList re-renders when props are unchanged and avoids mounting session when hidden', async () => {
    const scrollRef = React.createRef<HTMLDivElement>();
    const initialMessages: PilotMessage[] = [makeMessage(0), makeMessage(1)];
    const mapSpy = vi.spyOn(initialMessages, 'map');

    function MessageListHarness({ tick }: { tick: number }) {
      return (
        <div data-tick={tick}>
          <MessageList
            messages={initialMessages}
            loading={false}
            locale="en"
            scrollEndRef={scrollRef}
          />
        </div>
      );
    }

    const { rerender } = render(<MessageListHarness tick={1} />);
    expect(mapSpy).toHaveBeenCalledTimes(1);

    rerender(<MessageListHarness tick={2} />);
    rerender(<MessageListHarness tick={3} />);
    expect(mapSpy).toHaveBeenCalledTimes(1);
    mapSpy.mockRestore();

    // Hidden PilotWidget must not mount usePilotSession, sort prescriptions, or fetch prescriptions.
    let hiddenSortReads = 0;
    const hiddenTracked = SAMPLE_PRESCRIPTIONS.map((rx) => {
      const value = rx.created_at_ms;
      const clone: DecisionPrescription = { ...rx };
      Object.defineProperty(clone, 'created_at_ms', {
        enumerable: true,
        configurable: true,
        get() {
          hiddenSortReads += 1;
          return value;
        },
      });
      return clone;
    });
    const hidden = render(
      <PilotWidget
        workspace="user"
        isAdmin
        autopilotStatus={{
          ...CONFIGURED_AUTOPILOT_STATUS,
          prescriptions: hiddenTracked,
        }}
        activeViewLabel="Overview"
        attachedTarget={null}
        open
        onOpenChange={vi.fn()}
        onClearAttachedTarget={vi.fn()}
        onAfterAction={vi.fn()}
        csrfToken="csrf-admin"
        locale="en"
      />,
    );
    expect(hidden.container.childNodes.length).toBe(0);
    await waitFor(() => {
      expect(Object.keys(api)).not.toContain('getAutopilotPrescriptions');
    });
    expect(hiddenSortReads).toBe(0);

    // Sanity-check derivePrescriptionSnapshot ordering (newest first).
    const snapshot = derivePrescriptionSnapshot(
      SAMPLE_PRESCRIPTIONS,
      CONFIGURED_AUTOPILOT_STATUS.cards,
    );
    expect(snapshot.activePrescriptions[0]?.created_at_ms).toBeGreaterThanOrEqual(
      snapshot.activePrescriptions[1]?.created_at_ms ?? 0,
    );
  });
});
