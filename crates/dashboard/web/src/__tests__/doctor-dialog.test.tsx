import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DoctorDialog } from '@/components/modals/diagnostics/DoctorDialog';
import { ApiError, getOpsDoctor, getOpsPreflight } from '@/lib/api';
import type { DoctorReport } from '@/lib/types';

vi.mock('@/lib/api', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...actual,
    getOpsDoctor: vi.fn(),
    getOpsPreflight: vi.fn(),
  };
});

const report: DoctorReport = {
  generated_at_ms: 1,
  overall: 'warn',
  passed: 0,
  warned: 1,
  failed: 0,
  checks: [
    {
      id: 'nodes.reachable',
      category: 'cluster',
      status: 'warn',
      summary: 'No storage agents visible',
      remediation: 'Check storage agents',
    },
  ],
};

function deferredReport() {
  let resolve!: (value: DoctorReport) => void;
  const promise = new Promise<DoctorReport>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

describe('DoctorDialog', () => {
  beforeEach(() => {
    vi.mocked(getOpsDoctor).mockReset();
    vi.mocked(getOpsPreflight).mockReset();
  });

  it('renders Doctor results on open and rerun without waiting for preflight', async () => {
    const initial = deferredReport();
    const rerun = deferredReport();
    vi.mocked(getOpsDoctor).mockReturnValueOnce(initial.promise).mockReturnValueOnce(rerun.promise);
    vi.mocked(getOpsPreflight).mockReturnValue(new Promise(() => {}));

    render(<DoctorDialog open onOpenChange={vi.fn()} />);

    expect(screen.getByText('Running diagnostics...')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Re-run' })).toBeDisabled();
    expect(getOpsDoctor).toHaveBeenCalledTimes(1);

    await act(async () => initial.resolve(report));

    expect(screen.getByText('Passed with warnings')).toBeInTheDocument();
    expect(screen.getByText('nodes.reachable')).toBeInTheDocument();
    expect(screen.getByText('No storage agents visible')).toBeInTheDocument();
    expect(screen.getByText('Check storage agents')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Re-run' })).toBeEnabled();
    expect(getOpsPreflight).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: 'Re-run' }));
    expect(screen.getByRole('button', { name: 'Re-run' })).toBeDisabled();
    expect(getOpsDoctor).toHaveBeenCalledTimes(2);

    await act(async () => {
      rerun.resolve({
        ...report,
        overall: 'pass',
        passed: 1,
        warned: 0,
        checks: [{ ...report.checks[0], status: 'pass', summary: 'All agents visible' }],
      });
    });

    expect(screen.getByText('Everything passed')).toBeInTheDocument();
    expect(screen.getByText('All agents visible')).toBeInTheDocument();
    expect(screen.queryByText('No storage agents visible')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Re-run' })).toBeEnabled();
    expect(getOpsPreflight).not.toHaveBeenCalled();
  });

  it('preserves an empty Doctor checks array even if preflight has checks', async () => {
    vi.mocked(getOpsDoctor).mockResolvedValue({
      ...report,
      overall: 'pass',
      warned: 0,
      checks: [],
    });
    vi.mocked(getOpsPreflight).mockResolvedValue({
      generated_at_ms: 2,
      ready: false,
      checks: report.checks,
    });

    render(<DoctorDialog open onOpenChange={vi.fn()} />);

    expect(await screen.findByText('Everything passed')).toBeInTheDocument();
    expect(screen.getByText('No checks returned.')).toBeInTheDocument();
    expect(screen.queryByText('nodes.reachable')).not.toBeInTheDocument();
    expect(getOpsDoctor).toHaveBeenCalledTimes(1);
    expect(getOpsPreflight).not.toHaveBeenCalled();
  });

  it('reports Doctor failure and recovers on rerun even if preflight is unavailable', async () => {
    vi.mocked(getOpsDoctor)
      .mockRejectedValueOnce(new Error('Doctor offline'))
      .mockResolvedValueOnce(report)
      .mockRejectedValueOnce(new ApiError(403));
    vi.mocked(getOpsPreflight).mockRejectedValue(new Error('Preflight offline'));

    render(<DoctorDialog open onOpenChange={vi.fn()} />);

    expect(await screen.findByText('Could not load Diagnostics')).toBeInTheDocument();
    expect(screen.queryByText('No checks returned.')).not.toBeInTheDocument();
    expect(screen.queryByText('nodes.reachable')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Re-run' })).toBeEnabled();

    fireEvent.click(screen.getByRole('button', { name: 'Re-run' }));

    expect(await screen.findByText('nodes.reachable')).toBeInTheDocument();
    expect(screen.queryByText('Could not load Diagnostics')).not.toBeInTheDocument();
    expect(getOpsDoctor).toHaveBeenCalledTimes(2);

    fireEvent.click(screen.getByRole('button', { name: 'Re-run' }));

    const stale = await screen.findByText(/Diagnostics could not be refreshed/);
    expect(stale.parentElement).toHaveTextContent('Your account does not have permission');
    expect(screen.getByText('nodes.reachable')).toBeInTheDocument();
    expect(getOpsPreflight).not.toHaveBeenCalled();
  });

  it('returns focus to its opener, or to the page when the opener is gone', async () => {
    vi.mocked(getOpsDoctor).mockResolvedValue(report);
    const user = userEvent.setup();
    function Page({ hideOpener }: { hideOpener: boolean }) {
      const [opened, setOpened] = useState(0);
      const [open, setOpen] = useState(false);
      const show = () => {
        setOpened(opened + 1);
        setOpen(true);
      };
      return (
        <main id="main-content" tabIndex={-1}>
          {!(hideOpener && opened) && <button onClick={show}>Diagnose</button>}
          <DoctorDialog open={open} onOpenChange={setOpen} />
        </main>
      );
    }
    for (const hideOpener of [false, true]) {
      const { unmount } = render(<Page hideOpener={hideOpener} />);
      await user.click(screen.getByRole('button', { name: 'Diagnose' }));
      await user.keyboard('{Escape}');
      const target = hideOpener ? screen.getByRole('main') : screen.getByText('Diagnose');
      await waitFor(() => expect(target).toHaveFocus());
      unmount();
    }
  });

  it('aborts on close and ignores a late response after reopening', async () => {
    const initial = deferredReport();
    vi.mocked(getOpsDoctor)
      .mockReturnValueOnce(initial.promise)
      .mockResolvedValueOnce({ ...report, overall: 'pass', warned: 0, checks: [] });
    const onOpenChange = vi.fn();
    const { rerender } = render(<DoctorDialog open onOpenChange={onOpenChange} />);
    const signal = vi.mocked(getOpsDoctor).mock.calls[0][0]?.signal;
    expect(signal?.aborted).toBe(false);

    rerender(<DoctorDialog open={false} onOpenChange={onOpenChange} />);
    expect(signal?.aborted).toBe(true);
    rerender(<DoctorDialog open onOpenChange={onOpenChange} />);

    expect(await screen.findByText('Everything passed')).toBeInTheDocument();
    await act(async () => initial.resolve(report));

    expect(screen.getByText('No checks returned.')).toBeInTheDocument();
    expect(screen.queryByText('nodes.reachable')).not.toBeInTheDocument();
    expect(getOpsDoctor).toHaveBeenCalledTimes(2);
    expect(getOpsPreflight).not.toHaveBeenCalled();
  });
});
