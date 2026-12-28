import { RefreshCw } from 'lucide-react';
import { StatusLabel } from '@/components/shared/StatusLabel';
import { ResourceView } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { useController } from '@/hooks/useConsolePolling';
import { useResource } from '@/hooks/useResource';
import { getOpsDoctor } from '@/lib/api';
import { utcTimestamp } from '@/lib/format';
import { t } from '@/lib/i18n';
import type { DoctorCheckItem, DoctorReport } from '@/lib/types';

/** A check result in the shapes and words of `StatusLabel`, worst first. */
const RESULTS = {
  fail: { rank: 0, state: 'failed' },
  warn: { rank: 1, state: 'warning' },
  pass: { rank: 2, state: 'ok' },
} as const;

function CheckRow({ check }: { check: DoctorCheckItem }) {
  return (
    <li className="grid gap-x-4 gap-y-1 py-3 sm:grid-cols-[7rem_1fr]">
      <StatusLabel
        state={RESULTS[check.status].state}
        label={t(`opsView.doctor.${check.status}`)}
        className="self-start"
      />
      <div className="min-w-0 wrap-anywhere">
        <div className={check.status === 'pass' ? 'text-ink2' : 'font-semibold'}>{check.summary}</div>
        {check.remediation && <div className="text-ink2">{check.remediation}</div>}
        <div className="font-code text-xs text-ink3">{check.id}</div>
      </div>
    </li>
  );
}

function DoctorChecks({ report }: { report: DoctorReport }) {
  return (
    <>
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 border-b border-line pb-3">
        <StatusLabel
          state={RESULTS[report.overall].state}
          label={t(`opsView.doctor.overall_${report.overall}`)}
        />
        <span className="text-ink3 tabular-nums">
          {t('opsView.doctor.counts', {
            failed: report.failed,
            warned: report.warned,
            passed: report.passed,
          })}
        </span>
        <span className="text-ink3 tabular-nums">{utcTimestamp(report.generated_at_ms)}</span>
      </div>
      {report.checks.length === 0 ? (
        <p className="py-6 text-center text-ink3">{t('doctor.no_checks')}</p>
      ) : (
        <ul className="max-h-[60vh] divide-y divide-line overflow-y-auto">
          {[...report.checks]
            .sort((a, b) => RESULTS[a.status].rank - RESULTS[b.status].rank)
            .map((check) => (
              <CheckRow key={check.id} check={check} />
            ))}
        </ul>
      )}
    </>
  );
}

/** Mounted per opening, so a reopened dialog never shows the previous report. */
function DoctorReportPanel({ onClose }: { onClose: () => void }) {
  const report = useResource(getOpsDoctor, []);

  return (
    <>
      <div>
        <ResourceView
          resource={report}
          subject={t('doctor.aria')}
          loading={<p className="py-6 text-center text-ink3">{t('doctor.running')}</p>}
        >
          {(doctor) => <DoctorChecks report={doctor} />}
        </ResourceView>
      </div>

      <DialogFooter>
        <Button onClick={onClose}>{t('common.close')}</Button>
        <Button
          variant="primary"
          onClick={() => void report.reload()}
          disabled={report.refreshing}
          icon={RefreshCw}
        >
          {t('doctor.rerun')}
        </Button>
      </DialogFooter>
    </>
  );
}

export function DoctorDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const controller = useController();
  const close = () => onOpenChange(false);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t('doctor.aria')}</DialogTitle>
        </DialogHeader>
        {controller === null ? (
          <>
            <p className="text-ink2">{t('opsView.needs_controller.doctor')}</p>
            <DialogFooter>
              <Button onClick={close}>{t('common.close')}</Button>
            </DialogFooter>
          </>
        ) : (
          <DoctorReportPanel key={controller} onClose={close} />
        )}
      </DialogContent>
    </Dialog>
  );
}
