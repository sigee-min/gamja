import { AlertCircle, CheckCircle2, RefreshCw, ShieldAlert, Stethoscope } from 'lucide-react';
import { ResourceView } from '@/components/shared/state';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { useResource } from '@/hooks/useResource';
import { getOpsDoctor } from '@/lib/api';
import { t } from '@/lib/i18n';

function DoctorSummaryTile({
  label,
  value,
  valueClassName,
}: {
  label: string;
  value: string | number;
  valueClassName: string;
}) {
  return (
    <div className="rounded-lg border border-line bg-canvas p-2.5">
      <div className="text-muted">{label}</div>
      <div className={`mt-0.5 tabular-nums font-semibold ${valueClassName}`}>{value}</div>
    </div>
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
          loading={
            <div className="py-6 text-center text-xs text-muted">{t('doctor.running')}</div>
          }
        >
          {(doctor) => (
            <div className="space-y-3">
              <div className="grid grid-cols-4 gap-2 text-center text-xs">
                <DoctorSummaryTile
                  label={t('doctor.overall')}
                  value={doctor.overall}
                  valueClassName="uppercase text-ink"
                />
                <DoctorSummaryTile
                  label={t('doctor.pass')}
                  value={doctor.passed}
                  valueClassName="tabular-nums text-ink"
                />
                <DoctorSummaryTile
                  label={t('doctor.warn')}
                  value={doctor.warned}
                  valueClassName="tabular-nums text-warn-strong"
                />
                <DoctorSummaryTile
                  label={t('doctor.fail')}
                  value={doctor.failed}
                  valueClassName="tabular-nums text-danger-strong"
                />
              </div>
              <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
                {doctor.checks.length === 0 ? (
                  <div className="py-6 text-center text-xs text-muted">{t('doctor.no_checks')}</div>
                ) : (
                  doctor.checks.map((item) => (
                    <div key={item.id} className="rounded-lg border border-line bg-surface p-3 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          {item.status === 'pass' ? (
                            <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-success" />
                          ) : item.status === 'warn' ? (
                            <AlertCircle className="h-3.5 w-3.5 shrink-0 text-warn-ink" />
                          ) : (
                            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-danger" />
                          )}
                          <span className="font-code font-semibold text-ink">{item.id}</span>
                        </div>
                        <span className="font-code text-2xs uppercase text-muted">{item.category}</span>
                      </div>
                      <div className="mt-1 text-ink">{item.summary}</div>
                      {item.remediation && (
                        <div className="mt-1 text-2xs text-muted">{item.remediation}</div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </div>
          )}
        </ResourceView>
      </div>

      <DialogFooter>
        <Button
          variant="secondary"
          size="sm"
          onClick={() => void report.reload()}
          disabled={report.refreshing}
          icon={RefreshCw}
        >
          {t('doctor.rerun')}
        </Button>
        <Button variant="primary" size="sm" onClick={onClose}>
          {t('common.close')}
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
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Stethoscope className="h-4 w-4 text-muted" />
            <span>{t('doctor.title')}</span>
          </DialogTitle>
        </DialogHeader>
        <DoctorReportPanel onClose={() => onOpenChange(false)} />
      </DialogContent>
    </Dialog>
  );
}
