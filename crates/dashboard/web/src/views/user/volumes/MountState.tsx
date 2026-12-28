import { StatusLabel } from '@/components/shared/StatusLabel';
import { t } from '@/lib/i18n';

export function MountState({ state }: { state: string | null | undefined }) {
  const key = (state ?? '').toLowerCase();
  return <StatusLabel state={key} label={t(`userView.mount_${key}`, state || '-')} />;
}
