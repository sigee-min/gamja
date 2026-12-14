import { t } from '@/lib/i18n';
import { Button } from '@/components/ui/button';

export function Pager({
  page,
  next,
  go,
}: {
  page?: string;
  next?: string;
  go: (value?: string) => void;
}) {
  return page || next ? (
    <div className="flex gap-2">
      {page && <Button onClick={() => go()}>{t('pagination.first')}</Button>}
      {next && <Button onClick={() => go(next)}>{t('pagination.next')}</Button>}
    </div>
  ) : null;
}
