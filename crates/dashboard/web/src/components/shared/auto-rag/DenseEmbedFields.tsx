import { FormField } from '@/components/shared/FormField';
import { Input } from '@/components/ui/input';
import { t } from '@/lib/i18n';
import type { Locale } from '@/lib/types';
import type { AutoRagFormState } from './autoRagForm';

export interface DenseEmbedFieldsProps {
  form: AutoRagFormState;
  locale: Locale;
  onPatch: (patch: Partial<AutoRagFormState>) => void;
}

export function DenseEmbedFields({
  form,
  locale,
  onPatch,
}: DenseEmbedFieldsProps) {
  return (
    <div className="space-y-3 rounded-lg border border-line bg-canvas p-3">
      <FormField label={t('autorag.provider_id', undefined, locale)} className="space-y-1">
        {({ id }) => (
          <Input
            id={id}
            required
            value={form.providerId}
            onChange={(e) => onPatch({ providerId: e.target.value })}
            placeholder="offline"
            className="font-code text-xs"
          />
        )}
      </FormField>
    </div>
  );
}
