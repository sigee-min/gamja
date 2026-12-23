import type * as React from 'react';
import { Check, Copy } from 'lucide-react';
import { FormField } from '@/components/shared/FormField';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Switch } from '@/components/ui/switch';
import { t } from '@/lib/i18n';

interface TextFieldProps extends Omit<React.ComponentProps<typeof Input>, 'onChange'> {
  label: string;
  error?: string | null;
  onChange?: (value: string) => void;
}

/** One text setting of a sign-in provider. */
export function TextField({ label, error, onChange, ...input }: TextFieldProps) {
  return (
    <FormField label={label} error={error}>
      {(control) => (
        <Input
          {...control}
          onChange={(event) => onChange?.(event.target.value)}
          className="font-code"
          {...input}
        />
      )}
    </FormField>
  );
}

/** An address the operator has to enter at the identity provider. */
export function CopyField({
  label,
  value,
  copied,
  onCopy,
}: {
  label: string;
  value: string;
  copied: boolean;
  onCopy: () => void;
}) {
  return (
    <FormField label={label}>
      {(control) => (
        <div className="flex items-center gap-2">
          <Input {...control} readOnly value={value} className="bg-bg font-code" />
          <Button
            onClick={onCopy}
            icon={copied ? Check : Copy}
            aria-label={t('deliverySecurity.copy', { name: label })}
          >
            {t('user.copy')}
          </Button>
        </div>
      )}
    </FormField>
  );
}

export function ProviderSwitch({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  hint: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (enabled: boolean) => void;
}) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div>
        <div className="text-sm font-medium">{label}</div>
        <p className="text-sm text-ink3">{hint}</p>
      </div>
      <Switch
        checked={checked}
        disabled={disabled}
        onCheckedChange={onChange}
        aria-label={label}
        className="mt-1"
      />
    </div>
  );
}
