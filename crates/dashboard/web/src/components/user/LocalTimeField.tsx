import { useId, useState } from 'react';
import { FormField } from '@/components/shared/FormField';
import { Input } from '@/components/ui/input';
import { utcTimestamp } from '@/lib/format';

/**
 * A moment typed in local time. The console shows every time in UTC, so the same moment stands in UTC
 * below the input. Beside other filters that line takes no height, so the row stays aligned and leaves
 * room under it. On a phone the field has its own line.
 */
export function LocalTimeField({ label, name, defaultValue = '', onChange }: {
  label: string;
  name?: string;
  defaultValue?: string;
  onChange?: (value: string) => void;
}) {
  const utcId = useId();
  const [value, setValue] = useState(defaultValue);
  return (
    <FormField label={label} className="phone:w-full">
      {(field) => (
        <div className="relative">
          <Input
            {...field}
            type="datetime-local"
            name={name}
            value={value}
            aria-describedby={utcId}
            onChange={(e) => {
              setValue(e.target.value);
              onChange?.(e.target.value);
            }}
          />
          <p id={utcId} className="absolute top-full mt-1 text-xs text-ink2 tabular-nums phone:static">
            {value && utcTimestamp(Date.parse(value))}
          </p>
        </div>
      )}
    </FormField>
  );
}
