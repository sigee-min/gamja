/** Short facts about one thing, label above value; `code` marks a machine string. */
export function Facts({ items }: { items: (readonly [label: string, value: string, code?: boolean])[] }) {
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-3 xl:grid-cols-4">
      {items.map(([label, value, code]) => (
        <div key={label} className={code ? 'col-span-2 min-w-0' : 'min-w-0'}>
          <dt className="text-xs text-ink3">{label}</dt>
          <dd className={`tabular-nums wrap-anywhere ${code ? 'font-code' : ''}`}>{value}</dd>
        </div>
      ))}
    </dl>
  );
}
