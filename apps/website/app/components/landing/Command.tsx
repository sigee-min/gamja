/** A command. One long line may wrap between words, but never inside a flag. Lines that are already cut scroll instead. */
export function Command({ children }: { children: string }) {
  if (children.includes("\\\n")) return <pre className="command" data-lines tabIndex={0}><code>{children}</code></pre>;
  return (
    <pre className="command">
      <code>{children.split(/(\S*-\S+)/).map((part, index) => (index % 2 ? <span key={index}>{part}</span> : part))}</code>
    </pre>
  );
}
