export function WebsiteMark({ className }: { className: string }) {
  return (
    <span
      aria-hidden="true"
      className={className}
      style={{
        display: "inline-block",
        backgroundColor: "currentColor",
        mask: "url(/mark.svg) center / contain no-repeat",
      }}
    />
  );
}
