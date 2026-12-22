import type { ReactNode } from "react";

export type FlowNode = {
  title: string;
  lines: readonly string[];
  /** The step that is happening now: a thicker border and the word itself. */
  now?: boolean;
};

export function FlowBox({ title, lines, now }: FlowNode) {
  return (
    <div className="flow-box" data-now={now || undefined}>
      <b>{title}{now && <em>now</em>}</b>
      {lines.map((line) => <span key={line}>{line}</span>)}
    </div>
  );
}

/** Boxes with arrows: in a row where there is room, from top to bottom on a phone. */
export function Flow({ stages }: { stages: readonly (FlowNode | readonly FlowNode[])[] }) {
  return (
    <div className="flow">
      {stages.map((stage, index) => (
        <div key={index} className="flow-stage">
          {[stage].flat().map((node) => <FlowBox key={(node as FlowNode).title} {...(node as FlowNode)} />)}
        </div>
      ))}
    </div>
  );
}

export function DiagramFrame({ label, caption, children }: { label: string; caption: string; children: ReactNode }) {
  return (
    <figure className="diagram not-prose" aria-label={label}>
      {children}
      <figcaption>{caption}</figcaption>
    </figure>
  );
}
