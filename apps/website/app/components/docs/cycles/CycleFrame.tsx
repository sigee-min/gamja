"use client";

import { useState, type ReactNode } from "react";

export interface CycleStepInfo {
  id: string;
  title: string;
  summary: string;
  headline: string;
}

export type CycleSteps<T extends CycleStepInfo = CycleStepInfo> = readonly [T, ...T[]];

interface CycleFrameProps<T extends CycleStepInfo> {
  steps: CycleSteps<T>;
  diagramLabel: string;
  renderDiagram: (current: T) => ReactNode;
}

export function CycleFrame<T extends CycleStepInfo>({ steps, diagramLabel, renderDiagram }: CycleFrameProps<T>) {
  const [selectedId, select] = useState(steps[0].id);
  const step = Math.max(
    0,
    steps.findIndex(({ id }) => id === selectedId),
  );
  const current = steps[step];

  function move(offset: number) {
    select(steps[(step + offset + steps.length) % steps.length].id);
  }

  return (
    <div className="cycle not-prose">
      <div className="cycle-head">
        <p className="cycle-now" aria-live="polite">Step {step + 1}/{steps.length} · {current.headline}</p>
        <div>
          <button type="button" disabled={steps.length === 1} onClick={() => move(-1)}>‹ Prev</button>
          <button type="button" disabled={steps.length === 1} onClick={() => move(1)}>Next ›</button>
        </div>
      </div>
      <div className="cycle-picture" role="group" aria-label={diagramLabel}>{renderDiagram(current)}</div>
      <div className="cycle-steps">
        {steps.map((item, idx) => (
          <button
            key={item.id}
            type="button"
            aria-current={idx === step ? "step" : undefined}
            onClick={() => select(item.id)}
          >
            <b>{idx + 1}. {item.title}</b>
            <span>{item.summary}</span>
          </button>
        ))}
      </div>
    </div>
  );
}
