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
  title: string;
  steps: CycleSteps<T>;
  diagramLabel: string;
  renderDiagram: (current: T) => ReactNode;
}

export function CycleFrame<T extends CycleStepInfo>({ title, steps, diagramLabel, renderDiagram }: CycleFrameProps<T>) {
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
    <div className="my-6 overflow-hidden rounded-2xl border border-fd-border bg-[#121316] text-white not-prose">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 px-5 py-3.5">
        <div className="min-w-0">
          <div className="text-sm font-semibold text-white">{title}</div>
          <div className="mt-0.5 font-mono text-xs text-[#64d2ff]">
            Step {step + 1}/{steps.length} · {current.headline}
          </div>
        </div>
        <div className="inline-flex items-center gap-2">
          <button
            type="button"
            disabled={steps.length === 1}
            onClick={() => move(-1)}
            className="rounded-full bg-white/10 px-3 py-1.5 text-xs font-medium text-white transition-colors duration-200 hover:bg-white/20 disabled:cursor-default disabled:opacity-35"
          >
            ‹ Prev
          </button>
          <span className="min-w-[44px] text-center font-mono text-xs text-[#9a9aa2]">
            {step + 1} / {steps.length}
          </span>
          <button
            type="button"
            disabled={steps.length === 1}
            onClick={() => move(1)}
            className="rounded-full bg-white/10 px-3 py-1.5 text-xs font-medium text-white transition-colors duration-200 hover:bg-white/20 disabled:cursor-default disabled:opacity-35"
          >
            Next ›
          </button>
        </div>
      </div>

      <div className="bg-[#0a0b0d] p-5">
        <svg viewBox="0 0 880 198" className="block w-full h-auto" role="img" aria-label={diagramLabel}>
          {renderDiagram(current)}
        </svg>
      </div>

      <div className="grid grid-cols-1 border-t border-white/10 sm:grid-cols-2 lg:grid-cols-[repeat(auto-fit,minmax(10rem,1fr))]">
        {steps.map((item, idx) => {
          const isCurrent = idx === step;
          return (
            <button
              key={item.id}
              type="button"
              aria-current={isCurrent ? "step" : undefined}
              onClick={() => select(item.id)}
              className={`border-b border-white/10 px-4 py-3 text-left transition-colors duration-200 sm:border-r lg:border-b-0 last:border-r-0 ${
                isCurrent
                  ? "bg-[#2997ff]/15 text-white"
                  : "bg-transparent text-[#86868b] hover:bg-white/5 hover:text-white"
              }`}
            >
              <span className="block text-xs font-semibold text-inherit">
                {idx + 1}. {item.title}
              </span>
              <span className={`mt-1 block text-xs leading-snug ${isCurrent ? "text-[#cce6ff]" : "text-[#9a9aa2]"}`}>
                {item.summary}
              </span>
            </button>
          );
        })}
      </div>
    </div>
  );
}
