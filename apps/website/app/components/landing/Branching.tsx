import Link from "next/link";
import { BranchMap } from "./BranchMap";

const STEPS = [
  {
    lane: "fork",
    title: "Fork",
    text: "Creating a branch copies no data. Clean-up keeps every block that the branch still needs.",
  },
  {
    lane: "write",
    title: "Write and compare",
    text: <><code>branch diff</code> lists the keys that were added, modified or deleted in the branch.</>,
  },
  {
    lane: "merge",
    title: "Merge",
    text: <><code>--strategy fail</code> stops at a conflict. <code>prefer-branch</code> and <code>prefer-main</code> decide for one side.</>,
  },
  {
    lane: "past",
    title: "Start from the past",
    text: <>With <code>--at</code>, a branch begins at a moment that is still in the history.</>,
  },
] as const;

const CURVES = { fork: "M10 0C10 40 46 24 46 64V4000", write: "M46 0V4000", merge: "M46 0C46 40 10 24 10 64", past: "" };

export function Branching() {
  return (
    <section id="branch" className="section wrap" aria-labelledby="branch-title">
      <div className="section-head">
        <h2 id="branch-title">A branch is a second name for the same blocks.</h2>
        <p>
          Buckets, tables, vector indexes and block volumes can branch.{" "}
          <Link href="/docs/branching-time-travel/" prefetch={false}>Read the branching guide</Link>
        </p>
      </div>
      <BranchMap />
      <ol className="lanes">
        {STEPS.map(({ lane, title, text }) => (
          <li key={lane}>
            {/* Drawn from top to bottom and longer than any step. On wide screens CSS turns it to run from left to right. */}
            <svg className="lane" aria-hidden="true">
              <g>
                <path d="M10 0V4000" />
                {CURVES[lane] && <path className="lane-branch" d={CURVES[lane]} />}
                {lane === "write" && (
                  <>
                    <rect className="lane-written" x="36" y="6" width="20" height="20" rx="4" />
                    <path className="lane-plus" d="M41 16h10M46 11v10" />
                  </>
                )}
                {lane === "past" && <rect className="lane-past" x="2" y="8" width="16" height="16" />}
              </g>
            </svg>
            <div>
              <h3>{title}</h3>
              <p>{text}</p>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}
