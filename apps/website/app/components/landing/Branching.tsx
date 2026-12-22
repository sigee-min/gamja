import Link from "next/link";
import { Command } from "./Command";

const STEPS = [
  {
    lane: "fork",
    title: "Fork",
    text: "Only the pointer to the data is cloned, so nothing is copied. Clean-up keeps every block the branch still needs.",
    command: 'gamja --output json branch create exp-rag --include s3:docs --addr "$GAMJA_ADDR"',
  },
  {
    lane: "write",
    title: "Write and compare",
    text: "Changes land in a layer of their own and main stays as it is. The diff lists the keys that were added, modified or deleted.",
    command: 'gamja --output json branch diff exp-rag --addr "$GAMJA_ADDR"',
  },
  {
    lane: "merge",
    title: "Merge",
    text: <>With <code>fail</code>, a conflict stops the merge. <code>prefer-branch</code> and <code>prefer-main</code> decide for one side.</>,
    command: 'gamja --output json branch merge exp-rag --strategy fail --addr "$GAMJA_ADDR"',
  },
  {
    lane: "past",
    title: "Start from the past",
    text: "A branch can also begin at a moment that is still in the history, here with a table.",
    command: 'gamja --output json branch create audit-snap --at 2026-01-15T12:00:00Z --include table:rag_docs --addr "$GAMJA_ADDR"',
  },
] as const;

const CURVES = { fork: "M10 0C10 40 46 24 46 64", write: "", merge: "M46 0C46 40 10 24 10 64", past: "" };

export function Branching() {
  return (
    <section id="branch" className="section wrap branching" aria-labelledby="branch-title">
      <div className="section-head">
        <h2 id="branch-title">A branch is a second name for the same blocks.</h2>
        <p>
          Buckets, tables, vector indexes and block volumes can branch.{" "}
          <Link href="/docs/branching-time-travel/" prefetch={false}>Read the branching guide</Link>
        </p>
      </div>
      <ol className="lanes">
        {STEPS.map(({ lane, title, text, command }) => (
          <li key={lane} data-lane={lane}>
            <div className="lane" aria-hidden="true">
              <svg>
                <line x1="10" x2="10" y2="100%" />
                {CURVES[lane] && <path className="lane-branch" d={CURVES[lane]} />}
                {lane === "fork" && <line className="lane-branch" x1="46" x2="46" y1="63" y2="100%" />}
                {lane === "write" && (
                  <>
                    <line className="lane-branch" x1="46" x2="46" y2="100%" />
                    <rect className="lane-written" x="36" y="6" width="20" height="20" rx="4" />
                    <path className="lane-plus" d="M41 16h10M46 11v10" />
                  </>
                )}
                {lane === "past" && <rect className="lane-past" x="2" y="8" width="16" height="16" />}
              </svg>
            </div>
            <div>
              <h3>{title}</h3>
              <p>{text}</p>
              <Command>{command}</Command>
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}
