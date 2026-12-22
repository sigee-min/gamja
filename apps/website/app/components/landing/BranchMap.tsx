"use client";

import { useState } from "react";
import { COLUMNS, ROWS, TOTAL, writeTo, type Cell } from "../../../lib/blocks";
import { Command } from "./Command";

type Side = { name: string; branch: string; state: string; cells: readonly Cell[] };

type View = {
  id: string;
  label: string;
  /** The state in words: shown beside the maps and read out when it changes. */
  words: string;
  numbers: readonly (readonly [value: number, label: string])[];
  command: string;
  sides: readonly [Side, Side?];
  key: Partial<Record<Cell["kind"], string>>;
};

const BRANCH_WRITES = [16, 17, 30, 43, 44];
const LATER_WRITES = [9, 21, 22, 38, 50, 51, 52, 65];
const branch = writeTo(BRANCH_WRITES);
const later = writeTo(LATER_WRITES);

const READ = `curl -fsS --cacert ./local-data-ca.crt \\
  --aws-sigv4 aws:amz:us-east-1:s3 \\
  --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" \\
  -H "x-gamja-branch: main" \\
`;

export const VIEWS: readonly [View, ...View[]] = [
  {
    id: "prod",
    label: "prod only",
    words: "The five interfaces read and write one set of blocks through its root pointer. There is no branch yet.",
    numbers: [[TOTAL, "blocks in prod"], [0, "in a branch"], [TOTAL, "blocks stored"]],
    command: `${READ}  https://localhost/docs/dr-runbook.pdf`,
    sides: [{ name: "prod", branch: "main", state: "root pointer", cells: writeTo([]).before }],
    key: { shared: "block of prod" },
  },
  {
    id: "exp",
    label: "branch: exp",
    words: "The branch is a second root pointer to the same blocks. A write in exp takes a new block, and prod keeps its own.",
    numbers: [
      [TOTAL - BRANCH_WRITES.length, "blocks shared"],
      [BRANCH_WRITES.length, "written in exp"],
      [TOTAL + BRANCH_WRITES.length, "blocks stored"],
    ],
    command: `gamja --output json branch create exp-rag --include s3:docs --addr "$GAMJA_ADDR"
gamja --output json branch diff exp-rag --addr "$GAMJA_ADDR"
gamja --output json branch merge exp-rag --strategy fail --addr "$GAMJA_ADDR"`,
    sides: [
      { name: "prod", branch: "main", state: "root pointer", cells: branch.before },
      { name: "exp", branch: "exp-rag", state: "root pointer", cells: branch.after },
    ],
    key: { shared: "same block in both", written: "written in exp", kept: "only in prod" },
  },
  {
    id: "past",
    label: "5 minutes ago",
    words: "prod as it was five minutes ago, read-only. Blocks that were replaced since then are kept, and this view reads them.",
    numbers: [
      [TOTAL - LATER_WRITES.length, "blocks shared"],
      [LATER_WRITES.length, "old blocks kept"],
      [TOTAL + LATER_WRITES.length, "blocks stored"],
    ],
    command: `${READ}  -H "x-gamja-as-of: $AS_OF_MS" \\\n  https://localhost/docs/dr-runbook.pdf`,
    sides: [
      { name: "prod", branch: "main", state: "now", cells: later.after },
      { name: "prod", branch: "main", state: "5 minutes ago", cells: later.before },
    ],
    key: { shared: "same block in both", written: "written since", kept: "old version" },
  },
];

const INTERFACES = [
  ["S3", "HTTPS"],
  ["Files", "NFSv4.0, WebDAV"],
  ["Volumes", "CSI block"],
  ["Tables", "DynamoDB JSON"],
  ["Vectors", "dense, BM25"],
] as const;

function BlockMap({ name, branch, state, cells }: Side) {
  return (
    <div className="map-side">
      <p className="map-pointer"><b>{name}</b><code>branch {branch}</code><span>{state}</span></p>
      <div className="blocks">
        {cells.map(({ block, kind }, position) => <span key={position} data-kind={kind}>{block}</span>)}
      </div>
    </div>
  );
}

/** Every line joins one row of both maps, or one column where the maps stand below each other. */
function Shared({ count }: { count: number }) {
  const at = (index: number, of: number) => `${((index + 0.5) / of) * 100}%`;
  return (
    <div className="map-shared">
      <svg>
        {Array.from({ length: ROWS }, (_, row) => <line key={row} x2="100%" y1={at(row, ROWS)} y2={at(row, ROWS)} />)}
      </svg>
      <svg>
        {Array.from({ length: COLUMNS }, (_, column) => <line key={column} y2="100%" x1={at(column, COLUMNS)} x2={at(column, COLUMNS)} />)}
      </svg>
      <span>{count} shared</span>
    </div>
  );
}

export function BranchMap({ views = VIEWS }: { views?: readonly [View, ...View[]] }) {
  const [selected, select] = useState("exp");
  const [changed, setChanged] = useState(false);
  const view = views.find(({ id }) => id === selected) ?? views[0];
  const [first, second] = view.sides;

  return (
    <div className="branch-map">
      <div className="map-head">
        <fieldset className="segments">
          <legend className="sr-only">Show in the diagram</legend>
          {views.map(({ id, label }) => (
            <label key={id}>
              <input
                type="radio"
                name="view"
                value={id}
                checked={view.id === id}
                onChange={() => {
                  setChanged(true);
                  select(id);
                }}
              />
              <span>{label}</span>
            </label>
          ))}
        </fieldset>
        <p>An example with {TOTAL} blocks. Each cell shows the number of the block it points to.</p>
      </div>
      <div
        className="map-picture"
        role="img"
        aria-label={`${INTERFACES.map(([name]) => name).join(", ")} read and write the blocks of ${view.sides.map((side) => `${side?.name} (branch ${side?.branch}, ${side?.state})`).join(" and ")}. ${view.numbers.map(([value, label]) => `${value} ${label}`).join(", ")}.`}
      >
        <div className="map-interfaces">
          {INTERFACES.map(([name, protocol]) => <p key={name}><b>{name}</b><span>{protocol}</span></p>)}
        </div>
        <div key={view.id} className={changed ? "map-sides changed" : "map-sides"}>
          <BlockMap {...first} />
          {second && <Shared count={view.numbers[0][0]} />}
          {second && <BlockMap {...second} />}
        </div>
        <p className="map-key">
          {Object.entries(view.key).map(([kind, text]) => <span key={kind}><i className="blocks"><span data-kind={kind} /></i>{text}</span>)}
        </p>
      </div>
      <div className="map-facts">
        <p aria-live="polite">{view.words}</p>
        <dl>
          {view.numbers.map(([value, label], index) => (
            <div key={index}>
              <dt>{label}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
        <Command>{view.command}</Command>
      </div>
    </div>
  );
}
