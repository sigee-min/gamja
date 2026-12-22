/** The example behind the branch diagram: 72 positions, and the block that each position points to. */
export const COLUMNS = 12;
export const ROWS = 6;
export const TOTAL = COLUMNS * ROWS;

export type Cell = { block: number; kind: "shared" | "written" | "kept" };

/** The same positions before and after a few writes. A write takes a new block and leaves the old one alone. */
export function writeTo(positions: readonly number[]) {
  const before: Cell[] = [];
  const after: Cell[] = [];
  for (let position = 0; position < TOTAL; position++) {
    const write = positions.indexOf(position);
    before.push({ block: position + 1, kind: write < 0 ? "shared" : "kept" });
    after.push(write < 0 ? { block: position + 1, kind: "shared" } : { block: TOTAL + write + 1, kind: "written" });
  }
  return { before, after };
}
