import { Children, cloneElement, isValidElement, type ComponentProps, type ReactElement, type ReactNode } from "react";

type Element = ReactElement<{ children?: ReactNode; role?: string; label?: ReactNode }>;

const elements = (node: ReactNode) => Children.toArray(node).filter(isValidElement) as Element[];

/**
 * A Markdown table. On a phone every row becomes a list, and each cell carries its column name.
 * The roles keep it a table for a screen reader when CSS changes the display.
 */
export function DocTable({ children, ...props }: ComponentProps<"table">) {
  const [head, body] = elements(children);
  const columns = elements(elements(head?.props.children)[0]?.props.children);
  return (
    <div className="doc-table not-prose">
      <table role="table" {...props}>
        <thead role="rowgroup">
          <tr role="row">{columns.map((cell, index) => cloneElement(cell, { key: index, role: "columnheader" }))}</tr>
        </thead>
        <tbody role="rowgroup">
          {elements(body?.props.children).map((row, index) => (
            <tr key={index} role="row">
              {elements(row.props.children).map((cell, column) => (
                <td key={column} role="cell">
                  <span className="doc-table-name" aria-hidden="true">{columns[column]?.props.children}</span>
                  <div>{cell.props.children}</div>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
