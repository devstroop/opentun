import type { ReactNode } from "react";

export function TraceFooter({
  items,
  right,
}: {
  items: string[];
  right?: ReactNode;
}) {
  return (
    <footer className="ot-trace-footer">
      <div className="ot-trace-items">
        {items.map((item) => (
          <span key={item}>{item}</span>
        ))}
      </div>
      {right ? <div>{right}</div> : null}
    </footer>
  );
}
