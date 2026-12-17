import type { ReactNode } from "react";

export type BadgeTone = "ok" | "warn" | "err" | "info";

export function Badge({
  tone = "info",
  children,
}: {
  tone?: BadgeTone;
  children: ReactNode;
}) {
  return <span className={`ot-badge ot-badge--${tone}`}>{children}</span>;
}

export function StatusPill({
  tone = "info",
  children,
}: {
  tone?: BadgeTone;
  children: ReactNode;
}) {
  return (
    <span className={`ot-badge ot-badge--${tone}`}>
      <span className="ot-status-dot" aria-hidden="true" />
      {children}
    </span>
  );
}
