import type { ReactNode } from "react";

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="ot-empty">
      <div style={{ fontWeight: 600, color: "var(--ot-ink-secondary)" }}>{title}</div>
      {description ? <div style={{ fontSize: 13 }}>{description}</div> : null}
      {action ? <div style={{ marginTop: 4 }}>{action}</div> : null}
    </div>
  );
}
