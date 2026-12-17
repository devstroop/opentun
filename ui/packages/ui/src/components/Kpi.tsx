import type { ReactNode } from "react";

export interface KpiCardProps {
  label: string;
  value: string | number;
  meta?: string;
}

export function KpiCard({ label, value, meta }: KpiCardProps) {
  return (
    <div className="ot-kpi-card">
      <div className="ot-kpi-label">{label}</div>
      <div className="ot-kpi-value">{value}</div>
      {meta ? <div className="ot-kpi-meta">{meta}</div> : null}
    </div>
  );
}

export function KpiStrip({ children }: { children: ReactNode }) {
  return <div className="ot-kpi-strip">{children}</div>;
}
