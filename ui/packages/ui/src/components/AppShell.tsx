import type { ReactNode } from "react";

export interface AppShellProps {
  title: string;
  subtitle?: string;
  mark?: string;
  headerRight?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
}

export function AppShell({
  title,
  subtitle,
  mark = "OT",
  headerRight,
  footer,
  children,
}: AppShellProps) {
  return (
    <div className="ot-shell">
      <header className="ot-header">
        <div className="ot-brand">
          <span className="ot-brand-mark" aria-hidden="true">
            {mark}
          </span>
          <span>{title}</span>
          {subtitle ? <span className="ot-brand-subtitle">{subtitle}</span> : null}
        </div>
        {headerRight ? <div>{headerRight}</div> : null}
      </header>
      <main className="ot-main">{children}</main>
      {footer ?? null}
    </div>
  );
}
