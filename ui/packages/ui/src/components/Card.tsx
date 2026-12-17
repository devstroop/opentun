import type { ReactNode } from "react";

export interface CardProps {
  title?: string;
  action?: ReactNode;
  children: ReactNode;
}

export function Card({ title, action, children }: CardProps) {
  return (
    <section className="ot-card">
      {title || action ? (
        <div className="ot-card-header">
          {title ? <h2 className="ot-card-title">{title}</h2> : <span />}
          {action ? <div>{action}</div> : null}
        </div>
      ) : null}
      {children}
    </section>
  );
}
