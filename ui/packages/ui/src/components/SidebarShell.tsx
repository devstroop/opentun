import type { MouseEvent, ReactNode, Ref } from "react";

export interface NavItem {
  id: string;
  label: string;
  href?: string;
  count?: number | string;
}

export interface NavGroup {
  label: string;
  items: NavItem[];
}

export interface SidebarShellProps {
  brandTitle: string;
  brandSubtitle?: string;
  mark?: string;
  groups: NavGroup[];
  activeId: string;
  onSelect: (id: string) => void;
  sidebarFooter?: ReactNode;
  topbarTitle: string;
  topbarHeadingRef?: Ref<HTMLHeadingElement>;
  topbarRight?: ReactNode;
  children: ReactNode;
}

function isUnmodifiedPrimaryClick(e: MouseEvent<HTMLAnchorElement>): boolean {
  return !e.defaultPrevented && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey && e.button === 0;
}

export function SidebarShell({
  brandTitle,
  brandSubtitle,
  mark = "OT",
  groups,
  activeId,
  onSelect,
  sidebarFooter,
  topbarTitle,
  topbarHeadingRef,
  topbarRight,
  children,
}: SidebarShellProps) {
  return (
    <div className="ot-workspace">
      <aside className="ot-sidebar">
        <div className="ot-sidebar-top">
          <div className="ot-brand">
            <span className="ot-brand-mark" aria-hidden="true">
              {mark}
            </span>
            <div style={{ display: "flex", flexDirection: "column", lineHeight: 1.2 }}>
              <span style={{ fontSize: 14, fontWeight: 600 }}>{brandTitle}</span>
              {brandSubtitle ? (
                <span className="ot-brand-subtitle">{brandSubtitle}</span>
              ) : null}
            </div>
          </div>

          <nav aria-label="Primary navigation" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {groups.map((group) => (
              <div key={group.label} className="ot-nav-group">
                <div className="ot-nav-label">{group.label}</div>
                {group.items.map((item) => {
                  const active = item.id === activeId;
                  const className = `ot-nav-item ${active ? "ot-nav-item--active" : ""}`.trim();
                  const content = (
                    <>
                      <span>{item.label}</span>
                      {item.count !== undefined ? (
                        <span className="ot-nav-count">{item.count}</span>
                      ) : null}
                    </>
                  );
                  if (item.href) {
                    return (
                      <a
                        key={item.id}
                        href={item.href}
                        className={className}
                        onClick={(e) => {
                          if (isUnmodifiedPrimaryClick(e)) {
                            e.preventDefault();
                            onSelect(item.id);
                          }
                        }}
                        aria-current={active ? "page" : undefined}
                      >
                        {content}
                      </a>
                    );
                  }
                  return (
                    <button
                      key={item.id}
                      type="button"
                      className={className}
                      onClick={() => onSelect(item.id)}
                      aria-current={active ? "page" : undefined}
                    >
                      {content}
                    </button>
                  );
                })}
              </div>
            ))}
          </nav>
        </div>

        {sidebarFooter ? <div className="ot-sidebar-footer">{sidebarFooter}</div> : null}
      </aside>

      <div className="ot-workspace-main">
        <header className="ot-topbar">
          <h1 ref={topbarHeadingRef} tabIndex={-1} className="ot-topbar-title">
            {topbarTitle}
          </h1>
          {topbarRight ? <div style={{ display: "flex", alignItems: "center", gap: 8 }}>{topbarRight}</div> : null}
        </header>
        <main className="ot-content">{children}</main>
      </div>
    </div>
  );
}
