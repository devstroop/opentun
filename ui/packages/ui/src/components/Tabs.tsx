export interface TabOption {
  id: string;
  label: string;
}

export function Tabs({
  tabs,
  activeId,
  onChange,
}: {
  tabs: TabOption[];
  activeId: string;
  onChange: (id: string) => void;
}) {
  return (
    <div className="ot-tabs" role="group" aria-label="View switch">
      {tabs.map((tab) => {
        const active = tab.id === activeId;
        return (
          <button
            key={tab.id}
            type="button"
            aria-pressed={active}
            className={`ot-tab ${active ? "ot-tab--active" : ""}`.trim()}
            onClick={() => onChange(tab.id)}
          >
            {tab.label}
          </button>
        );
      })}
    </div>
  );
}
