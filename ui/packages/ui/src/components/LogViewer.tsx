export function LogViewer({
  lines,
  emptyLabel = "Waiting for logs...",
}: {
  lines: string[];
  emptyLabel?: string;
}) {
  return (
    <div
      className="ot-logs"
      tabIndex={0}
      role="log"
      aria-label="Live log output"
      aria-live="polite"
    >
      {lines.length === 0 ? emptyLabel : lines.join("\n")}
    </div>
  );
}
