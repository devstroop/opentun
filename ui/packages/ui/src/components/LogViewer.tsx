export function LogViewer({
  lines,
  emptyLabel = "Waiting for logs...",
}: {
  lines: string[];
  emptyLabel?: string;
}) {
  return (
    <div className="ot-logs">
      {lines.length === 0 ? emptyLabel : lines.join("\n")}
    </div>
  );
}
