import type { ReactNode } from "react";
import { titleCase } from "../lib/format";

export function Loading({ label = "Loading..." }: { label?: string }) {
  return (
    <div className="state" role="status" aria-live="polite">
      <span className="spinner" aria-hidden="true" />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="state state-error" role="alert">
      <span>{message}</span>
      {onRetry && (
        <button type="button" className="btn btn-ghost" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="state state-empty">
      <strong>{title}</strong>
      {hint && <span className="muted">{hint}</span>}
    </div>
  );
}

export function Panel({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`panel ${className}`.trim()}>{children}</section>;
}

export function Badge({ value, kind = "neutral" }: { value: string; kind?: string }) {
  const tone = `badge badge-${kind}`;
  return <span className={tone}>{titleCase(value)}</span>;
}

export function SeverityBadge({ severity }: { severity: string }) {
  return <Badge value={severity} kind={`severity-${severity}`} />;
}

export function StatusBadge({ status }: { status: string }) {
  return <Badge value={status} kind={`status-${status}`} />;
}
