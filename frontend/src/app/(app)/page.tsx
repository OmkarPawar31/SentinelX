"use client";

import { useQuery } from "@tanstack/react-query";
import { TrendChart } from "../../components/charts";
import { EmptyState, ErrorState, Loading, Panel } from "../../components/ui";
import { getStats, type Severity } from "../../lib/api";
import { titleCase } from "../../lib/format";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

function Kpi({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <div className="kpi">
      <span className="kpi-label">{label}</span>
      <span className="kpi-value">{value}</span>
      {hint && <span className="kpi-hint muted">{hint}</span>}
    </div>
  );
}

export default function OverviewPage() {
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({
    queryKey: ["stats", 24],
    queryFn: () => getStats(24),
    refetchInterval: 5_000,
  });

  if (isLoading) return <Loading label="Loading overview..." />;
  if (isError) {
    return (
      <ErrorState
        message={error instanceof Error ? error.message : "Failed to load overview"}
        onRetry={() => void refetch()}
      />
    );
  }
  if (!data) return <EmptyState title="No overview data yet." />;

  const severityTotal = SEVERITIES.reduce((sum, key) => sum + (data.alerts.severity[key] ?? 0), 0);
  const maxSeverity = Math.max(1, ...SEVERITIES.map((key) => data.alerts.severity[key] ?? 0));
  const maxIp = Math.max(1, ...data.top_source_ips.map((item) => item.count));
  const maxTactic = Math.max(1, ...data.top_tactics.map((item) => item.count));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Overview</h1>
          <p className="muted">
            Last {data.window_hours}h - refreshed {isFetching ? "..." : "just now"}
          </p>
        </div>
      </div>

      <div className="kpi-grid">
        <Kpi label="Events (window)" value={data.events.in_window.toLocaleString()} />
        <Kpi label="Open alerts" value={data.alerts.open.toLocaleString()} hint={`${data.alerts.in_window} in window`} />
        <Kpi label="Open incidents" value={data.incidents.open.toLocaleString()} />
        <Kpi label="Alerts (window)" value={data.alerts.in_window.toLocaleString()} />
      </div>

      <div className="grid-2">
        <Panel>
          <h2>Events over time</h2>
          <TrendChart data={data.events.per_hour} color="#4ea1ff" label="Events" />
        </Panel>
        <Panel>
          <h2>Alerts over time</h2>
          <TrendChart data={data.alerts.per_hour} color="#ff9f43" label="Alerts" />
        </Panel>
      </div>

      <div className="grid-2">
        <Panel>
          <h2>Severity breakdown</h2>
          {severityTotal === 0 ? (
            <EmptyState title="No alerts in this window." />
          ) : (
            <ul className="bar-list">
              {SEVERITIES.map((key) => {
                const count = data.alerts.severity[key] ?? 0;
                return (
                  <li key={key} className="bar-row">
                    <span className={`bar-label sev-${key}`}>{titleCase(key)}</span>
                    <span className="bar-track">
                      <span
                        className={`bar-fill sev-${key}`}
                        style={{ width: `${(count / maxSeverity) * 100}%` }}
                      />
                    </span>
                    <span className="bar-count">{count}</span>
                  </li>
                );
              })}
            </ul>
          )}
        </Panel>
        <Panel>
          <h2>Top source IPs</h2>
          {data.top_source_ips.length === 0 ? (
            <EmptyState title="No source IPs yet." />
          ) : (
            <ul className="bar-list">
              {data.top_source_ips.map((item) => (
                <li key={item.source_ip} className="bar-row">
                  <span className="bar-label mono">{item.source_ip}</span>
                  <span className="bar-track">
                    <span className="bar-fill accent" style={{ width: `${(item.count / maxIp) * 100}%` }} />
                  </span>
                  <span className="bar-count">{item.count}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>

      <Panel>
        <h2>Top tactics</h2>
        {data.top_tactics.length === 0 ? (
          <EmptyState title="No ATT&CK tactics mapped yet." />
        ) : (
          <ul className="bar-list">
            {data.top_tactics.map((item) => (
              <li key={item.tactic} className="bar-row">
                <span className="bar-label">{titleCase(item.tactic)}</span>
                <span className="bar-track">
                  <span
                    className="bar-fill warn"
                    style={{ width: `${(item.count / maxTactic) * 100}%` }}
                  />
                </span>
                <span className="bar-count">{item.count}</span>
              </li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
