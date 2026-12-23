"use client";

import { useEffect, useState } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { AlertDetail } from "../../../components/AlertDetail";
import { EmptyState, ErrorState, Loading, SeverityBadge, StatusBadge } from "../../../components/ui";
import {
  listAlerts,
  me,
  type Alert,
  type AlertStatus,
  type Severity,
} from "../../../lib/api";
import { formatDateTime } from "../../../lib/format";

export default function AlertsPage() {
  const [status, setStatus] = useState<AlertStatus | "">("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [ruleInput, setRuleInput] = useState("");
  const [ruleId, setRuleId] = useState("");
  const [selected, setSelected] = useState<string | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => setRuleId(ruleInput.trim()), 300);
    return () => clearTimeout(timer);
  }, [ruleInput]);

  useEffect(() => {
    setSelected(null);
  }, [status, severity, ruleId]);

  const session = useQuery({ queryKey: ["me"], queryFn: me, retry: false });
  const canWrite = session.data?.role === "analyst" || session.data?.role === "admin";

  const alerts = useInfiniteQuery({
    queryKey: ["alerts", { status, severity, ruleId }],
    queryFn: ({ pageParam }) =>
      listAlerts({
        status: status || undefined,
        severity: severity || undefined,
        rule_id: ruleId || undefined,
        limit: 50,
        cursor: pageParam,
      }),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.next_cursor,
    refetchInterval: 5_000,
  });

  const items: Alert[] = alerts.data?.pages.flatMap((page) => page.items) ?? [];

  return (
    <div className="page page-split">
      <div className="split-main">
        <div className="page-head">
          <div>
            <h1>Alerts</h1>
            <p className="muted">Event-time detections with evidence, risk and ATT&amp;CK.</p>
          </div>
        </div>

        <div className="toolbar" role="search">
          <label>
            Status
            <select value={status} onChange={(event) => setStatus(event.target.value as AlertStatus | "")}>
              <option value="">All</option>
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
            </select>
          </label>
          <label>
            Severity
            <select
              value={severity}
              onChange={(event) => setSeverity(event.target.value as Severity | "")}
            >
              <option value="">All</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>
          <label className="grow">
            Rule
            <input
              value={ruleInput}
              onChange={(event) => setRuleInput(event.target.value)}
              placeholder="SX-001"
              inputMode="text"
            />
          </label>
        </div>

        {alerts.isLoading && <Loading label="Loading alerts..." />}
        {alerts.isError && (
          <ErrorState
            message={alerts.error instanceof Error ? alerts.error.message : "Failed to load alerts"}
            onRetry={() => void alerts.refetch()}
          />
        )}

        {!alerts.isLoading && !alerts.isError && items.length === 0 && (
          <EmptyState
            title="No alerts match these filters."
            hint="Adjust filters or replay a dataset through the agent endpoint."
          />
        )}

        {items.length > 0 && (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Rule</th>
                  <th scope="col">Title</th>
                  <th scope="col">User</th>
                  <th scope="col">Source IP</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">
                    Events
                  </th>
                </tr>
              </thead>
              <tbody>
                {items.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    className={selected === alert.alert_id ? "row-selected" : undefined}
                    onClick={() => setSelected(alert.alert_id)}
                    tabIndex={0}
                    aria-label={`Open alert ${alert.title}`}
                    onKeyDown={(event) => {
                      if (event.key === "Enter" || event.key === " ") {
                        event.preventDefault();
                        setSelected(alert.alert_id);
                      }
                    }}
                  >
                    <td className="nowrap mono">{formatDateTime(alert.first_event_at)}</td>
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="mono">{alert.rule_id}</td>
                    <td className="cell-title">{alert.title}</td>
                    <td className="mono">{alert.entities?.user ?? "-"}</td>
                    <td className="mono">{alert.entities?.source_ip ?? "-"}</td>
                    <td>
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="num">{alert.event_count ?? 0}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {alerts.hasNextPage && (
              <div className="load-more">
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => void alerts.fetchNextPage()}
                  disabled={alerts.isFetchingNextPage}
                >
                  {alerts.isFetchingNextPage ? "Loading..." : "Load more"}
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {selected && (
        <AlertDetail alertId={selected} canWrite={canWrite} onClose={() => setSelected(null)} />
      )}
    </div>
  );
}
