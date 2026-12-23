"use client";

import Link from "next/link";
import { useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { EmptyState, ErrorState, Loading, StatusBadge } from "../../../components/ui";
import { listIncidents, type Incident, type IncidentStatus } from "../../../lib/api";
import { relativeTime, titleCase } from "../../../lib/format";

function riskKind(score: number): string {
  if (score >= 80) return "severity-critical";
  if (score >= 60) return "severity-high";
  if (score >= 40) return "severity-medium";
  return "severity-low";
}

export default function IncidentsPage() {
  const [status, setStatus] = useState<IncidentStatus | "">("");

  const incidents = useInfiniteQuery({
    queryKey: ["incidents", { status }],
    queryFn: ({ pageParam }) =>
      listIncidents({ status: status || undefined, limit: 50, cursor: pageParam }),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.next_cursor,
    refetchInterval: 5_000,
  });

  const items: Incident[] = incidents.data?.pages.flatMap((page) => page.items) ?? [];

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Incidents</h1>
          <p className="muted">Alerts grouped by shared user or source IP, ranked by risk.</p>
        </div>
        <label className="inline-field">
          Status
          <select
            value={status}
            onChange={(event) => setStatus(event.target.value as IncidentStatus | "")}
          >
            <option value="">All</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="closed">Closed</option>
          </select>
        </label>
      </div>

      {incidents.isLoading && <Loading label="Loading incidents..." />}
      {incidents.isError && (
        <ErrorState
          message={incidents.error instanceof Error ? incidents.error.message : "Failed to load incidents"}
          onRetry={() => void incidents.refetch()}
        />
      )}

      {!incidents.isLoading && !incidents.isError && items.length === 0 && (
        <EmptyState title="No incidents yet." hint="Incidents appear once alerts correlate." />
      )}

      {items.length > 0 && (
        <div className="card-list">
          {items.map((incident) => {
            const score = incident.risk?.score ?? 0;
            return (
              <Link
                key={incident.incident_id}
                href={`/incidents/${encodeURIComponent(incident.incident_id)}`}
                className="incident-card"
              >
                <div className="incident-risk">
                  <span className={`badge ${riskKind(score)}`}>{score}</span>
                  <span className="muted small">risk</span>
                </div>
                <div className="incident-main">
                  <h2>{incident.title}</h2>
                  <div className="tag-row">
                    <StatusBadge status={incident.status} />
                    {(incident.tactics ?? []).slice(0, 3).map((tactic) => (
                      <span key={tactic} className="badge badge-neutral">
                        {titleCase(tactic)}
                      </span>
                    ))}
                  </div>
                  <p className="muted small">
                    {incident.alert_ids?.length ?? 0} alerts - users{" "}
                    {(incident.entities?.users ?? []).slice(0, 3).join(", ") || "-"} - IPs{" "}
                    {(incident.entities?.ips ?? []).slice(0, 3).join(", ") || "-"}
                  </p>
                </div>
                <div className="incident-meta">
                  <span className="muted small">last activity</span>
                  <span>{relativeTime(incident.last_activity)}</span>
                </div>
              </Link>
            );
          })}
          {incidents.hasNextPage && (
            <div className="load-more">
              <button
                type="button"
                className="btn btn-ghost"
                onClick={() => void incidents.fetchNextPage()}
                disabled={incidents.isFetchingNextPage}
              >
                {incidents.isFetchingNextPage ? "Loading..." : "Load more"}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
