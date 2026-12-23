"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { useParams } from "next/navigation";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { EmptyState, ErrorState, Loading, SeverityBadge, StatusBadge } from "../../../../components/ui";
import {
  getIncident,
  getTimeline,
  me,
  patchIncident,
  type IncidentStatus,
  type TimelineItem,
} from "../../../../lib/api";
import { formatDateTime, safeText, titleCase } from "../../../../lib/format";

function riskKind(score: number): string {
  if (score >= 80) return "severity-critical";
  if (score >= 60) return "severity-high";
  if (score >= 40) return "severity-medium";
  return "severity-low";
}

function TimelineEntry({ item }: { item: TimelineItem }) {
  if (item.kind === "alert" && item.alert) {
    const alert = item.alert;
    return (
      <li className="timeline-item timeline-alert">
        <span className="timeline-dot" aria-hidden="true" />
        <div className="timeline-content">
          <div className="timeline-head">
            <span className="mono muted">{formatDateTime(item.timestamp)}</span>
            <span className="badge badge-neutral">alert</span>
            <span className="mono">{alert.rule_id}</span>
            {alert.severity && <SeverityBadge severity={alert.severity} />}
          </div>
          <p className="timeline-title">{alert.title}</p>
        </div>
      </li>
    );
  }
  const event = item.event ?? {};
  const process = event.process ?? {};
  return (
    <li className="timeline-item">
      <span className="timeline-dot" aria-hidden="true" />
      <div className="timeline-content">
        <div className="timeline-head">
          <span className="mono muted">{formatDateTime(item.timestamp)}</span>
          <span className="badge badge-neutral">{titleCase(String(event.event_type ?? "event"))}</span>
          <span className="mono">{event.user || event.source_ip || event.hostname || ""}</span>
        </div>
        {(process.image || process.cmdline) && (
          <p className="timeline-detail mono">
            {safeText(process.image ?? "")} {safeText(process.cmdline ?? "")}
          </p>
        )}
        {event.raw && (
          <details className="raw-details">
            <summary>raw</summary>
            <pre className="raw">{safeText(event.raw)}</pre>
          </details>
        )}
      </div>
    </li>
  );
}

export default function IncidentDetailPage() {
  const params = useParams<{ id: string }>();
  const incidentId = params.id;
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<IncidentStatus>("open");
  const [note, setNote] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const dirty = useRef(false);
  const syncedId = useRef<string | null>(null);

  const session = useQuery({ queryKey: ["me"], queryFn: me, retry: false });
  const canWrite = session.data?.role === "analyst" || session.data?.role === "admin";

  const incident = useQuery({
    queryKey: ["incident", incidentId],
    queryFn: () => getIncident(incidentId),
    enabled: Boolean(incidentId),
    refetchInterval: 5_000,
  });

  const timeline = useInfiniteQuery({
    queryKey: ["timeline", incidentId],
    queryFn: ({ pageParam }) => getTimeline(incidentId, { limit: 100, cursor: pageParam }),
    initialPageParam: null as string | null,
    getNextPageParam: (lastPage) => lastPage.next_cursor,
    enabled: Boolean(incidentId),
    refetchInterval: 5_000,
  });

  useEffect(() => {
    const data = incident.data;
    if (!data) return;
    if (syncedId.current !== incidentId) {
      syncedId.current = incidentId;
      dirty.current = false;
      setStatus(data.status);
      return;
    }
    if (!dirty.current) setStatus(data.status);
  }, [incidentId, incident.data]);

  const save = useMutation({
    mutationFn: () => patchIncident(incidentId, { status, note: note.trim() || undefined }),
    onSuccess: (updated) => {
      setNote("");
      setFormError(null);
      dirty.current = false;
      setStatus(updated.status);
      queryClient.setQueryData(["incident", incidentId], updated);
      void queryClient.invalidateQueries({ queryKey: ["incidents"] });
      void queryClient.invalidateQueries({ queryKey: ["stats", 24] });
    },
    onError: (err: unknown) => {
      setFormError(err instanceof Error ? err.message : "Update failed");
    },
  });

  function onSave() {
    if (status === "closed" && !note.trim()) {
      setFormError("A note is required to close an incident.");
      return;
    }
    setFormError(null);
    save.mutate();
  }

  const timelineItems: TimelineItem[] = timeline.data?.pages.flatMap((page) => page.items) ?? [];

  if (incident.isLoading) return <Loading label="Loading incident..." />;
  if (incident.isError) {
    return (
      <ErrorState
        message={incident.error instanceof Error ? incident.error.message : "Failed to load incident"}
        onRetry={() => void incident.refetch()}
      />
    );
  }
  const data = incident.data;
  if (!data) return <EmptyState title="Incident not found." />;

  const score = data.risk?.score ?? 0;

  return (
    <div className="page incident-detail">
      <div className="page-head">
        <div>
          <Link href="/incidents" className="back-link">
            &larr; Incidents
          </Link>
          <h1>{data.title}</h1>
          <div className="tag-row">
            <StatusBadge status={data.status} />
            <span className={`badge ${riskKind(score)}`}>risk {score}</span>
            {(data.tactics ?? []).map((tactic) => (
              <span key={tactic} className="badge badge-neutral">
                {titleCase(tactic)}
              </span>
            ))}
          </div>
        </div>
        <button type="button" className="btn btn-ghost no-print" onClick={() => window.print()}>
          Print summary
        </button>
      </div>

      <div className="incident-layout">
        <div className="incident-col">
          <section className="panel">
            <h2>Risk</h2>
            <div className="risk-summary">
              <span className={`risk-big ${riskKind(score)}`}>{score}</span>
              <span className="muted">/100</span>
            </div>
            <ul className="factor-list">
              {(data.risk?.factors ?? []).map((factor, index) => (
                <li key={`${factor.name}-${index}`}>
                  <span className="factor-value mono">
                    {factor.value > 0 ? `+${factor.value}` : factor.value}
                  </span>
                  <span>
                    <strong>{titleCase(factor.name)}</strong>
                    <span className="muted"> - {factor.reason}</span>
                  </span>
                </li>
              ))}
            </ul>
          </section>

          <section className="panel">
            <h2>Entities</h2>
            <dl className="facts">
              <div>
                <dt>Users</dt>
                <dd className="mono">{(data.entities?.users ?? []).join(", ") || "-"}</dd>
              </div>
              <div>
                <dt>IPs</dt>
                <dd className="mono">{(data.entities?.ips ?? []).join(", ") || "-"}</dd>
              </div>
              <div>
                <dt>Techniques</dt>
                <dd className="mono">{(data.techniques ?? []).join(", ") || "-"}</dd>
              </div>
              <div>
                <dt>Linked alerts</dt>
                <dd>{data.alert_ids?.length ?? 0}</dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd>{formatDateTime(data.created_at)}</dd>
              </div>
              <div>
                <dt>Last activity</dt>
                <dd>{formatDateTime(data.last_activity)}</dd>
              </div>
            </dl>
          </section>

          {canWrite && (
            <section className="panel no-print">
              <h2>Status</h2>
              <label>
                Status
                <select
                  value={status}
                  onChange={(event) => {
                    dirty.current = true;
                    setStatus(event.target.value as IncidentStatus);
                  }}
                >
                  <option value="open">Open</option>
                  <option value="investigating">Investigating</option>
                  <option value="closed">Closed</option>
                </select>
              </label>
              <label>
                Note
                <textarea
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                  rows={3}
                  maxLength={2000}
                  placeholder={status === "closed" ? "Required to close" : "Optional note"}
                />
              </label>
              <button
                type="button"
                className="btn btn-primary"
                onClick={onSave}
                disabled={save.isPending}
              >
                {save.isPending ? "Saving..." : "Save"}
              </button>
              {formError && (
                <p className="error" role="alert">
                  {formError}
                </p>
              )}
            </section>
          )}

          {data.notes && data.notes.length > 0 && (
            <section className="panel">
              <h2>Notes</h2>
              <ul className="note-list">
                {data.notes.map((entry, index) => (
                  <li key={index}>
                    <span className="mono muted">
                      {formatDateTime(entry.ts)} - {entry.author}
                    </span>
                    <p>{safeText(entry.text)}</p>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>

        <div className="incident-col">
          <section className="panel">
            <h2>Timeline</h2>
            {timeline.isLoading && <Loading label="Loading timeline..." />}
            {timeline.isError && (
              <ErrorState
                message="Failed to load timeline"
                onRetry={() => void timeline.refetch()}
              />
            )}
            {!timeline.isLoading && !timeline.isError && timelineItems.length === 0 && (
              <EmptyState title="No timeline events." />
            )}
            {timelineItems.length > 0 && (
              <ol className="timeline">
                {timelineItems.map((item, index) => (
                  <TimelineEntry key={`${item.timestamp}-${item.kind}-${index}`} item={item} />
                ))}
              </ol>
            )}
            {timeline.hasNextPage && (
              <div className="load-more">
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => void timeline.fetchNextPage()}
                  disabled={timeline.isFetchingNextPage}
                >
                  {timeline.isFetchingNextPage ? "Loading..." : "Load more"}
                </button>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
