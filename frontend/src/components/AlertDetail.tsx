"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  getAlert,
  patchAlert,
  type Alert,
  type AlertStatus,
  type EnrichmentEntry,
  type EvidenceEvent,
} from "../lib/api";
import { formatDateTime, safeText, titleCase } from "../lib/format";
import { ErrorState, Loading, SeverityBadge, StatusBadge } from "./ui";

const VERDICTS = ["true_positive", "false_positive", "benign_true_positive"] as const;

function riskKind(score: number): string {
  if (score >= 80) return "severity-critical";
  if (score >= 60) return "severity-high";
  if (score >= 40) return "severity-medium";
  return "severity-low";
}

function EvidenceRow({ event }: { event: EvidenceEvent }) {
  const process = event.process ?? {};
  const detail =
    process.cmdline || process.image || event.event_type || event.user || event.source_ip || "";
  return (
    <li className="evidence-row">
      <div className="evidence-head">
        <span className="mono">{formatDateTime(event.timestamp)}</span>
        <span className="badge badge-neutral">{titleCase(String(event.event_type ?? "event"))}</span>
        <span className="mono muted">{event.user || event.source_ip || ""}</span>
      </div>
      {detail && <div className="evidence-detail mono">{safeText(String(detail))}</div>}
      {event.raw && <pre className="raw">{safeText(event.raw)}</pre>}
    </li>
  );
}

function Enrichment({ data }: { data?: Record<string, EnrichmentEntry> }) {
  if (!data || Object.keys(data).length === 0) {
    return <p className="muted">No enrichment.</p>;
  }
  return (
    <ul className="kv-list">
      {Object.entries(data).map(([ip, entry]) => (
        <li key={ip}>
          <span className="mono">{ip}</span>
          <span className="muted">
            {" "}
            - geo {entry.status?.geoip ?? "unavailable"} - feeds {entry.status?.feeds ?? "unavailable"}
          </span>
          {entry.geo?.country && (
            <span className="muted">
              {" "}
              - {entry.geo.country}
              {entry.geo.asn ? ` - AS${entry.geo.asn}` : ""}
              {entry.geo.org ? ` - ${entry.geo.org}` : ""}
            </span>
          )}
          {entry.feeds && entry.feeds.length > 0 && (
            <span className="feed-tag"> - {entry.feeds.map((feed) => feed.source).join(", ")}</span>
          )}
        </li>
      ))}
    </ul>
  );
}

export function AlertDetail({
  alertId,
  canWrite,
  onClose,
}: {
  alertId: string;
  canWrite: boolean;
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["alert", alertId],
    queryFn: () => getAlert(alertId),
    refetchInterval: 5_000,
  });

  const [status, setStatus] = useState<AlertStatus>("new");
  const [verdict, setVerdict] = useState<string>("");
  const [note, setNote] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const dirty = useRef(false);
  const syncedId = useRef<string | null>(null);

  useEffect(() => {
    if (!data) return;
    if (syncedId.current !== alertId) {
      syncedId.current = alertId;
      dirty.current = false;
      setStatus(data.status);
      setVerdict(data.verdict ?? "");
      return;
    }
    if (!dirty.current) {
      setStatus(data.status);
      setVerdict(data.verdict ?? "");
    }
  }, [alertId, data]);

  const save = useMutation({
    mutationFn: () =>
      patchAlert(alertId, {
        status,
        verdict: verdict || null,
        note: note.trim() || undefined,
      }),
    onSuccess: (updated: Alert) => {
      setNote("");
      setFormError(null);
      dirty.current = false;
      setStatus(updated.status);
      setVerdict(updated.verdict ?? "");
      queryClient.setQueryData(["alert", alertId], updated);
      void queryClient.invalidateQueries({ queryKey: ["alerts"] });
      void queryClient.invalidateQueries({ queryKey: ["stats", 24] });
    },
    onError: (err: unknown) => {
      setFormError(err instanceof Error ? err.message : "Update failed");
    },
  });

  function onSave() {
    if (status === "resolved" && !verdict) {
      setFormError("A verdict is required to resolve an alert.");
      return;
    }
    setFormError(null);
    save.mutate();
  }

  return (
    <aside className="detail" aria-label="Alert detail">
      <div className="detail-head">
        <h2>Alert detail</h2>
        <button type="button" className="btn btn-ghost" onClick={onClose}>
          Close
        </button>
      </div>

      {isLoading && <Loading label="Loading alert..." />}
      {isError && (
        <ErrorState
          message={error instanceof Error ? error.message : "Failed to load alert"}
          onRetry={() => void refetch()}
        />
      )}
      {data && (
        <div className="detail-body">
          <div className="detail-title">
            <h3>{data.title}</h3>
            <div className="tag-row">
              <SeverityBadge severity={data.severity} />
              <StatusBadge status={data.status} />
              {data.verdict && <span className="badge badge-neutral">{titleCase(data.verdict)}</span>}
            </div>
          </div>

          <dl className="facts">
            <div>
              <dt>Rule</dt>
              <dd className="mono">
                {data.rule_id} <span className="muted">v{data.rule_version}</span>
              </dd>
            </div>
            <div>
              <dt>First seen</dt>
              <dd>{formatDateTime(data.first_event_at)}</dd>
            </div>
            <div>
              <dt>Last seen</dt>
              <dd>{formatDateTime(data.last_event_at)}</dd>
            </div>
            <div>
              <dt>Events</dt>
              <dd>{data.event_count ?? 0}</dd>
            </div>
            <div>
              <dt>User</dt>
              <dd className="mono">{data.entities?.user ?? "-"}</dd>
            </div>
            <div>
              <dt>Source IP</dt>
              <dd className="mono">{data.entities?.source_ip ?? "-"}</dd>
            </div>
            <div>
              <dt>Host</dt>
              <dd className="mono">{data.entities?.hostname ?? "-"}</dd>
            </div>
            <div>
              <dt>Incident</dt>
              <dd>
                {data.incident_id ? (
                  <Link href={`/incidents/${encodeURIComponent(data.incident_id)}`}>
                    {data.incident_id.slice(0, 12)}...
                  </Link>
                ) : (
                  "-"
                )}
              </dd>
            </div>
          </dl>

          {data.risk && (
            <section className="detail-section">
              <h4>
                Risk score{" "}
                <span className={`badge ${riskKind(data.risk.score)}`}>{data.risk.score}/100</span>
              </h4>
              <ul className="factor-list">
                {(data.risk.factors ?? []).map((factor, index) => (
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
          )}

          {data.attack && data.attack.length > 0 && (
            <section className="detail-section">
              <h4>ATT&amp;CK</h4>
              <ul className="kv-list">
                {data.attack.map((tag, index) => (
                  <li key={index}>
                    <span className="mono">{tag.technique_id ?? tag.technique ?? "-"}</span>
                    <span className="muted"> - {titleCase(tag.tactic ?? "")}</span>
                    {tag.rationale && <span className="muted"> - {tag.rationale}</span>}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <section className="detail-section">
            <h4>Enrichment</h4>
            <Enrichment data={data.enrichment} />
          </section>

          <section className="detail-section">
            <h4>Evidence ({data.evidence_snapshot?.length ?? 0})</h4>
            {data.evidence_snapshot && data.evidence_snapshot.length > 0 ? (
              <ul className="evidence-list">
                {data.evidence_snapshot.map((event, index) => (
                  <EvidenceRow key={event.event_id ?? index} event={event} />
                ))}
              </ul>
            ) : (
              <p className="muted">No evidence snapshot stored.</p>
            )}
          </section>

          {canWrite && (
            <section className="detail-section triage">
              <h4>Triage</h4>
              <div className="triage-grid">
                <label>
                  Status
                  <select
                    value={status}
                    onChange={(event) => {
                      dirty.current = true;
                      setStatus(event.target.value as AlertStatus);
                    }}
                  >
                    <option value="new">New</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                  </select>
                </label>
                <label>
                  Verdict
                  <select
                    value={verdict}
                    onChange={(event) => {
                      dirty.current = true;
                      setVerdict(event.target.value);
                    }}
                  >
                    <option value="">-</option>
                    {VERDICTS.map((option) => (
                      <option key={option} value={option}>
                        {titleCase(option)}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
              <label>
                Note
                <textarea
                  value={note}
                  onChange={(event) => setNote(event.target.value)}
                  rows={2}
                  maxLength={2000}
                  placeholder="Optional note for the audit trail"
                />
              </label>
              <button
                type="button"
                className="btn btn-primary"
                onClick={onSave}
                disabled={save.isPending}
              >
                {save.isPending ? "Saving..." : "Save changes"}
              </button>
              {formError && (
                <p className="error" role="alert">
                  {formError}
                </p>
              )}
            </section>
          )}

          {data.notes && data.notes.length > 0 && (
            <section className="detail-section">
              <h4>Notes</h4>
              <ul className="note-list">
                {data.notes.map((entry, index) => (
                  <li key={index}>
                    <span className="mono muted">{formatDateTime(entry.ts)} - {entry.author}</span>
                    <p>{safeText(entry.text)}</p>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}
    </aside>
  );
}
