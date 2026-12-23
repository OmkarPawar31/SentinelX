"use client";

import { useQuery } from "@tanstack/react-query";
import { Badge, EmptyState, ErrorState, Loading, Panel } from "../../../components/ui";
import {
  getEvaluation,
  type EvalE1Metrics,
  type EvalE2Metrics,
  type EvalE4Metrics,
  type EvalRun,
} from "../../../lib/api";

function pct(value: number | null | undefined): string {
  if (value === null || value === undefined) return "N/A";
  return `${(value * 100).toFixed(1)}%`;
}

function rate(value: number): string {
  return `${value.toLocaleString(undefined, { maximumFractionDigits: 0 })}/s`;
}

function ms(value: number | null | undefined): string {
  if (value === null || value === undefined) return "N/A";
  return `${value.toFixed(2)} ms`;
}

function Kpi({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="kpi">
      <span className="kpi-label">{label}</span>
      <span className="kpi-value">{value}</span>
      {hint && <span className="kpi-hint muted">{hint}</span>}
    </div>
  );
}

function RunMeta({ run }: { run: EvalRun }) {
  const hw = run.hardware ?? {};
  return (
    <p className="muted">
      {run.dataset_id} - seed {run.seed} - {new Date(run.generated_at).toLocaleString()} -{" "}
      {hw.cpu_count ?? "?"} CPU / {hw.python ?? "?"}
      {hw.environment === "docker" ? " (docker)" : ""}
    </p>
  );
}

function E1Panel({ run }: { run: EvalRun }) {
  const m = run.metrics as EvalE1Metrics;
  return (
    <Panel>
      <h2>E1 - Detection accuracy</h2>
      <RunMeta run={run} />
      <div className="kpi-grid">
        <Kpi label="Precision" value={pct(m.precision)} />
        <Kpi label="Recall" value={pct(m.recall)} />
        <Kpi label="F1" value={m.f1 === null ? "N/A" : m.f1.toFixed(3)} />
        <Kpi label="Coverage" value={pct(m.scenario_coverage)} />
        <Kpi
          label="TP / FP / FN"
          value={`${m.true_positives} / ${m.false_positives} / ${m.false_negatives}`}
        />
        <Kpi
          label="Unexpected alerts"
          value={`${m.related_unexpected_alerts} related`}
          hint={`${m.benign_window_unexpected_alerts} benign`}
        />
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Rule</th>
              <th scope="col" className="num">
                Expected
              </th>
              <th scope="col" className="num">
                TP
              </th>
              <th scope="col" className="num">
                FP
              </th>
              <th scope="col" className="num">
                FN
              </th>
              <th scope="col" className="num">
                Precision
              </th>
              <th scope="col" className="num">
                Recall
              </th>
              <th scope="col" className="num">
                F1
              </th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(m.per_rule).map(([ruleId, row]) => (
              <tr key={ruleId}>
                <td className="mono">{ruleId}</td>
                <td className="num">{row.expected}</td>
                <td className="num">{row.true_positives}</td>
                <td className="num">{row.false_positives}</td>
                <td className="num">{row.false_negatives}</td>
                <td className="num">{pct(row.precision)}</td>
                <td className="num">{pct(row.recall)}</td>
                <td className="num">{row.f1 === null ? "N/A" : row.f1.toFixed(3)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Scenario</th>
              <th scope="col">Type</th>
              <th scope="col">Expected rules</th>
              <th scope="col">Matched rules</th>
              <th scope="col">Detected</th>
            </tr>
          </thead>
          <tbody>
            {m.scenarios.map((scenario) => (
              <tr key={scenario.scenario_id}>
                <td className="mono">{scenario.scenario_id}</td>
                <td>{scenario.scenario_type}</td>
                <td className="mono">{scenario.expected_rule_ids.join(", ")}</td>
                <td className="mono">{scenario.matched_rule_ids.join(", ") || "-"}</td>
                <td>
                  <Badge
                    value={scenario.matched ? "matched" : "missed"}
                    kind={scenario.matched ? "status-resolved" : "severity-critical"}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function E2Panel({ run }: { run: EvalRun }) {
  const m = run.metrics as EvalE2Metrics;
  return (
    <Panel>
      <h2>E2 - Correlation value</h2>
      <RunMeta run={run} />
      <div className="kpi-grid">
        <Kpi
          label="Reduction"
          value={m.alert_to_incident_reduction === null ? "N/A" : `${m.alert_to_incident_reduction.toFixed(2)}x`}
          hint={`${m.alerts_total} alerts`}
        />
        <Kpi label="Incidents" value={m.incidents_total.toLocaleString()} />
        <Kpi label="Grouping purity" value={pct(m.grouping_purity)} />
        <Kpi
          label="Single-incident"
          value={`${m.scenarios_single_incident}/${m.scenarios_with_alerts}`}
          hint={pct(m.scenarios_single_incident_ratio)}
        />
        <Kpi label="Over-merge rate" value={pct(m.overmerge_rate)} />
        <Kpi label="Chain linked" value={m.chain_linked_to_single_incident ? "Yes" : "No"} />
      </div>
      <div className="table-wrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Incident</th>
              <th scope="col" className="num">
                Alerts
              </th>
              <th scope="col">Scenarios</th>
              <th scope="col">Dominant</th>
              <th scope="col">Purity</th>
            </tr>
          </thead>
          <tbody>
            {m.incidents.map((incident) => (
              <tr key={incident.incident_id}>
                <td className="mono">{incident.incident_id.slice(0, 8)}</td>
                <td className="num">{incident.alert_count}</td>
                <td className="mono">{incident.scenarios.join(", ") || "-"}</td>
                <td className="mono">{incident.dominant_scenario}</td>
                <td>{pct(incident.purity)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

function E4Panel({ run }: { run: EvalRun }) {
  const m = run.metrics as EvalE4Metrics;
  const rates = m.rates ?? [];
  return (
    <Panel>
      <h2>E4 - Performance</h2>
      <RunMeta run={run} />
      <div className="kpi-grid">
        <Kpi
          label="Whole pipeline p50"
          value={ms(m.whole_pipeline?.p50_alert_latency_ms)}
          hint={m.whole_pipeline ? `${m.whole_pipeline.latency_samples} samples` : undefined}
        />
        <Kpi label="Whole pipeline p95" value={ms(m.whole_pipeline?.p95_alert_latency_ms)} />
        <Kpi
          label="DB insert (median)"
          value={m.database_only_insert ? rate(m.database_only_insert.median_events_per_second) : "N/A"}
          hint={m.database_only_insert ? `${m.database_only_insert.batch_size} / batch` : undefined}
        />
        <Kpi label="Alert query" value={ms(m.query_latency_ms.alerts_list)} />
        <Kpi label="Incident query" value={ms(m.query_latency_ms.incidents_list)} />
        <Kpi label="Stats query" value={ms(m.query_latency_ms.stats_overview)} />
      </div>
      {rates.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col" className="num">Target/s</th>
                <th scope="col" className="num">Sustained/s</th>
                <th scope="col" className="num">p50 latency</th>
                <th scope="col" className="num">p95 latency</th>
                <th scope="col" className="num">Samples</th>
              </tr>
            </thead>
            <tbody>
              {rates.map((row) => (
                <tr key={row.target_events_per_second}>
                  <td className="num">{row.target_events_per_second}</td>
                  <td className="num">{row.sustained_events_per_second.toFixed(1)}</td>
                  <td className="num">{ms(row.p50_alert_latency_ms)}</td>
                  <td className="num">{ms(row.p95_alert_latency_ms)}</td>
                  <td className="num">{row.latency_samples}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Panel>
  );
}

export default function EvaluationPage() {
  const evaluation = useQuery({
    queryKey: ["evaluation"],
    queryFn: getEvaluation,
    refetchInterval: 60_000,
  });

  if (evaluation.isLoading) return <Loading label="Loading evaluation results..." />;
  if (evaluation.isError) {
    return (
      <ErrorState
        message={
          evaluation.error instanceof Error ? evaluation.error.message : "Failed to load evaluation"
        }
        onRetry={() => void evaluation.refetch()}
      />
    );
  }

  const data = evaluation.data;
  if (!data || !data.available) {
    return (
      <div className="page">
        <div className="page-head">
          <div>
            <h1>Evaluation</h1>
            <p className="muted">Latest harness results (E1 accuracy, E2 correlation, E4 performance).</p>
          </div>
        </div>
        <EmptyState
          title="No evaluation runs yet."
          hint="Run `make eval` to populate E1, E2 and E4 results."
        />
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Evaluation</h1>
          <p className="muted">Latest harness results (E1 accuracy, E2 correlation, E4 performance).</p>
        </div>
      </div>
      {data.runs.E1 && <E1Panel run={data.runs.E1} />}
      {data.runs.E2 && <E2Panel run={data.runs.E2} />}
      {data.runs.E4 && <E4Panel run={data.runs.E4} />}
    </div>
  );
}
