export const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000/api/v1";

export type Role = "viewer" | "analyst" | "admin";
export type User = { username: string; role: Role };

export type Severity = "low" | "medium" | "high" | "critical";
export type AlertStatus = "new" | "investigating" | "resolved";
export type IncidentStatus = "open" | "investigating" | "closed";

export type Paginated<T> = { items: T[]; next_cursor: string | null };

export type Note = { author: string; ts: string; text: string };
export type AttackTag = {
  technique_id?: string;
  technique?: string;
  tactic?: string;
  rationale?: string;
};
export type RiskFactor = { name: string; value: number; reason: string };
export type RiskScore = { score: number; factors: RiskFactor[] };
export type AlertEntities = {
  user?: string | null;
  source_ip?: string | null;
  hostname?: string | null;
};

export type EnrichmentEntry = {
  geo?: { country?: string | null; asn?: number | string | null; org?: string | null };
  feeds?: { source: string; type: string }[];
  status?: { geoip?: string; feeds?: string };
};

export type EvidenceEvent = {
  event_id?: string;
  timestamp?: string;
  event_type?: string;
  user?: string | null;
  source_ip?: string | null;
  target_user?: string | null;
  hostname?: string | null;
  outcome?: string | null;
  process?: { image?: string | null; cmdline?: string | null; parent_image?: string | null };
  raw?: string | null;
  [key: string]: unknown;
};

export type Alert = {
  alert_id: string;
  rule_id: string;
  rule_version: number;
  title: string;
  severity: Severity;
  confidence?: string;
  status: AlertStatus;
  verdict?: string | null;
  created_at?: string;
  first_event_at?: string;
  last_event_at?: string;
  event_count?: number;
  evidence_event_ids?: string[];
  evidence_snapshot?: EvidenceEvent[];
  entities?: AlertEntities;
  attack?: AttackTag[];
  risk?: RiskScore;
  enrichment?: Record<string, EnrichmentEntry>;
  incident_id?: string | null;
  notes?: Note[];
  dataset_id?: string | null;
};

export type Incident = {
  incident_id: string;
  title: string;
  status: IncidentStatus;
  created_at?: string;
  last_activity?: string;
  alert_ids?: string[];
  entities?: { users?: string[]; ips?: string[] };
  tactics?: string[];
  techniques?: string[];
  risk?: RiskScore;
  merged_into?: string | null;
  notes?: Note[];
};

export type TimelineItem = {
  kind: "event" | "alert";
  timestamp: string;
  event?: EvidenceEvent;
  alert?: Partial<Alert>;
};

export type Stats = {
  generated_at: string;
  window_hours: number;
  events: { in_window: number; per_hour: { hour: string; count: number }[] };
  alerts: {
    open: number;
    in_window: number;
    severity: Record<Severity, number>;
    per_hour: { hour: string; count: number }[];
  };
  incidents: { open: number };
  top_source_ips: { source_ip: string; count: number }[];
  top_tactics: { tactic: string; count: number }[];
};

export type Rule = {
  id: string;
  version: number;
  enabled: boolean;
  title: string;
  type: string;
  severity: Severity;
  confidence?: string;
  description?: string;
};

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (!headers.has("Content-Type") && init.body) headers.set("Content-Type", "application/json");
  if (init.method && init.method.toUpperCase() !== "GET") {
    headers.set("X-Requested-With", "sentinelx");
  }
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: "include",
  });
  const data = (await res.json().catch(() => ({}))) as T & { detail?: string };
  if (!res.ok) {
    const detail = (data as { detail?: unknown }).detail;
    const message =
      typeof detail === "string"
        ? detail
        : res.status === 401
          ? "Not authenticated"
          : res.status === 403
            ? "Not allowed"
            : "Request failed";
    if (res.status === 401 && path !== "/auth/login" && typeof window !== "undefined") {
      window.dispatchEvent(new Event("sentinelx:unauthorized"));
    }
    throw new ApiError(message, res.status);
  }
  return data as T;
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

function query(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== "") search.set(key, String(value));
  }
  const rendered = search.toString();
  return rendered ? `?${rendered}` : "";
}

export async function login(username: string, password: string): Promise<{ ok: boolean; user: User }> {
  return apiFetch("/auth/login", { method: "POST", body: JSON.stringify({ username, password }) });
}

export async function logout(): Promise<void> {
  await apiFetch("/auth/logout", { method: "POST" });
}

export async function me(): Promise<User> {
  return apiFetch<User>("/auth/me");
}

export async function getStats(hours = 24): Promise<Stats> {
  return apiFetch<Stats>(`/stats/overview${query({ hours })}`);
}

export type AlertFilters = {
  status?: AlertStatus | "";
  severity?: Severity | "";
  rule_id?: string;
  start?: string;
  end?: string;
  limit?: number;
  cursor?: string | null;
};

export async function listAlerts(filters: AlertFilters = {}): Promise<Paginated<Alert>> {
  return apiFetch<Paginated<Alert>>(`/alerts${query(filters)}`);
}

export async function getAlert(alertId: string): Promise<Alert> {
  return apiFetch<Alert>(`/alerts/${encodeURIComponent(alertId)}`);
}

export async function patchAlert(
  alertId: string,
  body: { status?: AlertStatus; verdict?: string | null; note?: string },
): Promise<Alert> {
  return apiFetch<Alert>(`/alerts/${encodeURIComponent(alertId)}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
}

export type IncidentFilters = { status?: IncidentStatus | ""; limit?: number; cursor?: string | null };

export async function listIncidents(filters: IncidentFilters = {}): Promise<Paginated<Incident>> {
  return apiFetch<Paginated<Incident>>(`/incidents${query(filters)}`);
}

export async function getIncident(incidentId: string): Promise<Incident> {
  return apiFetch<Incident>(`/incidents/${encodeURIComponent(incidentId)}`);
}

export async function getTimeline(
  incidentId: string,
  params: { limit?: number; cursor?: string | null } = {},
): Promise<Paginated<TimelineItem>> {
  return apiFetch<Paginated<TimelineItem>>(
    `/incidents/${encodeURIComponent(incidentId)}/timeline${query(params)}`,
  );
}

export async function patchIncident(
  incidentId: string,
  body: { status?: IncidentStatus; note?: string },
): Promise<Incident> {
  return apiFetch<Incident>(`/incidents/${encodeURIComponent(incidentId)}`, {
    method: "PATCH",
    body: JSON.stringify(body),
  });
}

export async function listRules(): Promise<Paginated<Rule>> {
  return apiFetch<Paginated<Rule>>("/rules");
}

export type EvalScenario = {
  scenario_id: string;
  scenario_type: string;
  expected_rule_ids: string[];
  matched_rule_ids: string[];
  missing_rule_ids: string[];
  matched: boolean;
};

export type EvalCoverageEntry = { matched: number; total: number };

export type EvalRuleMetric = {
  expected: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
};

export type EvalPipeline = {
  linux_lines: number;
  windows_lines: number;
  parsed_events: number;
  parse_failures: number;
  events_inserted: number;
  elapsed_seconds: number;
};

export type EvalE1Metrics = {
  labels_total: number;
  expected_episodes: number;
  alerts_total: number;
  unmatched_alerts?: number;
  true_positives: number;
  false_positives: number;
  false_negatives: number;
  precision: number | null;
  recall: number | null;
  f1: number | null;
  scenario_coverage: number | null;
  related_unexpected_alerts: number;
  benign_window_unexpected_alerts: number;
  benign_window_fpr?: {
    benign_window_minutes: number;
    benign_windows: number;
    benign_windows_with_fp: number;
    benign_fp_alerts: number;
    false_positive_rate: number | null;
    false_positives_per_benign_hour: number | null;
  };
  alerts_by_rule: Record<string, number>;
  per_rule: Record<string, EvalRuleMetric>;
  coverage_by_type: Record<string, EvalCoverageEntry & { ratio?: number | null }>;
  scenarios: EvalScenario[];
  pipeline: EvalPipeline;
};

export type EvalIncidentSummary = {
  incident_id: string;
  alert_count: number;
  scenarios: string[];
  dominant_scenario: string | null;
  purity: number | null;
  overmerged?: boolean;
};

export type EvalE2Metrics = {
  alerts_total: number;
  incidents_total: number;
  alert_to_incident_reduction: number | null;
  multi_alert_incidents: number;
  grouping_purity: number | null;
  overmerged_incidents?: number;
  overmerge_rate?: number | null;
  scenarios_with_alerts: number;
  scenarios_single_incident: number;
  scenarios_single_incident_ratio: number | null;
  chain_linked_to_single_incident: boolean;
  incidents: EvalIncidentSummary[];
};

export type EvalRate = {
  target_events_per_second: number;
  repetitions: number;
  warmup_events: number;
  events_per_repetition: number;
  sustained_events_per_second: number;
  alerts_created: number;
  latency_samples: number;
  p50_alert_latency_ms: number | null;
  p95_alert_latency_ms: number | null;
};

export type EvalE4Metrics = {
  rates?: EvalRate[];
  repetitions?: number;
  events_per_repetition?: number;
  whole_pipeline?: {
    latency_samples: number;
    p50_alert_latency_ms: number | null;
    p95_alert_latency_ms: number | null;
  };
  database_only_insert?: {
    batch_size: number;
    repetitions: number;
    median_events_per_second: number;
    min_events_per_second: number;
    max_events_per_second: number;
  };
  query_latency_ms: { alerts_list: number; incidents_list: number; stats_overview: number };
  docker_limits?: Record<string, unknown>;
  events_inserted?: number;
  insert_seconds?: number;
  insert_throughput_events_per_second?: number;
  events_detected?: number;
  detection_seconds?: number;
  detection_throughput_events_per_second?: number;
  detected_alerts?: number;
  seeded_alerts?: number;
  seeded_incidents?: number;
};

export type EvalHardware = {
  platform?: string;
  python?: string;
  cpu_count?: number;
  cpu_model?: string;
  environment?: string;
};

export type EvalRun = {
  run_id: string;
  kind: "E1" | "E2" | "E4";
  generated_at: string;
  dataset_id: string;
  seed: number;
  hardware: EvalHardware;
  metrics: EvalE1Metrics | EvalE2Metrics | EvalE4Metrics;
  notes?: string;
};

export type EvaluationResponse = {
  runs: Partial<Record<"E1" | "E2" | "E4", EvalRun>>;
  available: boolean;
};

export async function getEvaluation(): Promise<EvaluationResponse> {
  const { items } = await apiFetch<{ items: EvalRun[] }>("/eval/runs");
  const runs: EvaluationResponse["runs"] = {};
  for (const run of items) {
    if (!runs[run.kind]) runs[run.kind] = run;
  }
  return { runs, available: items.length > 0 };
}
