"use client";

import { useQuery } from "@tanstack/react-query";
import { EmptyState, ErrorState, Loading, SeverityBadge } from "../../../components/ui";
import { listRules } from "../../../lib/api";
import { titleCase } from "../../../lib/format";

export default function RulesPage() {
  const rules = useQuery({ queryKey: ["rules"], queryFn: listRules, refetchInterval: 30_000 });
  const items = rules.data?.items ?? [];

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h1>Detection rules</h1>
          <p className="muted">Read-only YAML rule pack, loaded at startup.</p>
        </div>
      </div>

      {rules.isLoading && <Loading label="Loading rules..." />}
      {rules.isError && (
        <ErrorState
          message={rules.error instanceof Error ? rules.error.message : "Failed to load rules"}
          onRetry={() => void rules.refetch()}
        />
      )}
      {!rules.isLoading && !rules.isError && items.length === 0 && (
        <EmptyState title="No rules loaded." />
      )}

      {items.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">ID</th>
                <th scope="col">Title</th>
                <th scope="col">Type</th>
                <th scope="col">Severity</th>
                <th scope="col">Confidence</th>
                <th scope="col" className="num">
                  Version
                </th>
                <th scope="col">Enabled</th>
              </tr>
            </thead>
            <tbody>
              {items.map((rule) => (
                <tr key={rule.id}>
                  <td className="mono">{rule.id}</td>
                  <td className="cell-title">{rule.title}</td>
                  <td>{titleCase(rule.type)}</td>
                  <td>
                    <SeverityBadge severity={rule.severity} />
                  </td>
                  <td>{rule.confidence ? titleCase(rule.confidence) : "-"}</td>
                  <td className="num">{rule.version}</td>
                  <td>{rule.enabled ? "Yes" : "No"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
