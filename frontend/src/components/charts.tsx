"use client";

import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { formatHour } from "../lib/format";

export type Bucket = { hour: string; count: number };

export function TrendChart({
  data,
  color,
  label,
}: {
  data: Bucket[];
  color: string;
  label: string;
}) {
  if (data.length === 0) {
    return <div className="chart-empty muted">No data in this window.</div>;
  }
  return (
    <div className="chart">
      <ResponsiveContainer width="100%" height={220}>
        <AreaChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: -16 }}>
          <defs>
            <linearGradient id={`grad-${label.replace(/\s+/g, "-")}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor={color} stopOpacity={0.5} />
              <stop offset="95%" stopColor={color} stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid stroke="#23314d" strokeDasharray="3 3" vertical={false} />
          <XAxis
            dataKey="hour"
            tickFormatter={formatHour}
            stroke="#9fb0c9"
            fontSize={11}
            tickLine={false}
            axisLine={false}
            minTickGap={24}
          />
          <YAxis
            stroke="#9fb0c9"
            fontSize={11}
            tickLine={false}
            axisLine={false}
            allowDecimals={false}
            width={40}
          />
          <Tooltip
            contentStyle={{
              background: "#0f1726",
              border: "1px solid #23314d",
              borderRadius: 8,
              color: "#e6edf7",
              fontSize: 12,
            }}
            labelFormatter={(value) => formatHour(String(value))}
            formatter={(value) => [String(value), label]}
          />
          <Area
            type="monotone"
            dataKey="count"
            stroke={color}
            strokeWidth={2}
            fill={`url(#grad-${label.replace(/\s+/g, "-")})`}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
