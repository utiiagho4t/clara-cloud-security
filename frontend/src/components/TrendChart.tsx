import { AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";

interface Point {
  day: string;
  critical: number;
  high: number;
}

function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-lg border border-hairline bg-surface-raised px-3 py-2 shadow-lg">
      <div className="mb-1 text-[11px] font-medium text-ink-muted">{label}</div>
      {payload.map((p: any) => (
        <div key={p.dataKey} className="flex items-center gap-2 text-xs">
          <span className="h-1.5 w-1.5 rounded-full" style={{ backgroundColor: p.color }} />
          <span className="text-ink-secondary capitalize">{p.dataKey}</span>
          <span className="ml-auto font-semibold text-ink">{p.value}</span>
        </div>
      ))}
    </div>
  );
}

function LegendRow() {
  return (
    <div className="flex items-center gap-4 text-xs text-ink-secondary">
      <span className="flex items-center gap-1.5">
        <span className="h-1.5 w-1.5 rounded-full bg-sev-critical" /> Critical
      </span>
      <span className="flex items-center gap-1.5">
        <span className="h-1.5 w-1.5 rounded-full bg-sev-high" /> High
      </span>
    </div>
  );
}

export function TrendChart({ data }: { data: Point[] }) {
  return (
    <div>
      <div className="mb-3 flex items-center justify-end">
        <LegendRow />
      </div>
      <ResponsiveContainer width="100%" height={200}>
        <AreaChart data={data} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
          <defs>
            <linearGradient id="fillCritical" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--c-sev-critical)" stopOpacity={0.12} />
              <stop offset="100%" stopColor="var(--c-sev-critical)" stopOpacity={0} />
            </linearGradient>
            <linearGradient id="fillHigh" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--c-sev-high)" stopOpacity={0.12} />
              <stop offset="100%" stopColor="var(--c-sev-high)" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid vertical={false} stroke="var(--c-grid)" strokeDasharray="0" />
          <XAxis
            dataKey="day"
            tickLine={false}
            axisLine={false}
            tick={{ fontSize: 11, fill: "var(--c-ink-muted)" }}
            dy={8}
          />
          <YAxis tickLine={false} axisLine={false} tick={{ fontSize: 11, fill: "var(--c-ink-muted)" }} width={24} />
          <Tooltip content={<CustomTooltip />} />
          <Area
            type="monotone"
            dataKey="critical"
            stroke="var(--c-sev-critical)"
            strokeWidth={2}
            fill="url(#fillCritical)"
            dot={false}
            activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--c-surface-raised)" }}
            animationDuration={900}
            animationEasing="ease-out"
          />
          <Area
            type="monotone"
            dataKey="high"
            stroke="var(--c-sev-high)"
            strokeWidth={2}
            fill="url(#fillHigh)"
            dot={false}
            activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--c-surface-raised)" }}
            animationDuration={900}
            animationEasing="ease-out"
            animationBegin={120}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
