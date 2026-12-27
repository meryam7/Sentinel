import { useState, type ReactNode } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Line, LineChart, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { LucideIcon } from "lucide-react";
import { Link } from "react-router";
import { compact, number, plural, share } from "../lib/format";
import type { HeatCell, Severity } from "../lib/types";
import { SeverityLabel } from "./labels";
import { Button, Panel, Table } from "./ui";

export interface Series { key: string; name: string; color: string; dashed?: boolean }
type Row = Record<string, number | string | null>;

const TICK = { fill: "var(--muted)", fontSize: 11 };
const axes = (x: string, formatX: (v: string) => string) => [
  <CartesianGrid key="g" vertical={false} stroke="var(--line)" />,
  <XAxis key="x" dataKey={x} tickFormatter={formatX} tick={TICK} tickLine={false} axisLine={{ stroke: "var(--line-strong)" }} minTickGap={36} />,
  <YAxis key="y" tickFormatter={compact} tick={TICK} tickLine={false} axisLine={false} width={44} allowDecimals={false} />,
];

function Tip({ active, payload, label, series, formatLabel }: {
  active?: boolean; payload?: { payload: Row }[]; label?: string; series: Series[]; formatLabel: (v: string) => string;
}) {
  const row = payload?.[0]?.payload;
  if (!active || !row) return null;
  return (
    <div className="rounded-md border bg-surface px-3 py-2 text-xs shadow-lg">
      <p className="mb-1 text-muted">{formatLabel(String(label))}</p>
      {series.map((s) => (
        <p key={s.key} className="flex items-center gap-2">
          <span className="h-0.5 w-3 rounded" style={{ background: s.color }} />
          <strong className="tabular-nums">{row[s.key] == null ? "No data" : number(Number(row[s.key]))}</strong>
          <span className="text-muted">{s.name}</span>
        </p>
      ))}
    </div>
  );
}

export function ChartPanel({ title, rows, x, series, kind, formatX, formatLabel, xName, note, height = 240, reference, className }: {
  title: string; rows: Row[]; x: string; series: Series[]; kind: "stacked" | "line" | "grouped" | "area";
  formatX: (v: string) => string; formatLabel: (v: string) => string; xName: string; note?: ReactNode; height?: number;
  reference?: { x: string; label: string }; className?: string;
}) {
  const [asTable, setAsTable] = useState(false);
  const tooltip = <Tooltip content={<Tip series={series} formatLabel={formatLabel} />} isAnimationActive={false}
    cursor={kind === "line" || kind === "area" ? { stroke: "var(--line-strong)" } : { fill: "var(--line)", opacity: 0.5 }} />;
  const margin = { top: 16, right: 12, bottom: 0, left: 0 };
  return (
    <Panel title={title} className={className} actions={
      <Button variant="ghost" className="h-7 px-2 text-xs" aria-pressed={asTable} onClick={() => setAsTable(!asTable)}>
        {asTable ? "Show chart" : "Show table"}
      </Button>}>
      {series.length > 1 && !asTable && (
        <ul className="mb-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
          {series.map((s) => (
            <li key={s.key} className="flex items-center gap-1.5">
              <span className={kind === "line" ? "h-0.5 w-3.5 rounded" : "size-2.5 rounded-sm"} style={{ background: s.dashed ? `repeating-linear-gradient(90deg, ${s.color} 0 4px, transparent 4px 6px)` : s.color }} />{s.name}
            </li>
          ))}
        </ul>
      )}
      {asTable ? (
        <div className="max-h-72 overflow-y-auto">
          <Table head={[xName, ...series.map((s) => s.name)]} minWidth={360}>
            {rows.map((r) => (
              <tr key={String(r[x])}>
                <td className="whitespace-nowrap">{formatLabel(String(r[x]))}</td>
                {series.map((s) => <td key={s.key} className="tabular-nums">{r[s.key] == null ? "–" : number(Number(r[s.key]))}</td>)}
              </tr>
            ))}
          </Table>
        </div>
      ) : (
        <div style={{ height }} role="img" aria-label={`${title}. Use “Show table” to read the values.`}>
          <ResponsiveContainer width="100%" height="100%">
            {kind === "area" ? (
              <AreaChart data={rows} margin={margin}>
                {axes(x, formatX)}{tooltip}
                {series.map((s) => <Area key={s.key} dataKey={s.key} stackId="all" type="linear" stroke={s.color} strokeWidth={2} fill={s.color}
                  fillOpacity={0.55} activeDot={{ r: 4, stroke: "var(--surface)", strokeWidth: 2 }} isAnimationActive={false} />)}
              </AreaChart>
            ) : kind === "line" ? (
              <LineChart data={rows} margin={margin}>
                {axes(x, formatX)}{tooltip}
                {series.map((s) => <Line key={s.key} dataKey={s.key} stroke={s.color} strokeWidth={2} strokeDasharray={s.dashed ? "5 4" : undefined} dot={false} type="linear"
                  activeDot={{ r: 4, stroke: "var(--surface)", strokeWidth: 2 }} isAnimationActive={false} strokeLinecap="round" />)}
              </LineChart>
            ) : (
              <BarChart data={rows} margin={margin} barCategoryGap="18%" barGap={2}>
                {axes(x, formatX)}{tooltip}
                {series.map((s, i) => <Bar key={s.key} dataKey={s.key} fill={s.color} maxBarSize={24} isAnimationActive={false}
                  stackId={kind === "stacked" ? "all" : undefined} stroke={kind === "stacked" ? "var(--surface)" : undefined}
                  strokeWidth={kind === "stacked" && rows.length < 40 ? 1 : 0}
                  radius={kind === "grouped" || i === series.length - 1 ? [3, 3, 0, 0] : 0} />)}
                {reference && <ReferenceLine x={reference.x} stroke="var(--muted)" strokeWidth={1.5} strokeDasharray="6 4"
                  label={{ value: reference.label, fill: "var(--muted)", fontSize: 11, position: "insideTopRight" }} />}
              </BarChart>
            )}
          </ResponsiveContainer>
        </div>
      )}
      {note && <p className="mt-2 text-xs text-muted">{note}</p>}
    </Panel>
  );
}

/** Horizontal bars with the value written at the end, so no axis is needed. */
export function BarList({ items }: { items: { key: string; label: ReactNode; value: number; color: string; extra?: ReactNode }[] }) {
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <ul className="space-y-2.5">
      {items.map((i) => (
        <li key={i.key} className="grid grid-cols-[minmax(7rem,auto)_1fr_auto] items-center gap-3">
          <span>{i.label}</span>
          <span className="h-3"><span className="block h-full rounded-r" style={{ width: `${(i.value / max) * 100}%`, background: i.color }} /></span>
          <span className="min-w-8 text-right font-medium tabular-nums">{number(i.value)}{i.extra}</span>
        </li>
      ))}
    </ul>
  );
}

/** Shape only. The number beside it and the full chart carry the values. */
export function Sparkline({ values }: { values: number[] }) {
  if (values.length < 2) return null;
  const max = Math.max(1, ...values);
  const points = values.map((v, i) => `${(i / (values.length - 1)) * 100},${29 - (v / max) * 27}`);
  return (
    <svg viewBox="0 0 100 30" preserveAspectRatio="none" className="h-9 w-full" aria-hidden>
      <polygon points={`0,30 ${points.join(" ")} 100,30`} fill="var(--series-1)" opacity={0.16} />
      <polyline points={points.join(" ")} fill="none" stroke="var(--series-1)" strokeWidth={1.5} vectorEffect="non-scaling-stroke" strokeLinejoin="round" />
    </svg>
  );
}

export function StatTile({ name, value, note, icon: Icon, to, trend }: {
  name: string; value: number; note?: ReactNode; icon: LucideIcon; to?: string; trend?: number[];
}) {
  const body = (
    <>
      <span className="absolute top-0 right-0 grid size-10 place-items-center rounded-tr-xl rounded-bl-xl bg-accent-wash text-(--link)"><Icon className="size-4.5" aria-hidden /></span>
      <span className="block pr-10 text-xs text-muted">{name}</span>
      <span className="mt-1.5 block text-3xl font-semibold tracking-tight" title={number(value)}>{compact(value)}</span>
      <span className="mt-1 block min-h-4 text-xs text-muted">{note}</span>
      {trend && <span className="mt-2 block"><Sparkline values={trend} /></span>}
    </>
  );
  const box = "relative block min-w-0 rounded-xl border bg-surface p-4";
  return to ? <Link to={to} className={`${box} hover:border-line-strong`}>{body}</Link> : <div className={box}>{body}</div>;
}

/** Severity shares as a ring. The list beside it names every part, so no part depends on its shade. */
export function SeverityRing({ items, to, noun = "finding" }: {
  items: { severity: Severity; count: number }[]; to: (s: Severity) => string; noun?: string;
}) {
  const total = items.reduce((n, i) => n + i.count, 0);
  const round = 2 * Math.PI * 42;
  let used = 0;
  return (
    <div className="flex flex-wrap items-center justify-center gap-x-6 gap-y-4">
      <svg viewBox="0 0 100 100" className="size-40 shrink-0" role="img" aria-label={`${plural(total, noun)} by severity`}>
        <circle cx="50" cy="50" r="42" fill="none" stroke="var(--raised)" strokeWidth="11" />
        {items.filter((i) => i.count).map((i) => {
          const length = (i.count / total) * round;
          const at = used;
          used += length;
          return <circle key={i.severity} cx="50" cy="50" r="42" fill="none" stroke={`var(--sev-${i.severity})`} strokeWidth="11"
            strokeDasharray={`${Math.max(length - (length < round ? 1.5 : 0), 1)} ${round}`} strokeDashoffset={-at} transform="rotate(-90 50 50)" />;
        })}
        <text x="50" y="50" textAnchor="middle" fontSize="20" fontWeight="600" fill="var(--ink)">{compact(total)}</text>
        <text x="50" y="62" textAnchor="middle" fontSize="7.5" fill="var(--muted)">{noun}{total === 1 ? "" : "s"}</text>
      </svg>
      <ul className="min-w-44 flex-1 space-y-2">
        {items.map((i) => (
          <li key={i.severity} className="flex items-center justify-between gap-3">
            <Link className="hover:underline" to={to(i.severity)}><SeverityLabel value={i.severity} /></Link>
            <span className="tabular-nums"><strong className="font-semibold">{number(i.count)}</strong>
              <span className="ml-2 inline-block w-12 text-right text-xs text-muted">{total ? share(i.count, total) : ""}</span></span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const clock = (h: number) => `${String(h).padStart(2, "0")}:00`;
export function Heatmap({ cells }: { cells: HeatCell[] }) {
  const value = new Map(cells.map((c) => [c.weekday * 24 + c.hour, c.failed]));
  const top = cells.reduce<HeatCell | null>((a, b) => (!a || b.failed > a.failed ? b : a), null);
  if (!top) return <p className="py-10 text-center text-muted">No failed sign-ins</p>;
  return (
    <>
      <div className="grid grid-cols-[2rem_repeat(24,minmax(0,1fr))] gap-0.5 text-[11px] text-muted" role="img"
        aria-label={`Failed sign-ins by weekday and hour. Most on ${DAYS[top.weekday]} from ${clock(top.hour)}: ${top.failed}.`}>
        {DAYS.map((name, d) => [
          <span key={name} className="leading-5">{name.slice(0, 3)}</span>,
          ...Array.from({ length: 24 }, (_, h) => {
            const n = value.get(d * 24 + h) ?? 0;
            // A square root keeps small counts visible next to one large burst.
            return <span key={`${d}-${h}`} title={`${name} ${clock(h)}: ${plural(n, "failed sign-in")}`} className="h-5 rounded-[3px] bg-raised"
              style={n ? { background: `color-mix(in srgb, var(--series-1) ${Math.round(18 + 82 * Math.sqrt(n / top.failed))}%, var(--surface))` } : undefined} />;
          }),
        ])}
        <span />
        {[0, 6, 12, 18].map((h) => <span key={h} className="col-span-6 pt-1">{clock(h)}</span>)}
      </div>
      <p className="mt-3">Most on <strong className="font-semibold">{DAYS[top.weekday]}s from {clock(top.hour)}</strong>: {plural(top.failed, "failure")}. <span className="text-muted">Stronger squares mean more failures.</span></p>
    </>
  );
}
