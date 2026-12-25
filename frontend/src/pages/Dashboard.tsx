import { Activity, FolderSearch, KeyRound, Network, ScanSearch, TriangleAlert } from "lucide-react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { ChartPanel, SeverityRing, StatTile, type Series } from "../components/charts";
import { SeverityLabel, StatusLabel } from "../components/labels";
import { Empty, Facts, Loaded, Mono, PageHeader, Panel, Segmented, Table } from "../components/ui";
import { api } from "../lib/api";
import { change, dateTime, day, fullDay, number, percent, shortDateTime } from "../lib/format";
import { useFilters } from "../lib/filters";
import { useScope } from "../lib/session";
import type { Dashboard as Data, Totals } from "../lib/types";

const RANGES = [["1", "24 hours"], ["7", "7 days"], ["30", "30 days"], ["0", "All data"]] as const;
const CATEGORY: Series[] = [
  { key: "web", name: "Web", color: "var(--series-1)" }, { key: "authentication", name: "Authentication", color: "var(--series-2)" },
  { key: "firewall", name: "Firewall", color: "var(--series-3)" }, { key: "other", name: "Application and system", color: "var(--series-4)" },
];

export function DashboardPage() {
  const { wsUrl, workspace, base } = useScope();
  const { values, set } = useFilters(["days"] as const);
  const days = values.days || "7";
  const query = useQuery({ queryKey: [workspace.id, "dashboard", days], placeholderData: keepPreviousData,
    queryFn: () => api.get<Data>(`${wsUrl}/dashboard?days=${days}`) });
  const data = query.data;
  return (
    <>
      <PageHeader title="Dashboard"
        description={data && !data.empty && <>{fullDay(data.range.start)} to {dateTime(data.range.end)}, the newest stored event.</>}
        actions={<Segmented name="Period, counted back from the newest event" value={days} options={RANGES} onChange={(v) => set({ days: v })} />} />
      <Loaded query={query}>{(d) => d.empty ? (
        <Panel><Empty title="No events yet">
          <p>Import a log file to see activity here. The repository includes sample logs in the samples folder.</p>
          <Link to={`${base}/ingestion`} className="font-medium link">Import logs</Link>
        </Empty></Panel>
      ) : <Content d={d} base={base} />}</Loaded>
    </>
  );
}

function Content({ d, base }: { d: Extract<Data, { empty: false }>; base: string }) {
  const { totals: t, previous, range, model } = d;
  const complete = previous?.complete ? previous : undefined;
  const hourly = range.bucket_minutes < 1440;
  const axis = (v: string) => (range.bucket_minutes === 60 ? shortDateTime(v).slice(-5) : day(v));
  const tip = (v: string) => (hourly ? shortDateTime(v) : fullDay(v));
  const period = `start=${encodeURIComponent(range.start)}&end=${encodeURIComponent(range.end)}`;
  const versus = (key: keyof Totals) => complete?.[key];
  const compared = d.trend.map((p, i) => ({ ts: p.ts, now: p.events, before: d.previous_trend[i]?.events ?? null }));
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        <StatTile icon={Activity} name="Events analyzed" value={t.events} note={change(t.events, versus("events"))} to={`${base}/events?${period}`} trend={d.trend.map((p) => p.events)} />
        <StatTile icon={KeyRound} name="Failed logins" value={t.failed_logins} note={change(t.failed_logins, versus("failed_logins"))} to={`${base}/events?category=authentication&outcome=failure&${period}`} trend={d.trend.map((p) => p.failed_logins)} />
        <StatTile icon={TriangleAlert} name="Findings" value={t.findings} note={change(t.findings, versus("findings"))} to={`${base}/findings?${period}`} />
        <StatTile icon={ScanSearch} name="Anomalies to review" value={t.anomalies} note={change(t.anomalies, versus("anomalies"))} to={`${base}/findings?kind=anomaly&${period}`} />
        <StatTile icon={Network} name="Source addresses" value={t.source_addresses} note={change(t.source_addresses, versus("source_addresses"))} to={`${base}/events?${period}`} />
        <StatTile icon={FolderSearch} name="Open incidents" value={t.open_incidents} note="Any period" to={`${base}/incidents`} />
      </div>
      <p className="text-xs text-muted">{complete ? `Changes compare with ${fullDay(complete.start)} to ${fullDay(complete.end)}.`
        : "No comparison: the stored data does not cover the whole previous period."}</p>

      <div className="grid gap-4 xl:grid-cols-3">
        <ChartPanel className="xl:col-span-2" title="Events by category" rows={d.trend as never} x="ts" kind="stacked" series={CATEGORY}
          formatX={axis} formatLabel={tip} xName="From" />
        <Panel title="Findings by severity">
          {t.findings ? <SeverityRing items={d.severity} to={(v) => `${base}/findings?severity=${v}&${period}`} />
            : <Empty title="No findings in this period" />}
        </Panel>
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <ChartPanel title="Failed logins" rows={d.trend as never} x="ts" kind="area" xName="From" height={200}
          series={[{ key: "failed_logins", name: "Failed logins", color: "var(--series-1)" }]} formatX={axis} formatLabel={tip} />
        {previous && d.previous_trend.length > 0 ? (
          <ChartPanel title="Events against the previous period" rows={compared} x="ts" kind="line" xName="From" height={176}
            series={[{ key: "now", name: "This period", color: "var(--series-1)" }, { key: "before", name: "Previous period", color: "var(--line-strong)", dashed: true }]}
            formatX={axis} formatLabel={tip}
            note={previous.complete ? undefined : "The stored data covers only part of the previous period."} />
        ) : <Panel title="Events against the previous period"><Empty title="Nothing to compare with">
          <p>Choose a shorter period, or import older logs.</p></Empty></Panel>}
      </div>

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel title="Most active source addresses" flush>
          <Table head={["Address", "Events", "Failed logins", "Findings", "Last seen"]} minWidth={480}>
            {d.top_sources.map((s) => (
              <tr key={s.src_ip}>
                <td><Link className="link" to={`${base}/events?src_ip=${encodeURIComponent(s.src_ip)}`}><Mono>{s.src_ip}</Mono></Link></td>
                <td className="tabular-nums">{number(s.events)}</td><td className="tabular-nums">{number(s.failed_logins)}</td>
                <td className="tabular-nums">{s.findings ? <Link className="link" to={`${base}/findings?q=${encodeURIComponent(s.src_ip)}`}>{s.findings}</Link> : 0}</td>
                <td className="whitespace-nowrap text-muted">{shortDateTime(s.last_seen)}</td>
              </tr>
            ))}
          </Table>
        </Panel>
        <div className="space-y-4">
          <Panel title="Recent incidents" flush actions={<Link className="text-xs font-medium link" to={`${base}/incidents`}>All incidents</Link>}>
            {d.recent_incidents.length ? (
              <ul className="divide-y divide-line border-t">
                {d.recent_incidents.map((i) => (
                  <li key={i.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 px-4 py-2.5">
                    <Link className="min-w-40 flex-1 truncate link" to={`${base}/incidents/${i.id}`}>INC-{i.number}: {i.title}</Link>
                    <SeverityLabel value={i.severity} /><StatusLabel value={i.status} />
                  </li>
                ))}
              </ul>
            ) : <Empty title="No incidents yet"><p>Open a finding and add it to an incident to start an investigation.</p></Empty>}
          </Panel>
          <Panel title="Anomaly model" actions={<Link className="text-xs font-medium link" to={`${base}/models`}>Manage model</Link>}>
            {model ? <Facts items={[
              ["Active version", `Version ${model.version}, trained ${fullDay(model.trained_at)}`],
              ["Activity windows", `${number(model.windows_scored)} scored, ${number(model.windows_flagged)} flagged (${percent(model.windows_scored ? model.windows_flagged / model.windows_scored : 0, 1)})`],
              ["Score threshold", model.threshold.toFixed(3) + (model.highest_score ? `, highest score ${model.highest_score.toFixed(3)}` : "")],
              ["Reviewed", model.reviewed_precision === null ? "No anomaly has been confirmed or rejected yet"
                : `${model.confirmed} confirmed, ${model.false_positive} false positives (${percent(model.reviewed_precision)} confirmed)`],
            ]} /> : <p className="text-muted">No active model. Rules still run on every import.</p>}
          </Panel>
        </div>
      </div>
    </div>
  );
}
