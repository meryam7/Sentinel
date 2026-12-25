import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { EventTable } from "../components/EventTable";
import { IncidentForm } from "../components/IncidentForm";
import { FilterSelect, SeverityFilter, SeverityLabel, StatusFilter, StatusLabel, StatusSelect } from "../components/labels";
import { SearchBox } from "../components/SearchBox";
import { Button, Dialog, Empty, ErrorNote, Facts, Loaded, Mono, PageHeader, Pagination, Panel, Table } from "../components/ui";
import { api, query as qs } from "../lib/api";
import { dateTime, label, number, shortDateTime } from "../lib/format";
import { useFilters } from "../lib/filters";
import { useScope } from "../lib/session";
import type { Finding, LogEvent, Page, Status } from "../lib/types";
import { PeriodNote } from "./Events";

export function FindingsPage() {
  const { wsUrl, workspace, isAdmin } = useScope();
  const { values: v, page, set, clear, active } = useFilters(["q", "kind", "severity", "status", "start", "end", "sort", "open"] as const);
  const { open, ...filters } = v;
  const url = `${wsUrl}/findings${qs({ ...filters, sort: v.sort || "severity", page })}`;
  const query = useQuery({ queryKey: [workspace.id, "findings", url], queryFn: () => api.get<Page<Finding>>(url), placeholderData: keepPreviousData });
  const rescan = useMutation({ mutationFn: () => api.post(`${wsUrl}/detections/run`) });
  return (
    <>
      <PageHeader title="Findings" description="Activity that a rule or the anomaly model selected for review. A finding is a reason to look, not proof of an attack."
        actions={isAdmin && <Button busy={rescan.isPending} onClick={() => rescan.mutate()} title="Apply the current rules and model to all stored events">Run detection again</Button>} />
      <ErrorNote error={rescan.error} />
      {rescan.isSuccess && <p role="status" className="mb-3 text-muted">Detection is running. New findings appear here on their own.</p>}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <SearchBox className="w-full sm:w-64" label="Search title or address" value={v.q} onSearch={(q) => set({ q })} />
        <FilterSelect name="Source" options={["rule", "anomaly"]} value={v.kind} onChange={(kind) => set({ kind })} />
        <SeverityFilter value={v.severity} onChange={(severity) => set({ severity })} />
        <StatusFilter value={v.status} onChange={(status) => set({ status })} />
        <Button onClick={() => set({ sort: v.sort === "newest" ? "" : "newest" })}>{v.sort === "newest" ? "Newest first" : "Most severe first"}</Button>
        {active && <Button variant="ghost" onClick={clear}>Clear filters</Button>}
      </div>
      <PeriodNote start={v.start} end={v.end} onClear={() => set({ start: "", end: "" })} />
      <Panel flush className="mt-3">
        <Loaded query={query}>{(d) => d.items.length ? (
          <>
            <Table head={["Severity", "Finding", "Source", "Events", "Started", "Status"]}>
              {d.items.map((f) => (
                <tr key={f.id} className="hover:bg-raised">
                  <td><SeverityLabel value={f.severity} /></td>
                  <td className="w-full"><button className="text-left link" onClick={() => set({ open: f.id, page })}>{f.title}</button></td>
                  <td className="whitespace-nowrap">{f.kind === "rule" ? "Rule" : "Anomaly model"}</td>
                  <td className="tabular-nums">{number(f.event_count)}</td>
                  <td className="whitespace-nowrap tabular-nums">{shortDateTime(f.window_start)}</td>
                  <td><StatusLabel value={f.status} /></td>
                </tr>
              ))}
            </Table>
            <Pagination page={d.page} pageSize={d.page_size} total={d.total} noun="finding" onChange={(p) => set({ page: p })} />
          </>
        ) : <Empty title={active ? "No findings match these filters" : "No findings"}>
          {!active && <p>Rules run on every import. Nothing stored so far has reached a threshold.</p>}</Empty>}</Loaded>
      </Panel>
      {open && <FindingDialog key={open} id={open} onClose={() => set({ open: "", page })} />}
    </>
  );
}

function FindingDialog({ id, onClose }: { id: string; onClose: () => void }) {
  const { wsUrl, workspace, base } = useScope();
  const client = useQueryClient();
  const [adding, setAdding] = useState(false);
  const url = `${wsUrl}/findings/${id}`;
  const finding = useQuery({ queryKey: [workspace.id, "findings", id], queryFn: () => api.get<Finding>(url) });
  const events = useQuery({ queryKey: [workspace.id, "findings", id, "events"], queryFn: () => api.get<LogEvent[]>(`${url}/events`) });
  const mark = useMutation({ mutationFn: (status: Status) => api.patch(url, { status }),
    onSuccess: () => client.invalidateQueries({ queryKey: [workspace.id] }) });
  if (adding && finding.data) {
    return <IncidentForm findingIds={[id]} title={finding.data.title} severity={finding.data.severity} onClose={() => setAdding(false)} />;
  }
  return (
    <Dialog side title={finding.data?.title ?? "Finding"} onClose={onClose}>
      <Loaded query={finding}>{(f) => (
        <div className="space-y-6">
          <p className="max-w-[70ch]">{f.description}</p>
          <ErrorNote error={mark.error} />
          <div className="flex flex-wrap items-center gap-2">
            <div><StatusSelect name="Finding status" value={f.status} disabled={mark.isPending} onChange={(s) => mark.mutate(s)} /></div>
            {f.incident_id ? <Link className="px-2 font-medium link" to={`${base}/incidents/${f.incident_id}`}>Open its incident</Link>
              : <Button variant="primary" onClick={() => setAdding(true)}>Add to an incident</Button>}
          </div>
          <Facts items={[
            ["Severity", <SeverityLabel key="s" value={f.severity} />],
            [f.entity_type === "src_ip" ? "Address" : f.entity_type === "username" ? "Account" : "Category", <Mono key="e">{f.entity}</Mono>],
            ["Period", `${dateTime(f.window_start)} to ${dateTime(f.window_end)}`], ["Events", number(f.event_count)],
            ...(f.kind === "anomaly" ? [
              ["Anomaly score", `${f.score?.toFixed(3)} (flagged from ${f.evidence.threshold?.toFixed(3)}), model version ${f.evidence.model_version}`],
              ["Second opinion", f.evidence.lof_agrees ? "Local Outlier Factor also considers this unusual" : "Local Outlier Factor does not consider this unusual"],
            ] as [string, string][] : []),
          ]} />
          {f.evidence.reasons?.length ? (
            <section className="space-y-2">
              <h2>What differs from the training data</h2>
              <Table head={["Measure", "Here", "Typical", "Distance"]} minWidth={420}>
                {f.evidence.reasons.map((r) => (
                  <tr key={r.feature}><td>{r.label}</td><td className="tabular-nums">{r.value.toLocaleString("en-GB")}</td>
                    <td className="tabular-nums">{r.typical.toLocaleString("en-GB")}</td><td className="whitespace-nowrap tabular-nums">{Math.abs(r.deviation).toFixed(1)} std. dev. {r.deviation > 0 ? "above" : "below"}</td></tr>
                ))}
              </Table>
            </section>
          ) : null}
          <section className="space-y-2">
            <h2>Evidence{events.data && f.event_count > events.data.length ? `: first ${events.data.length} of ${number(f.event_count)} events` : ""}</h2>
            <Loaded query={events}>{(rows) => rows.length ? <div className="rounded-md border"><EventTable compact events={rows} /></div>
              : <p className="text-muted">The events behind this {label(f.kind).toLowerCase()} are no longer stored.</p>}</Loaded>
          </section>
        </div>
      )}</Loaded>
    </Dialog>
  );
}
