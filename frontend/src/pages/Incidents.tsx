import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Download } from "lucide-react";
import { lazy, Suspense, useState } from "react";
import { Link, useParams } from "react-router";
import { EventTable } from "../components/EventTable";
import { IncidentForm, useMembers } from "../components/IncidentForm";
import { SeverityFilter, SeverityLabel, StatusFilter, StatusLabel } from "../components/labels";
import { SearchBox } from "../components/SearchBox";
import { Button, Dialog, Empty, ErrorNote, Field, Input, Loaded, Loading, PageHeader, Pagination, Panel, Select, Table, Textarea } from "../components/ui";
import { api, query as qs } from "../lib/api";
import { dateTime, label, shortDateTime } from "../lib/format";
import { useFilters } from "../lib/filters";
import { useScope } from "../lib/session";
import { SEVERITIES, type Incident, type IncidentDetail, type Page, type Status } from "../lib/types";

const EvidenceGraph = lazy(() => import("../components/EvidenceGraph"));

export function IncidentsPage() {
  const { wsUrl, workspace, base } = useScope();
  const { values: v, page, set, clear, active } = useFilters(["q", "status", "severity", "assignee_id", "sort"] as const);
  const [creating, setCreating] = useState(false);
  const members = useMembers();
  const url = `${wsUrl}/incidents${qs({ ...v, page })}`;
  const query = useQuery({ queryKey: [workspace.id, "incidents", url], queryFn: () => api.get<Page<Incident>>(url), placeholderData: keepPreviousData });
  return (
    <>
      <PageHeader title="Incidents" description="Investigations with their evidence, notes and outcome."
        actions={<Button variant="primary" onClick={() => setCreating(true)}>New incident</Button>} />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <SearchBox className="w-full sm:w-64" label="Search title" value={v.q} onSearch={(q) => set({ q })} />
        <StatusFilter value={v.status} onChange={(status) => set({ status })} />
        <SeverityFilter value={v.severity} onChange={(severity) => set({ severity })} />
        <Select aria-label="Assignee" className="w-auto" value={v.assignee_id} onChange={(e) => set({ assignee_id: e.target.value })}>
          <option value="">Assignee: any</option>
          {members.data?.map((m) => <option key={m.user_id} value={m.user_id}>{m.full_name}</option>)}
        </Select>
        <Button onClick={() => set({ sort: v.sort ? "" : "severity" })}>{v.sort ? "Most severe first" : "Newest first"}</Button>
        {active && <Button variant="ghost" onClick={clear}>Clear filters</Button>}
      </div>
      <Panel flush>
        <Loaded query={query}>{(d) => d.items.length ? (
          <>
            <Table head={["Number", "Title", "Severity", "Status", "Assignee", "Updated"]}>
              {d.items.map((i) => (
                <tr key={i.id} className="hover:bg-raised">
                  <td className="whitespace-nowrap tabular-nums">INC-{i.number}</td>
                  <td className="w-full"><Link className="link" to={`${base}/incidents/${i.id}`}>{i.title}</Link></td>
                  <td><SeverityLabel value={i.severity} /></td><td><StatusLabel value={i.status} /></td>
                  <td className="whitespace-nowrap">{i.assignee?.full_name ?? "Nobody yet"}</td>
                  <td className="whitespace-nowrap tabular-nums">{shortDateTime(i.updated_at)}</td>
                </tr>
              ))}
            </Table>
            <Pagination page={d.page} pageSize={d.page_size} total={d.total} noun="incident" onChange={(p) => set({ page: p })} />
          </>
        ) : <Empty title={active ? "No incidents match these filters" : "No incidents yet"}>
          {!active && <p>Create one here, or open a finding and choose “Add to an incident”.</p>}</Empty>}</Loaded>
      </Panel>
      {creating && <IncidentForm onClose={() => setCreating(false)} />}
    </>
  );
}

const VERB: Record<Status, string> = {
  new: "Mark as new", investigating: "Investigate", confirmed: "Confirm", false_positive: "Mark as false positive", resolved: "Resolve",
};

export function IncidentPage() {
  const { incidentId } = useParams();
  const { wsUrl, workspace, base } = useScope();
  const client = useQueryClient();
  const members = useMembers();
  const url = `${wsUrl}/incidents/${incidentId}`;
  const key = [workspace.id, "incidents", incidentId];
  const query = useQuery({ queryKey: key, queryFn: () => api.get<IncidentDetail>(url) });
  const [closing, setClosing] = useState<Status | null>(null);
  const [editing, setEditing] = useState(false);
  const act = useMutation({
    mutationFn: ([method, path, body]: ["post" | "patch" | "delete", string, unknown?]) => api[method]<IncidentDetail>(`${url}${path}`, body),
    onSuccess: (data) => {
      client.setQueryData(key, data);
      setClosing(null);
      setEditing(false);
      client.invalidateQueries({ queryKey: [workspace.id], predicate: (q) => q.queryKey[2] !== incidentId });
    },
  });
  const download = useMutation({ mutationFn: ([format, n]: [string, number]) => api.download(`${url}/report?format=${format}`, `INC-${n}.${format}`) });
  const move = (status: Status) => {
    act.reset();
    if (status === "resolved" || status === "false_positive") setClosing(status);
    else act.mutate(["patch", "", { status }]);
  };

  return <Loaded query={query}>{(i) => (
    <>
      <Link to={`${base}/incidents`} className="mb-3 inline-flex items-center gap-1.5 text-muted hover:text-ink"><ArrowLeft className="size-4" />Incidents</Link>
      <PageHeader title={<>INC-{i.number}: {i.title}</>}
        description={<span className="flex flex-wrap gap-x-5 gap-y-1 text-ink"><SeverityLabel value={i.severity} /><StatusLabel value={i.status} />
          <span className="text-muted">Created {dateTime(i.created_at)}{i.creator && ` by ${i.creator.full_name}`}</span></span>}
        actions={<>
          <Button onClick={() => { act.reset(); setEditing(true); }}>Edit</Button>
          <Button busy={download.isPending} onClick={() => download.mutate(["pdf", i.number])}><Download />PDF report</Button>
          <Button busy={download.isPending} onClick={() => download.mutate(["json", i.number])}><Download />JSON</Button>
        </>} />
      <div className="space-y-4">
        {!closing && !editing && <ErrorNote error={act.error ?? download.error} />}
        <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
          <div className="space-y-4">
            <Panel title="Description"><p className="max-w-[75ch] whitespace-pre-wrap">{i.description || <span className="text-muted">No description.</span>}</p>
              {i.resolution && <div className="mt-4 border-t pt-3"><h2 className="mb-1">{i.resolved_at ? "Outcome" : "Earlier outcome, before reopening"}</h2>
                <p className="max-w-[75ch] whitespace-pre-wrap">{i.resolution}</p></div>}</Panel>
            {i.findings.length + i.events.length > 0 && <Panel title="How the evidence connects"><Suspense fallback={<Loading />}><EvidenceGraph incident={i} /></Suspense></Panel>}
            <Panel title={`Findings (${i.findings.length})`} flush>
              {i.findings.length ? <Table head={["Severity", "Finding", "Started", "Status", ""]} minWidth={620}>
                {i.findings.map((f) => (
                  <tr key={f.id}><td><SeverityLabel value={f.severity} /></td>
                    <td className="w-full"><Link className="link" to={`${base}/findings?open=${f.id}`}>{f.title}</Link></td>
                    <td className="whitespace-nowrap">{shortDateTime(f.window_start)}</td><td><StatusLabel value={f.status} /></td>
                    <td><Button variant="ghost" className="h-7 text-xs" disabled={act.isPending} onClick={() => act.mutate(["delete", `/findings/${f.id}`])}>Remove</Button></td></tr>
                ))}</Table> : <p className="px-4 pb-4 text-muted">None linked. Open a finding to add it here.</p>}
            </Panel>
            <Panel title={`Attached events (${i.events.length})`} flush>
              {i.events.length ? <EventTable compact events={i.events} action={(e) =>
                <Button variant="ghost" className="h-7 text-xs" disabled={act.isPending} onClick={() => act.mutate(["delete", `/events/${e.id}`])}>Remove</Button>} />
                : <p className="px-4 pb-4 text-muted">None attached. Select rows on the Events page to add them here.</p>}
            </Panel>
            <Panel title="Investigation notes">
              <ul className="space-y-4">
                {i.notes.map((n) => (
                  <li key={n.id}><p className="text-xs text-muted">{n.author?.full_name ?? "Former member"}, {dateTime(n.created_at)}</p>
                    <p className="mt-1 max-w-[75ch] whitespace-pre-wrap">{n.body}</p></li>
                ))}
              </ul>
              <form className="mt-4 space-y-2" onSubmit={(e) => {
                e.preventDefault();
                const form = e.currentTarget;
                act.mutate(["post", "/notes", { body: new FormData(form).get("body") }], { onSuccess: () => form.reset() });
              }}>
                <Field label="New note">{(id) => <Textarea id={id} name="body" required maxLength={10000} rows={3} />}</Field>
                <Button type="submit" busy={act.isPending}>Add note</Button>
              </form>
            </Panel>
          </div>
          <div className="space-y-4">
            <Panel title="Next step"><div className="flex flex-col gap-2">
              {i.allowed_statuses.map((s, n) => <Button key={s} variant={n === 0 ? "primary" : "secondary"} disabled={act.isPending} onClick={() => move(s)}>
                {s === "investigating" && i.resolved_at ? "Reopen" : VERB[s]}</Button>)}
              <Field label="Assignee" className="mt-2">{(id) => (
                <Select id={id} value={i.assignee?.id ?? ""} disabled={act.isPending} onChange={(e) => act.mutate(["patch", "", { assignee_id: e.target.value || null }])}>
                  <option value="">Nobody yet</option>
                  {members.data?.map((m) => <option key={m.user_id} value={m.user_id}>{m.full_name}</option>)}
                </Select>)}</Field>
            </div></Panel>
            <Panel title="History"><ol className="space-y-3">
              {i.history.toReversed().map((h) => (
                <li key={h.id}><p className="break-words">{describe(h.field, h.old_value, h.new_value)}</p>
                  <p className="text-xs text-muted">{h.actor?.full_name ?? "Former member"}, {shortDateTime(h.created_at)}</p></li>
              ))}
            </ol></Panel>
          </div>
        </div>
      </div>
      {closing && (
        <Dialog title={VERB[closing]} onClose={() => setClosing(null)}>
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(["patch", "", { status: closing, resolution: new FormData(e.currentTarget).get("resolution") }]); }}>
            <ErrorNote error={act.error} />
            <Field label="Outcome" hint="What happened, how you know, and what was done.">{(id, hint) => <Textarea id={id} name="resolution" aria-describedby={hint} required maxLength={10000} autoFocus />}</Field>
            <div className="flex justify-end"><Button type="submit" variant="primary" busy={act.isPending}>{VERB[closing]}</Button></div>
          </form>
        </Dialog>
      )}
      {editing && (
        <Dialog title="Edit incident" onClose={() => setEditing(false)}>
          <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); act.mutate(["patch", "", Object.fromEntries(new FormData(e.currentTarget))]); }}>
            <ErrorNote error={act.error} />
            <Field label="Title">{(id) => <Input id={id} name="title" defaultValue={i.title} required maxLength={200} />}</Field>
            <Field label="Severity">{(id) => <Select id={id} name="severity" defaultValue={i.severity}>{SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}</option>)}</Select>}</Field>
            <Field label="Description">{(id) => <Textarea id={id} name="description" defaultValue={i.description} maxLength={10000} rows={6} />}</Field>
            <div className="flex justify-end"><Button type="submit" variant="primary" busy={act.isPending}>Save changes</Button></div>
          </form>
        </Dialog>
      )}
    </>
  )}</Loaded>;
}

function describe(field: string, from: string | null, to: string | null): string {
  switch (field) {
    case "created": return "Incident created";
    case "status": return `Status: ${label(from ?? "").toLowerCase()} to ${label(to ?? "").toLowerCase()}`;
    case "severity": return `Severity: ${from} to ${to}`;
    case "assignee": return to ? `Assigned to ${to}` : `Unassigned from ${from}`;
    case "evidence_added": return `Added ${to}`;
    case "evidence_removed": return `Removed ${from}`;
    case "resolution": return `Outcome recorded: ${to}`;
    default: return `${label(field)} changed`;
  }
}
