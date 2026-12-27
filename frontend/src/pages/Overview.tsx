import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDown, FileText, FolderSearch, KeyRound, Trash2, TriangleAlert, Upload, Users } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { BarList, ChartPanel, Heatmap, SeverityRing, StatTile } from "../components/charts";
import { SeverityLabel } from "../components/labels";
import { Button, Dialog, Empty, ErrorNote, Facts, Input, Loaded, Mono, PageHeader, Pagination, Panel, Segmented, Select, Table } from "../components/ui";
import { api } from "../lib/api";
import { change, dateTime, day, fullDay, number, plural, share, shortDateTime, timeZone } from "../lib/format";
import { useFilters } from "../lib/filters";
import { useScope } from "../lib/session";
import { accountSummary, findingSummary, headline } from "../lib/summary";
import type { AccountDetail, AccountFailures, FileRow, Ingestion, Overview as Data, Page } from "../lib/types";
import { Report, STATE } from "./Ingestion";

const RANGES = [["1", "24 hours"], ["7", "7 days"], ["30", "30 days"], ["0", "All data"]] as const;
const SHOWN = 10;

export function OverviewPage() {
  const { wsUrl, workspace, base } = useScope();
  const { values, set } = useFilters(["days", "file", "account"] as const);
  const days = values.days || "7";
  const scope = values.file ? `file_id=${encodeURIComponent(values.file)}` : `days=${days}`;
  const query = useQuery({ queryKey: [workspace.id, "overview", scope, timeZone()], placeholderData: keepPreviousData,
    queryFn: () => api.get<Data>(`${wsUrl}/overview?${scope}&timezone=${encodeURIComponent(timeZone())}`) });
  const files = useQuery({ queryKey: [workspace.id, "overview", "file-names"],
    queryFn: () => api.get<Page<FileRow>>(`${wsUrl}/overview/files?page_size=100`) });
  const { start, end } = query.data?.range ?? {};
  return (
    <>
      <PageHeader title="Overview"
        description={start && end && <>What the logs show from {fullDay(start)} to {dateTime(end)}{values.file ? ", for one file" : ""}.</>}
        actions={<>
          <Select aria-label="File" className="w-auto max-w-64" value={values.file} onChange={(e) => set({ file: e.target.value })}>
            <option value="">All files</option>
            {files.data?.items.map((f) => <option key={f.id} value={f.id}>{f.filename} ({shortDateTime(f.created_at)})</option>)}
          </Select>
          {!values.file && <Segmented name="Period, counted back from the newest event" value={days} options={RANGES} onChange={(v) => set({ days: v })} />}
          <Link to={`${base}/ingestion`} className="inline-flex h-9 items-center gap-2 rounded-md bg-accent px-3 font-medium text-accent-ink hover:opacity-90 [&_svg]:size-4"><Upload aria-hidden />Import files</Link>
        </>} />
      <div className="space-y-4">
        <Loaded query={query}>{(d) => d.events ? <Content d={d} fileId={values.file} openAccount={(account) => set({ account })} /> : (
          <Panel><Empty title={values.file ? "No events were stored from this file" : "No events yet"}>
            <p>{values.file ? "Open its report below to see why." : "Import a log file to see which accounts failed to sign in, how often and from where."}</p>
          </Empty></Panel>
        )}</Loaded>
        <Files onRemoved={(id) => { if (id === values.file) set({ file: "" }); }} />
      </div>
      {values.account && <Account name={values.account} scope={scope} fileId={values.file} range={query.data?.range} onClose={() => set({ account: "" })} />}
    </>
  );
}

/** One fact per row, with a tag that says what it is about. */
function Fact({ tag, children }: { tag: string; children: ReactNode }) {
  return (
    <li className="grid gap-x-4 gap-y-1.5 py-3 sm:grid-cols-[6.5rem_1fr]">
      <span><span className="inline-block rounded-full bg-accent-wash px-2.5 py-0.5 text-xs font-medium">{tag}</span></span>
      <div className="min-w-0 break-words">{children}</div>
    </li>
  );
}

function Content({ d, fileId, openAccount }: { d: Data; fileId: string; openAccount: (name: string) => void }) {
  const { base } = useScope();
  const [all, setAll] = useState(false);
  const most = Math.max(1, ...d.accounts.map((a) => a.failed));
  const check = d.accounts.filter((a) => a.entered_after_failures);
  const leader = d.accounts.find((a) => !a.entered_after_failures);
  const source = d.sources[0];
  const rows = all ? d.accounts : d.accounts.slice(0, SHOWN);
  const minutes = d.trend.bucket_minutes;
  const period = !fileId && d.range.start && d.range.end ? `&start=${encodeURIComponent(d.range.start)}&end=${encodeURIComponent(d.range.end)}` : "";
  const versus = d.previous_failed === null ? null : change(d.failed, d.previous_failed);
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <StatTile icon={KeyRound} name="Failed sign-ins" value={d.failed} note={versus ? `${versus} on the previous period` : `of ${plural(d.attempts, "attempt")}`} />
        <StatTile icon={Users} name="Accounts that failed" value={d.accounts_failed} note={`${number(d.accounts_entered)} signed in after many failures`} />
        <StatTile icon={TriangleAlert} name="Findings to review" value={d.to_review} note="Medium severity or higher" to={`${base}/findings?status=new${period}`} />
        <StatTile icon={FolderSearch} name="Open incidents" value={d.open_incidents} note="All files, any period" to={`${base}/incidents`} />
        <StatTile icon={FileText} name="Files imported" value={d.files} note={d.files_failed ? `${number(d.files_failed)} could not be read` : "All were read"} />
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <Panel title="In short" className="xl:col-span-2">
          <p className="text-lg font-medium text-balance">{headline(d)}</p>
          <ul className="mt-2 divide-y divide-line">
            {check.slice(0, 3).map((a) => (
              <Fact key={a.username} tag="Check first">
                <p className="flex items-start gap-2 font-semibold"><TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />{accountSummary(a)}</p>
                <p className="mt-1 text-muted">Ask the account owner whether this was them. It can be a guessed password or a forgotten one. <button className="link" onClick={() => openAccount(a.username)}>See details</button></p>
              </Fact>
            ))}
            {leader && <Fact tag="Account">{accountSummary(leader)}</Fact>}
            {source && <Fact tag="Address"><Mono>{source.src_ip}</Mono> caused the most failures: {number(source.failed)}, on {plural(source.accounts, "account")}.</Fact>}
            {d.failed_without_account > 0 && <Fact tag="Unnamed">{plural(d.failed_without_account, "failed sign-in")} did not record an account name.</Fact>}
            {d.to_review > 0 && <Fact tag="Findings">{plural(d.to_review, "finding")} of medium severity or higher {d.to_review === 1 ? "is" : "are"} waiting for a review.</Fact>}
          </ul>
        </Panel>
        <Panel title="New findings by severity">
          {d.severity.some((s) => s.count) ? <SeverityRing items={d.severity} to={(v) => `${base}/findings?status=new&severity=${v}${period}`} />
            : <Empty title="No new findings" />}
        </Panel>
      </div>

      <div className="grid gap-4 xl:grid-cols-3">
        <ChartPanel className="xl:col-span-2" title="Sign-ins over time" rows={d.trend.points} x="ts" kind="area" xName="From" height={220}
          series={[{ key: "failed", name: "Failed", color: "var(--series-1)" }, { key: "succeeded", name: "Succeeded", color: "var(--series-3)" }]}
          formatX={(v) => (minutes === 60 ? shortDateTime(v).slice(-5) : day(v))} formatLabel={(v) => (minutes < 1440 ? shortDateTime(v) : fullDay(v))} />
        <Panel title="When sign-ins fail"><Heatmap cells={d.heatmap} /></Panel>
      </div>

      <div className="grid items-start gap-4 xl:grid-cols-3">
        <Panel title="Which accounts failed to sign in" flush className="xl:col-span-2">
          {rows.length ? <>
            <Table head={["Account", "Failed", "Succeeded", "Mostly from", "Signed in after many failures?"]} minWidth={680}>
              {rows.map((a) => (
                <tr key={a.username} className="hover:bg-raised">
                  <td className="max-w-56"><button className="link text-left font-medium break-all" onClick={() => openAccount(a.username)}>{a.username}</button>
                    <span className="block text-xs whitespace-nowrap text-muted">last {shortDateTime(a.last_failure)}</span></td>
                  <td><span className="flex items-center gap-3"><span className="w-10 text-right font-semibold tabular-nums">{number(a.failed)}</span>
                    <span className="h-2.5 w-20" aria-hidden><span className="block h-full rounded-r bg-accent" style={{ width: `${(a.failed / most) * 100}%` }} /></span></span></td>
                  <td className="tabular-nums">{number(a.succeeded)}</td>
                  <td>{a.top_address ? <><Mono>{a.top_address}</Mono><span className="block text-xs text-muted">{a.addresses > 1 ? `and ${number(a.addresses - 1)} other${a.addresses === 2 ? "" : "s"}` : "the only address"}</span></> : "Not recorded"}</td>
                  <td><Outcome a={a} /></td>
                </tr>
              ))}
            </Table>
            {d.accounts.length > SHOWN && <div className="flex flex-wrap items-center gap-3 border-t px-4 py-2.5 text-xs text-muted">
              <Button onClick={() => setAll(!all)}>{all ? "Show fewer" : `Show ${d.accounts.length}`}</Button>
              {d.accounts_failed > d.accounts.length && `The ${d.accounts.length} most important of ${number(d.accounts_failed)} accounts are listed.`}</div>}
          </> : <Empty title="No account failed to sign in" />}
        </Panel>
        <div className="space-y-4">
          <Panel title="Findings to review" actions={<Link className="link text-xs font-medium" to={`${base}/findings?status=new${period}`}>View all</Link>}>
            {d.findings.length ? <ul className="space-y-2">
              {d.findings.map((f, i) => (
                <li key={f.id}>
                  <details className="group rounded-lg border bg-raised" open={i === 0}>
                    <summary className="flex list-none items-center gap-3 px-3 py-2.5 [&::-webkit-details-marker]:hidden">
                      <span className="min-w-0 flex-1"><span className="block font-medium">{f.title}</span>
                        <span className="mt-1 flex flex-wrap items-center gap-x-3 text-xs text-muted"><SeverityLabel value={f.severity} />{shortDateTime(f.window_start)}</span></span>
                      <ChevronDown className="size-4 shrink-0 text-muted transition-transform group-open:rotate-180" aria-hidden />
                    </summary>
                    <div className="space-y-2 border-t px-3 py-2.5"><p className="break-words">{findingSummary(f)}</p>
                      <Link className="link font-medium" to={`${base}/findings?open=${f.id}`}>Open finding</Link></div>
                  </details>
                </li>
              ))}
            </ul> : <Empty title={fileId ? "Nothing to review from this file" : "Nothing to review in this period"} />}
            <p className="mt-3 text-xs text-muted">A finding is activity worth a look, not proof of an attack.</p>
          </Panel>
          {d.sources.length > 0 && <Panel title="Addresses with the most failures">
            <BarList items={d.sources.map((s) => ({ key: s.src_ip, value: s.failed, color: "var(--series-1)",
              label: <Link className="link" to={`${base}/events?src_ip=${encodeURIComponent(s.src_ip)}&category=authentication&outcome=failure${fileId ? `&ingestion_id=${fileId}` : period}`}><Mono>{s.src_ip}</Mono></Link> }))} />
          </Panel>}
        </div>
      </div>
    </div>
  );
}

function Outcome({ a }: { a: AccountFailures }) {
  if (a.entered_after_failures) {
    return <span className="inline-flex items-start gap-1.5 font-semibold"><TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />Yes, after {plural(a.entered_after_failures.failures, "failure")}</span>;
  }
  return <span className="text-muted">{a.succeeded ? "No" : "No, never signed in"}</span>;
}

function Account({ name, scope, fileId, range, onClose }: {
  name: string; scope: string; fileId: string; range?: Data["range"]; onClose: () => void;
}) {
  const { wsUrl, workspace, base } = useScope();
  const query = useQuery({ queryKey: [workspace.id, "overview", "account", name, scope],
    queryFn: () => api.get<AccountDetail>(`${wsUrl}/overview/account?username=${encodeURIComponent(name)}&${scope}`) });
  const events = new URLSearchParams({ username: name, category: "authentication", outcome: "failure" });
  if (fileId) events.set("ingestion_id", fileId);
  else if (range?.start && range.end) { events.set("start", range.start); events.set("end", range.end); }
  return (
    <Dialog side title={`Account: ${name}`} onClose={onClose}>
      <Loaded query={query}>{(d) => (
        <div className="space-y-6">
          <Facts items={[
            ["Failed sign-ins", `${number(d.failed)} of ${number(d.failed + d.succeeded)} (${share(d.failed, d.failed + d.succeeded)})`],
            ["Successful sign-ins", number(d.succeeded)],
            ["First failure", d.first_failure ? dateTime(d.first_failure) : "None"], ["Last failure", d.last_failure ? dateTime(d.last_failure) : "None"],
          ]} />
          <Link className="link block font-medium" to={`${base}/events?${events}`}>Show the log events</Link>
          <section><h3 className="mb-2 font-semibold">Where the attempts came from</h3>
            <Table head={["Address", "Failed", "Succeeded", "First seen", "Last seen"]} minWidth={520}>
              {d.addresses.map((a) => <tr key={a.src_ip ?? ""}>
                <td>{a.src_ip ? <Mono>{a.src_ip}</Mono> : "Not recorded"}</td><td className="font-semibold tabular-nums">{number(a.failed)}</td>
                <td className="tabular-nums">{number(a.succeeded)}</td><td className="whitespace-nowrap">{shortDateTime(a.first)}</td>
                <td className="whitespace-nowrap">{shortDateTime(a.last)}</td></tr>)}
            </Table></section>
          {d.busiest_hours.length > 0 && <section><h3 className="mb-2 font-semibold">Hours with the most failures</h3>
            <Facts items={d.busiest_hours.map((h) => [shortDateTime(h.ts), plural(h.failed, "failure")])} /></section>}
          {d.files.length > 0 && <section><h3 className="mb-2 font-semibold">Files that recorded the failures</h3>
            <ul className="space-y-1.5">{d.files.map((f) => <li key={f.id} className="flex justify-between gap-4"><span className="break-all">{f.filename}</span>
              <span className="whitespace-nowrap tabular-nums">{plural(f.failed, "failure")}</span></li>)}</ul></section>}
        </div>
      )}</Loaded>
    </Dialog>
  );
}

function Files({ onRemoved }: { onRemoved: (id: string) => void }) {
  const { wsUrl, workspace, isAdmin } = useScope();
  const client = useQueryClient();
  const [page, setPage] = useState(1);
  const [q, setQ] = useState("");
  const [sort, setSort] = useState("newest");
  const [report, setReport] = useState("");
  const [removing, setRemoving] = useState<FileRow | null>(null);
  const query = useQuery({ queryKey: [workspace.id, "overview", "files", page, q, sort], placeholderData: keepPreviousData,
    queryFn: () => api.get<Page<FileRow>>(`${wsUrl}/overview/files?page=${page}&sort=${sort}&q=${encodeURIComponent(q)}`),
    refetchInterval: (r) => (r.state.data?.items.some((f) => !["completed", "failed"].includes(f.status)) ? 4000 : false) });
  const job = useQuery({ queryKey: [workspace.id, "ingestions", report], enabled: !!report,
    queryFn: () => api.get<Ingestion>(`${wsUrl}/ingestions/${report}`) });
  const remove = useMutation({
    mutationFn: (f: FileRow) => api.delete(`${wsUrl}/ingestions/${f.id}`),
    onSuccess: (_, f) => {
      setRemoving(null);
      setPage(1);
      onRemoved(f.id);
      return client.invalidateQueries({ predicate: ({ queryKey }) => queryKey[0] === workspace.id });
    },
  });
  return (
    <Panel title="Files" flush actions={<div className="flex flex-wrap gap-2">
      <Input aria-label="Search files" type="search" placeholder="File name" className="w-44" value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} />
      <Select aria-label="Sort files" className="w-auto" value={sort} onChange={(e) => { setSort(e.target.value); setPage(1); }}>
        <option value="newest">Newest first</option><option value="failed">Most failed sign-ins</option></Select></div>}>
      {job.error && <div className="px-4 pb-3"><ErrorNote error={job.error} /></div>}
      <Loaded query={query}>{(d) => d.items.length ? <>
        <Table head={["File", "Imported", "State", "Events stored", "Not stored", "Failed sign-ins", ...(isAdmin ? [<span key="a" className="sr-only">Actions</span>] : [])]} minWidth={900}>
          {d.items.map((f) => (
            <tr key={f.id} className="hover:bg-raised">
              <td className="w-full"><button className="link text-left font-medium break-all" onClick={() => setReport(f.id)}>{f.filename}</button>
                {f.error && <span className="block text-xs font-medium">{f.error}</span>}
                {f.first_event && f.last_event && <span className="block text-xs text-muted">Covers {shortDateTime(f.first_event)} to {shortDateTime(f.last_event)}</span>}</td>
              <td className="whitespace-nowrap">{shortDateTime(f.created_at)}{f.uploaded_by && <span className="block text-xs text-muted">by {f.uploaded_by}</span>}</td>
              <td className={`whitespace-nowrap ${f.status === "failed" ? "font-semibold" : ""}`}>{STATE[f.status]}</td>
              <td className="tabular-nums">{number(f.accepted)}</td>
              <td className="whitespace-nowrap tabular-nums">{f.duplicates + f.invalid ? <>{number(f.duplicates + f.invalid)}<span className="block text-xs text-muted">{number(f.duplicates)} duplicate, {number(f.invalid)} unreadable</span></> : 0}</td>
              <td className="whitespace-nowrap tabular-nums">{number(f.failed_logins)}{f.accounts_failed > 0 && <span className="block text-xs text-muted">{plural(f.accounts_failed, "account")}</span>}</td>
              {isAdmin && <td><Button variant="ghost" className="px-2" aria-label={`Delete ${f.filename}`} title="Delete" disabled={!["completed", "failed"].includes(f.status)}
                onClick={() => { remove.reset(); setRemoving(f); }}><Trash2 /></Button></td>}
            </tr>
          ))}
        </Table>
        <Pagination page={d.page} pageSize={d.page_size} total={d.total} noun="file" onChange={setPage} />
      </> : <Empty title={q ? "No file matches" : "No files imported yet"} />}</Loaded>
      {report && job.data && <Report job={job.data} onClose={() => setReport("")} />}
      {removing && <Dialog title="Delete this file?" onClose={() => setRemoving(null)}>
        <div className="space-y-4">
          <p><strong className="break-all">{removing.filename}</strong> and the {plural(removing.accepted, "event")} stored from it will be deleted, with new findings that have no other evidence. This cannot be undone.</p>
          <ErrorNote error={remove.error} />
          <div className="flex justify-end gap-2"><Button onClick={() => setRemoving(null)}>Keep file</Button>
            <Button variant="primary" busy={remove.isPending} onClick={() => remove.mutate(removing)}><Trash2 />Delete file</Button></div>
        </div>
      </Dialog>}
    </Panel>
  );
}
