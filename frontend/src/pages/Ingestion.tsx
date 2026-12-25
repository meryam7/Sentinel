import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Upload } from "lucide-react";
import { useRef, useState } from "react";
import { Link } from "react-router";
import { Button, Dialog, Empty, ErrorNote, Facts, Field, Loaded, Mono, PageHeader, Pagination, Panel, Select, Table } from "../components/ui";
import { FieldMappingDialog } from "../components/FieldMapping";
import { api } from "../lib/api";
import { dateTime, fileSize, label, number, plural, share, shortDateTime } from "../lib/format";
import { useFilters } from "../lib/filters";
import { useScope } from "../lib/session";
import type { FieldMapping, Ingestion, MappingPreview, Page } from "../lib/types";

const FORMATS = [["auto", "Detect automatically"], ["csv", "CSV"], ["excel", "Excel (.xlsx)"], ["json", "JSON or JSON Lines"], ["access", "Web access log (common or combined)"],
  ["auth", "Authentication log (syslog, sshd)"], ["firewall", "Firewall log (netfilter, UFW)"], ["application", "Application log (time, level, message)"]];
const SHORT: Record<string, string> = { csv: "CSV", excel: "Excel", json: "JSON", access: "Web access", auth: "Authentication", firewall: "Firewall", application: "Application" };
const FORMAT_NAME = Object.fromEntries(FORMATS);
export const STATE: Record<Ingestion["status"], string> = {
  queued: "Waiting", processing: "Reading records", detecting: "Running detection", completed: "Completed", failed: "Failed",
};
const running = (i: Ingestion) => !["completed", "failed"].includes(i.status);
const ZONES = ["UTC", ...Intl.supportedValuesOf("timeZone").filter((z) => z !== "UTC")];

export function IngestionPage() {
  const { wsUrl, workspace } = useScope();
  const client = useQueryClient();
  const { page, values, set } = useFilters(["open"] as const);
  const input = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [over, setOver] = useState(false);
  const [format, setFormat] = useState("auto");
  const [zone, setZone] = useState("UTC");
  const query = useQuery({
    queryKey: [workspace.id, "ingestions", page], placeholderData: keepPreviousData,
    queryFn: () => api.get<Page<Ingestion>>(`${wsUrl}/ingestions?page=${page}`),
    // A fallback for when live updates are unavailable.
    refetchInterval: (q) => (q.state.data?.items.some(running) ? 4000 : false),
  });
  const [review, setReview] = useState<{ files: File[]; preview: MappingPreview } | null>(null);
  const form = (file: File) => {
    const body = new FormData();
    body.set("file", file);
    body.set("format", format);
    return body;
  };
  const send = async (rest: File[], mapping?: FieldMapping, remember?: boolean) => {
    const body = form(rest[0]);
    body.set("timezone", zone);
    if (mapping) {
      body.set("mapping", JSON.stringify(mapping));
      body.set("remember", String(!!remember));
    }
    await api.post(`${wsUrl}/ingestions`, body);
    setFiles(rest.slice(1)); // files already accepted are not sent again on retry
    return rest.slice(1);
  };
  const refresh = () => client.invalidateQueries({ queryKey: [workspace.id, "ingestions"] });
  const upload = useMutation({
    mutationFn: async (selected: File[]) => {
      let rest = selected;
      while (rest.length) {
        const preview = await api.post<MappingPreview | { structured: false }>(`${wsUrl}/ingestions/preview`, form(rest[0]));
        if (preview.structured) return setReview({ files: rest, preview });
        rest = await send(rest); // a log without columns has nothing to map
      }
    },
    onSettled: refresh,
  });
  const confirm = useMutation({
    mutationFn: (v: { files: File[]; mapping: FieldMapping; remember: boolean }) => send(v.files, v.mapping, v.remember),
    onSuccess: (rest) => {
      setReview(null);
      if (rest.length) upload.mutate(rest);
    },
    onSettled: refresh,
  });
  const open = query.data?.items.find((i) => i.id === values.open);
  return (
    <>
      <PageHeader title="Log import" description="Upload logs you are authorized to analyze. For files with columns, you confirm what each column means before anything is stored. Files are never executed and are deleted once their events are stored." />
      <Panel className="mb-4">
        <form className="grid gap-4 lg:grid-cols-[1fr_20rem]" onSubmit={(e) => { e.preventDefault(); upload.mutate(files); }}>
          <div onDragOver={(e) => { e.preventDefault(); setOver(true); }} onDragLeave={() => setOver(false)}
            onDrop={(e) => { e.preventDefault(); setOver(false); setFiles([...e.dataTransfer.files]); upload.reset(); }}
            className={`flex min-h-40 flex-col items-center justify-center gap-3 rounded-md border-2 border-dashed p-4 text-center ${over ? "border-accent bg-accent-wash" : "border-line-strong/50"}`}>
            <input ref={input} type="file" multiple accept=".csv,.xlsx,.json,.jsonl,.ndjson,.log,.txt" className="sr-only" id="files" tabIndex={-1} aria-label="Log files"
              onChange={(e) => { setFiles([...(e.target.files ?? [])]); upload.reset(); e.target.value = ""; }} />
            {files.length ? <ul className="space-y-0.5">{files.map((f) => <li key={f.name}>{f.name} <span className="text-muted">({fileSize(f.size)})</span></li>)}</ul>
              : <p className="text-muted">Drop log files here: CSV, Excel, JSON, JSONL, LOG or TXT</p>}
            <Button onClick={() => input.current?.click()} disabled={upload.isPending}>{files.length ? "Choose other files" : "Choose files"}</Button>
          </div>
          <div className="space-y-3">
            <Field label="Format">{(id) => <Select id={id} value={format} onChange={(e) => setFormat(e.target.value)}>{FORMATS.map(([v, n]) => <option key={v} value={v}>{n}</option>)}</Select>}</Field>
            <Field label="Time zone" hint="Used only for timestamps that do not state one.">{(id, hint) => <Select id={id} aria-describedby={hint} value={zone} onChange={(e) => setZone(e.target.value)}>
              {ZONES.map((z) => <option key={z}>{z}</option>)}</Select>}</Field>
            <Button type="submit" variant="primary" className="w-full" disabled={!files.length} busy={upload.isPending}><Upload />{upload.isPending ? "Reading the file" : "Import"}</Button>
          </div>
        </form>
        {upload.error && <div className="mt-3"><ErrorNote error={upload.error} /></div>}
      </Panel>
      <Panel title="Imports" flush>
        <Loaded query={query}>{(d) => d.items.length ? (
          <>
            <Table head={["File", "Format", "State", "Stored", "Duplicates", "Invalid", "Findings", "Uploaded"]} minWidth={860}>
              {d.items.map((i) => (
                <tr key={i.id} className="hover:bg-raised">
                  <td className="w-full"><button className="text-left break-all link" onClick={() => set({ open: i.id, page })}>{i.filename}</button></td>
                  <td className="whitespace-nowrap">{i.detected_format ? SHORT[i.detected_format] : "–"}</td>
                  <td className={`whitespace-nowrap ${i.status === "failed" ? "font-semibold" : ""}`}>{STATE[i.status]}</td>
                  {[i.accepted, i.duplicates, i.invalid].map((n, k) => <td key={k} className="tabular-nums">{number(n)}</td>)}
                  <td className="tabular-nums">{i.report.detection ? number(i.report.detection.findings) : "–"}</td>
                  <td className="whitespace-nowrap">{shortDateTime(i.created_at)}</td>
                </tr>
              ))}
            </Table>
            <Pagination page={d.page} pageSize={d.page_size} total={d.total} noun="import" onChange={(p) => set({ page: p })} />
          </>
        ) : <Empty title="Nothing imported yet" />}</Loaded>
      </Panel>
      {review && <FieldMappingDialog key={`${review.files.length}-${review.files[0].name}`} filename={review.files[0].name} waiting={review.files.length - 1}
        preview={review.preview} busy={confirm.isPending} error={confirm.error}
        onClose={() => { setReview(null); confirm.reset(); }}
        onConfirm={(mapping, remember) => confirm.mutate({ files: review.files, mapping, remember })} />}
      {open && <Report job={open} onClose={() => set({ open: "", page })} />}
    </>
  );
}

function Counts({ title, values }: { title: string; values?: Record<string, number> }) {
  const rows = Object.entries(values ?? {}).sort((a, b) => b[1] - a[1]);
  if (!rows.length) return null;
  return <section><h2 className="mb-2">{title}</h2><Facts items={rows.map(([k, v]) => [label(k), <span key={k} className="tabular-nums">{number(v)}</span>])} /></section>;
}

export function Report({ job, onClose }: { job: Ingestion; onClose: () => void }) {
  const { base } = useScope();
  const r = job.report;
  const part = (n: number) => (job.total_records ? `${number(n)} (${share(n, job.total_records)})` : number(n));
  return (
    <Dialog side title={`Import report: ${job.filename}`} onClose={onClose}>
      <div className="space-y-6">
        {job.error && <p role="alert" className="rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-danger">{job.error}</p>}
        {r.truncated && <p className="rounded-md border px-3 py-2">The file has more records than allowed per import. Only the first {number(job.total_records)} were read; split the file to import the rest.</p>}
        <Facts items={[
          ["State", STATE[job.status]], ["Records read", number(job.total_records)], ["Stored", part(job.accepted)],
          ["Duplicates skipped", part(job.duplicates)], ["Invalid", part(job.invalid)],
          ["Without an address", r.without_source_ip === undefined ? "–" : number(r.without_source_ip)],
          ["First event", r.first_event ? dateTime(r.first_event) : "–"], ["Last event", r.last_event ? dateTime(r.last_event) : "–"],
          ["Format", `${job.detected_format ? FORMAT_NAME[job.detected_format] : "Unknown"}${job.requested_format === "auto" ? ", detected" : ", chosen"}`],
          ["Time zone", job.timezone], ["Size", fileSize(job.size_bytes)], ["SHA-256", <Mono key="h">{job.sha256}</Mono>],
          ["New findings", r.detection ? `${number(r.detection.findings)} (${number(r.detection.from_rules ?? 0)} from rules, ${number(r.detection.from_model ?? 0)} from the anomaly model)` : "–"],
        ]} />
        {job.accepted > 0 && <Link className="block font-medium link" to={`${base}/events?ingestion_id=${job.id}`} onClick={onClose}>Show the {plural(job.accepted, "stored event")}</Link>}
        {r.mapping && <section><h2 className="mb-2">How the columns were read</h2>
          <Facts items={Object.entries(r.mapping.columns).map(([column, field]) => [column, label(field)])} /></section>}
        <Counts title="Categories" values={r.categories} />
        <Counts title="Outcomes" values={r.outcomes} />
        <Counts title="Why records were rejected" values={r.invalid_reasons} />
        {!!r.error_samples?.length && <section><h2 className="mb-2">Rejected lines{job.invalid > r.error_samples.length && `, first ${r.error_samples.length}`}</h2>
          <ul className="space-y-1">{r.error_samples.map((e) => <li key={e.line}><Mono>Line {e.line}</Mono>: {e.reason}</li>)}</ul></section>}
      </div>
    </Dialog>
  );
}
