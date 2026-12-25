import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { api } from "../lib/api";
import { dateTime, label, number } from "../lib/format";
import { useScope } from "../lib/session";
import type { LogEvent, Status } from "../lib/types";
import { StatusLabel, StatusSelect } from "./labels";
import { Dialog, ErrorNote, Facts, Loaded, Mono, Table } from "./ui";

const summary = (e: LogEvent) =>
  e.path ? `${e.method ?? ""} ${e.path}${e.status_code ? ` (${e.status_code})` : ""}`.trim()
    : e.category === "firewall" && e.dst_port !== null ? `${label(e.action)}, port ${e.dst_port}` : e.message ?? label(e.action);

export function EventTable({ events, selected, onSelect, action, compact }: {
  events: LogEvent[]; selected?: Set<number>; onSelect?: (ids: number[], on: boolean) => void;
  action?: (e: LogEvent) => ReactNode; compact?: boolean;
}) {
  const [openId, setOpenId] = useState<number | null>(null);
  const open = events.find((e) => e.id === openId);
  const all = events.length > 0 && events.every((e) => selected?.has(e.id));
  const head: ReactNode[] = ["Time", "Category", "Outcome", "Source", "Account", "Detail"];
  if (!compact) head.push("Status");
  if (action) head.push("");
  if (onSelect) head.unshift(<input key="all" type="checkbox" aria-label="Select all on this page" checked={all}
    onChange={(e) => onSelect(events.map((x) => x.id), e.target.checked)} />);
  return (
    <>
      <Table head={head} minWidth={compact ? 640 : 860}>
        {events.map((e) => (
          <tr key={e.id} className="hover:bg-raised">
            {onSelect && <td><input type="checkbox" aria-label={`Select event ${e.id}`} checked={selected!.has(e.id)}
              onChange={(x) => onSelect([e.id], x.target.checked)} /></td>}
            <td className="whitespace-nowrap">
              <button className="link tabular-nums" onClick={() => setOpenId(e.id)}>{dateTime(e.ts)}</button>
            </td>
            <td>{label(e.category)}</td>
            <td>{label(e.outcome)}</td>
            <td><Mono>{e.src_ip ?? "–"}</Mono></td>
            <td className="max-w-36 truncate">{e.username ?? "–"}</td>
            <td className="w-full max-w-0 truncate"><Mono>{summary(e)}</Mono></td>
            {!compact && <td><StatusLabel value={e.status} /></td>}
            {action && <td className="text-right">{action(e)}</td>}
          </tr>
        ))}
      </Table>
      {open && <EventDialog event={open} onClose={() => setOpenId(null)} />}
    </>
  );
}

function EventDialog({ event: e, onClose }: { event: LogEvent; onClose: () => void }) {
  const { wsUrl, workspace, base } = useScope();
  const client = useQueryClient();
  const nearby = useQuery({ queryKey: [workspace.id, "events", "around", e.id], enabled: !!e.src_ip,
    queryFn: () => api.get<LogEvent[]>(`${wsUrl}/events/around/${e.id}`) });
  const mark = useMutation({
    mutationFn: (status: Status) => api.patch<LogEvent>(`${wsUrl}/events/${e.id}`, { status }),
    onSuccess: () => Promise.all(["events", "findings", "incidents"].map((name) =>
      client.invalidateQueries({ queryKey: [workspace.id, name] }))),
  });
  const optional: [string, ReactNode][] = [
    ["Destination", e.dst_ip && <Mono>{e.dst_ip}</Mono>], ["Port", e.dst_port], ["Host", e.host],
    ["Request", e.path && <Mono>{e.method} {e.path}</Mono>], ["HTTP status", e.status_code],
    ["Size", e.bytes !== null && `${number(e.bytes)} bytes`], ["Client", e.user_agent],
    ["Country", e.country && `${e.country} (reported by the log source)`],
    ["Session", e.session_seconds !== null && `${number(Math.round(e.session_seconds))} seconds`],
    ["Message", e.message && <Mono>{e.message}</Mono>],
  ];
  return (
    <Dialog side title={`${label(e.category)} event`} onClose={onClose}>
      <div className="space-y-6">
        <ErrorNote error={mark.error} />
        <div className="max-w-56"><StatusSelect name="Event status" value={e.status} disabled={mark.isPending} onChange={(s) => mark.mutate(s)} /></div>
        <Facts items={[
          ["Time", dateTime(e.ts)], ["Action", label(e.action)], ["Outcome", label(e.outcome)],
          ["Source", e.src_ip && <Link className="link" to={`${base}/events?src_ip=${encodeURIComponent(e.src_ip)}`} onClick={onClose}><Mono>{e.src_ip}</Mono></Link>],
          ["Account", e.username], ...optional.filter(([, v]) => v !== null && v !== false && v !== ""),
        ]} />
        {e.src_ip && (
          <section className="space-y-2">
            <h2>Same source, 5 minutes before and after</h2>
            <Loaded query={nearby}>{(rows) => (
              <ol className="divide-y divide-line rounded-md border">
                {rows.map((r) => (
                  <li key={r.id} className={`flex gap-3 px-3 py-1.5 text-xs ${r.id === e.id ? "bg-accent-wash" : ""}`}>
                    <span className="shrink-0 text-muted tabular-nums">{dateTime(r.ts).slice(-8)}</span>
                    <span className="shrink-0">{label(r.outcome)}</span>
                    <span className="min-w-0 truncate font-mono">{summary(r)}</span>
                  </li>
                ))}
              </ol>
            )}</Loaded>
          </section>
        )}
      </div>
    </Dialog>
  );
}
