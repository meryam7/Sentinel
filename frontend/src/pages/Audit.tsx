import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { SearchBox } from "../components/SearchBox";
import { FilterSelect } from "../components/labels";
import { Empty, Loaded, Mono, PageHeader, Pagination, Panel, Table } from "../components/ui";
import { api, query as qs } from "../lib/api";
import { dateTime } from "../lib/format";
import { useFilters } from "../lib/filters";
import { useScope } from "../lib/session";
import type { AuditEntry, Page } from "../lib/types";

const AREAS = ["auth", "organization", "workspace", "member", "invitation", "ingestion", "detection", "rule", "model", "finding", "event", "incident"];

export function AuditPage() {
  const { orgUrl, org } = useScope();
  const { values: v, page, set } = useFilters(["action", "actor"] as const);
  const url = `${orgUrl}/audit${qs({ ...v, page })}`;
  const query = useQuery({ queryKey: [org.org_id, "audit", url], queryFn: () => api.get<Page<AuditEntry>>(url), placeholderData: keepPreviousData });
  return (
    <>
      <PageHeader title="Audit log" description={`Sign-ins and changes in ${org.org_name}. Entries cannot be edited here.`} />
      <div className="mb-3 flex flex-wrap gap-2">
        <FilterSelect name="Area" options={AREAS} value={v.action} onChange={(action) => set({ action })} />
        <SearchBox className="w-full sm:w-64" label="Search by e-mail" value={v.actor} onSearch={(actor) => set({ actor })} />
      </div>
      <Panel flush><Loaded query={query}>{(d) => d.items.length ? <>
        <Table head={["Time", "Person", "Action", "Details", "Address"]} minWidth={860}>
          {d.items.map((a) => <tr key={a.id}><td className="whitespace-nowrap tabular-nums">{dateTime(a.created_at)}</td><td>{a.actor_email ?? "System"}</td>
            <td className="whitespace-nowrap"><Mono>{a.action}</Mono></td>
            <td className="w-full max-w-0 text-muted"><p className="line-clamp-2 break-words">{Object.entries(a.detail).map(([k, x]) => `${k}: ${typeof x === "object" ? JSON.stringify(x) : x}`).join(", ") || "–"}</p></td>
            <td><Mono>{a.ip ?? "–"}</Mono></td></tr>)}
        </Table>
        <Pagination page={d.page} pageSize={d.page_size} total={d.total} noun="record" onChange={(p) => set({ page: p })} />
      </> : <Empty title="No entries match" />}</Loaded></Panel>
    </>
  );
}
