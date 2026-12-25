import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { EventTable } from "../components/EventTable";
import { IncidentForm } from "../components/IncidentForm";
import { FilterSelect, StatusFilter } from "../components/labels";
import { SearchBox } from "../components/SearchBox";
import { Button, Empty, Loaded, PageHeader, Pagination, Panel } from "../components/ui";
import { api, query as qs } from "../lib/api";
import { dateTime, plural } from "../lib/format";
import { useFilters } from "../lib/filters";
import { useScope } from "../lib/session";
import { CATEGORIES, type LogEvent, type Page } from "../lib/types";

const NAMES = ["q", "src_ip", "username", "category", "outcome", "status", "start", "end", "ingestion_id", "sort"] as const;

export function PeriodNote({ start, end, onClear }: { start: string; end: string; onClear: () => void }) {
  if (!start && !end) return null;
  return (
    <span className="flex items-center gap-1 text-muted">
      {start && `From ${dateTime(start)} `}{end && `until ${dateTime(end)}`}
      <Button variant="ghost" className="h-7 px-2 text-xs" onClick={onClear}>Remove period</Button>
    </span>
  );
}

export function EventsPage() {
  const { wsUrl, workspace } = useScope();
  const { values: v, page, set, clear, active } = useFilters(NAMES);
  const [selected, setSelected] = useState(new Set<number>());
  const [creating, setCreating] = useState(false);
  const url = `${wsUrl}/events${qs({ ...v, page, page_size: 50 })}`;
  const query = useQuery({ queryKey: [workspace.id, "events", url], queryFn: () => api.get<Page<LogEvent>>(url), placeholderData: keepPreviousData });
  return (
    <>
      <PageHeader title="Events" description="Normalized records from imported logs. Select events to attach them to an incident."
        actions={<Button variant="primary" disabled={!selected.size} onClick={() => setCreating(true)}>
          {selected.size ? `Add ${plural(selected.size, "event")} to an incident` : "Add to an incident"}</Button>} />
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <SearchBox className="w-full sm:w-64" label="Search message, path or host" value={v.q} onSearch={(q) => set({ q })} />
        <SearchBox className="w-full sm:w-44" label="Source address" value={v.src_ip} onSearch={(src_ip) => set({ src_ip })} />
        <SearchBox className="w-full sm:w-36" label="Account" value={v.username} onSearch={(username) => set({ username })} />
        <FilterSelect name="Category" options={CATEGORIES} value={v.category} onChange={(category) => set({ category })} />
        <FilterSelect name="Outcome" options={["success", "failure", "unknown"]} value={v.outcome} onChange={(outcome) => set({ outcome })} />
        <StatusFilter value={v.status} onChange={(status) => set({ status })} />
        <Button onClick={() => set({ sort: v.sort === "oldest" ? "" : "oldest" })}>{v.sort === "oldest" ? "Oldest first" : "Newest first"}</Button>
        {active && <Button variant="ghost" onClick={clear}>Clear filters</Button>}
      </div>
      <PeriodNote start={v.start} end={v.end} onClear={() => set({ start: "", end: "" })} />
      <Panel flush className="mt-3">
        <Loaded query={query}>{(d) => d.items.length ? (
          <>
            <EventTable events={d.items} selected={selected} onSelect={(ids, on) => setSelected((old) => {
              const next = new Set(old);
              for (const id of ids) { if (on) next.add(id); else next.delete(id); }
              return next;
            })} />
            <Pagination page={d.page} pageSize={d.page_size} total={d.total} noun="event" onChange={(p) => set({ page: p })} />
          </>
        ) : <Empty title={active ? "No events match these filters" : "No events yet"} />}</Loaded>
      </Panel>
      {creating && <IncidentForm eventIds={[...selected]} onClose={() => setCreating(false)} />}
    </>
  );
}
