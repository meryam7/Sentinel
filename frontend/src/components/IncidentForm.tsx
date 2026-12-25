import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useNavigate } from "react-router";
import { api } from "../lib/api";
import { label, plural } from "../lib/format";
import { useScope } from "../lib/session";
import { SEVERITIES, type Incident, type IncidentDetail, type Member, type Page, type Severity } from "../lib/types";
import { Button, Dialog, ErrorNote, Field, Input, Select, Textarea } from "./ui";

export function useMembers() {
  const { orgUrl, org } = useScope();
  return useQuery({ queryKey: [org.org_id, "members"], queryFn: () => api.get<Member[]>(`${orgUrl}/members`) });
}

export function IncidentForm({ onClose, findingIds = [], eventIds = [], title = "", severity = "medium" }: {
  onClose: () => void; findingIds?: string[]; eventIds?: number[]; title?: string; severity?: Severity;
}) {
  const { wsUrl, workspace, base } = useScope();
  const client = useQueryClient();
  const navigate = useNavigate();
  const members = useMembers();
  const evidence = findingIds.length + eventIds.length;
  const [target, setTarget] = useState("");
  const open = useQuery({ queryKey: [workspace.id, "incidents", "options"], enabled: evidence > 0,
    queryFn: () => api.get<Page<Incident>>(`${wsUrl}/incidents?page_size=100`) });
  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => target
      ? api.post<IncidentDetail>(`${wsUrl}/incidents/${target}/evidence`, { finding_ids: findingIds, event_ids: eventIds })
      : api.post<IncidentDetail>(`${wsUrl}/incidents`, body),
    onSuccess: (incident) => {
      client.invalidateQueries({ queryKey: [workspace.id] });
      navigate(`${base}/incidents/${incident.id}`);
    },
  });
  return (
    <Dialog title={evidence ? "Add to an incident" : "New incident"} onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => {
        e.preventDefault();
        const f = new FormData(e.currentTarget);
        save.mutate({ title: f.get("title"), description: f.get("description"), severity: f.get("severity"),
          assignee_id: f.get("assignee") || null, finding_ids: findingIds, event_ids: eventIds });
      }}>
        <ErrorNote error={save.error} />
        {evidence > 0 && (
          <>
            <p className="text-muted">Evidence: {[findingIds.length && plural(findingIds.length, "finding"),
              eventIds.length && plural(eventIds.length, "event")].filter(Boolean).join(" and ")}.</p>
            <Field label="Incident">{(id) => (
              <Select id={id} value={target} onChange={(e) => setTarget(e.target.value)}>
                <option value="">Create a new incident</option>
                {open.data?.items.filter((i) => !["resolved", "false_positive"].includes(i.status))
                  .map((i) => <option key={i.id} value={i.id}>INC-{i.number}: {i.title}</option>)}
              </Select>
            )}</Field>
          </>
        )}
        {!target && (
          <>
            <Field label="Title">{(id) => <Input id={id} name="title" required maxLength={200} defaultValue={title} autoFocus />}</Field>
            <Field label="Description">{(id) => <Textarea id={id} name="description" maxLength={10000} />}</Field>
            <div className="grid grid-cols-2 gap-4">
              <Field label="Severity">{(id) => <Select id={id} name="severity" defaultValue={severity}>
                {SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}</option>)}</Select>}</Field>
              <Field label="Assignee">{(id) => <Select id={id} name="assignee" defaultValue="">
                <option value="">Nobody yet</option>
                {members.data?.map((m) => <option key={m.user_id} value={m.user_id}>{m.full_name}</option>)}</Select>}</Field>
            </div>
          </>
        )}
        <div className="flex justify-end">
          <Button type="submit" variant="primary" busy={save.isPending}>{target ? "Add evidence" : "Create incident"}</Button>
        </div>
      </form>
    </Dialog>
  );
}
