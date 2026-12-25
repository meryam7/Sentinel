import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { SeverityLabel } from "../components/labels";
import { Button, Dialog, ErrorNote, Field, Input, Loaded, PageHeader, Panel, Select, Textarea } from "../components/ui";
import { api } from "../lib/api";
import { label } from "../lib/format";
import { useScope } from "../lib/session";
import { SEVERITIES, type Rule, type RuleType } from "../lib/types";

export function RulesPage() {
  const { orgUrl, org, isAdmin } = useScope();
  const client = useQueryClient();
  const key = [org.org_id, "rules"];
  const rules = useQuery({ queryKey: key, queryFn: () => api.get<Rule[]>(`${orgUrl}/rules`) });
  const types = useQuery({ queryKey: [org.org_id, "rule-types"], queryFn: () => api.get<RuleType[]>(`${orgUrl}/rules/types`), staleTime: Infinity });
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const toggle = useMutation({ mutationFn: (r: Rule) => api.patch(`${orgUrl}/rules/${r.id}`, { enabled: !r.enabled }),
    onSettled: () => client.invalidateQueries({ queryKey: key }) });
  return (
    <>
      <PageHeader title="Detection rules" description={`Rules apply to every workspace of ${org.org_name}. Changes affect new imports; use “Run detection again” on the Findings page to apply them to stored events.`}
        actions={isAdmin && <Button variant="primary" onClick={() => setEditing("new")}>New rule</Button>} />
      <div className="mb-3"><ErrorNote error={toggle.error} /></div>
      <Panel flush>
        <Loaded query={rules}>{(rows) => (
          <ul className="divide-y divide-line">
            {rows.map((r) => {
              const type = types.data?.find((t) => t.key === r.type);
              return (
                <li key={r.id} className="grid gap-x-6 gap-y-2 px-4 py-4 md:grid-cols-[1fr_auto]">
                  <div className={r.enabled ? "" : "opacity-60"}>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1"><h2>{r.name}</h2><SeverityLabel value={r.severity} />{!r.enabled && <span>Disabled</span>}</div>
                    <p className="mt-1 max-w-[75ch] text-muted">{r.description}</p>
                    <dl className="mt-2 flex flex-wrap gap-x-5 gap-y-1">
                      {Object.entries(r.params).map(([k, v]) => <div key={k} className="flex gap-1.5"><dt className="text-muted">{type?.params[k]?.label ?? label(k)}</dt>
                        <dd className="font-medium tabular-nums">{v === "src_ip" ? "Address" : v === "username" ? "Account" : v}</dd></div>)}
                    </dl>
                  </div>
                  {isAdmin && <div className="flex items-start gap-2">
                    <Button disabled={toggle.isPending} onClick={() => toggle.mutate(r)}>{r.enabled ? "Disable" : "Enable"}</Button>
                    <Button onClick={() => setEditing(r)}>Edit</Button></div>}
                </li>
              );
            })}
          </ul>
        )}</Loaded>
      </Panel>
      {!isAdmin && <p className="mt-3 text-muted">Only administrators can change rules.</p>}
      {editing && types.data && <RuleForm rule={editing === "new" ? null : editing} types={types.data} onClose={() => setEditing(null)} />}
    </>
  );
}

function RuleForm({ rule, types, onClose }: { rule: Rule | null; types: RuleType[]; onClose: () => void }) {
  const { orgUrl, org } = useScope();
  const client = useQueryClient();
  const [typeKey, setTypeKey] = useState(rule?.type ?? types[0].key);
  const type = types.find((t) => t.key === typeKey)!;
  const saved = () => { client.invalidateQueries({ queryKey: [org.org_id, "rules"] }); onClose(); };
  const save = useMutation({
    mutationFn: (f: FormData) => {
      const params = Object.fromEntries(Object.entries(type.params).map(([k, p]) => [k, p.options.length ? f.get(k) : Number(f.get(k))]));
      const body = { name: f.get("rule_name"), description: f.get("rule_description"), severity: f.get("rule_severity"), params };
      return rule ? api.patch(`${orgUrl}/rules/${rule.id}`, body) : api.post(`${orgUrl}/rules`, { ...body, type: typeKey });
    }, onSuccess: saved });
  const remove = useMutation({ mutationFn: () => api.delete(`${orgUrl}/rules/${rule!.id}`), onSuccess: saved });
  return (
    <Dialog title={rule ? "Edit rule" : "New rule"} onClose={onClose}>
      <form key={typeKey} className="space-y-4" onSubmit={(e) => { e.preventDefault(); save.mutate(new FormData(e.currentTarget)); }}>
        <ErrorNote error={save.error ?? remove.error} />
        {!rule && <Field label="Detects" hint={type.description}>{(id, hint) => <Select id={id} aria-describedby={hint} value={typeKey} onChange={(e) => setTypeKey(e.target.value)}>
          {types.map((t) => <option key={t.key} value={t.key}>{t.name}</option>)}</Select>}</Field>}
        <Field label="Name">{(id) => <Input id={id} name="rule_name" required maxLength={120} defaultValue={rule?.name ?? ""} />}</Field>
        <Field label="Description">{(id) => <Textarea id={id} name="rule_description" maxLength={1000} rows={3} defaultValue={rule?.description ?? type.description} />}</Field>
        <div className="grid grid-cols-2 items-end gap-4">
          <Field label="Severity">{(id) => <Select id={id} name="rule_severity" defaultValue={rule?.severity ?? type.severity}>{SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}</option>)}</Select>}</Field>
          {Object.entries(type.params).map(([k, p]) => {
            const value = rule?.params[k] ?? p.default;
            return <Field key={k} label={p.label}>{(id) => p.options.length
              ? <Select id={id} name={k} defaultValue={String(value)}>{p.options.map((o) => <option key={o} value={o}>{o === "src_ip" ? "Address" : "Account"}</option>)}</Select>
              : <Input id={id} name={k} type="number" required min={p.min!} max={p.max!} step={Number.isInteger(p.default) && k !== "deviation" ? 1 : "any"} defaultValue={value} />}</Field>;
          })}
        </div>
        <div className="flex justify-between gap-2">
          {rule && !rule.is_default ? <Button variant="danger" busy={remove.isPending} onClick={() => remove.mutate()}>Delete rule</Button> : <span />}
          <Button type="submit" variant="primary" busy={save.isPending}>{rule ? "Save changes" : "Create rule"}</Button>
        </div>
      </form>
    </Dialog>
  );
}
