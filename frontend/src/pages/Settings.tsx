import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useMembers } from "../components/IncidentForm";
import { Button, Dialog, ErrorNote, Field, Input, Loaded, PageHeader, Panel, Select, Table } from "../components/ui";
import { api, setToken } from "../lib/api";
import { fullDay, label } from "../lib/format";
import { useScope, useSession } from "../lib/session";
import { applyTheme } from "../lib/theme";
import { SEVERITIES, type Invitation, type Org, type Role, type UserSettings, type Workspace } from "../lib/types";

const ROLE: Record<Role, string> = { admin: "Administrator", analyst: "Analyst" };

function Form({ save, children, button = "Save", saved = "Saved", busyLabel }: {
  save: (f: FormData) => Promise<unknown>; children: ReactNode; button?: string; saved?: string; busyLabel?: string;
}) {
  const m = useMutation({ mutationFn: ({ data }: { data: FormData; form: HTMLFormElement }) => save(data),
    onSuccess: (_, { form }) => { for (const p of form.querySelectorAll<HTMLInputElement>("input[type=password]")) p.value = ""; } });
  return (
    <form className="max-w-md space-y-4" onSubmit={(e) => { e.preventDefault(); m.mutate({ data: new FormData(e.currentTarget), form: e.currentTarget }); }}>
      <ErrorNote error={m.error} />{children}
      <div className="flex items-center gap-3"><Button type="submit" variant="primary" busy={m.isPending}>{m.isPending && busyLabel ? busyLabel : button}</Button>
        {m.isSuccess && <span role="status" className="text-ok">{saved}</span>}</div>
    </form>
  );
}
const severities = SEVERITIES.map((s) => <option key={s} value={s}>{label(s)}</option>);

export function SettingsPage() {
  const { me, signOut } = useSession();
  const { isAdmin, org } = useScope();
  const client = useQueryClient();
  const refreshMe = () => client.invalidateQueries({ queryKey: ["me"] });
  const user = me!.user;
  const endAll = useMutation({ mutationFn: () => api.post("/api/auth/logout-all"), onSuccess: signOut });
  return (
    <>
      <PageHeader title="Settings" />
      <div className="space-y-4">
        <div className="grid items-start gap-4 xl:grid-cols-2">
          <Panel title="Your profile">
            <Form save={async (f) => {
              const settings = { theme: f.get("theme"), timezone: f.get("timezone"), notify_min_severity: f.get("notify") } as UserSettings;
              await api.patch("/api/auth/me", { full_name: f.get("name"), settings });
              applyTheme(settings.theme);
              await refreshMe();
            }}>
              <Field label="Full name">{(id) => <Input id={id} name="name" required maxLength={120} defaultValue={user.full_name} />}</Field>
              <Field label="Theme">{(id) => <Select key={user.settings.theme} id={id} name="theme" defaultValue={user.settings.theme}>
                <option value="system">Same as the system</option><option value="light">Light</option><option value="dark">Dark</option></Select>}</Field>
              <Field label="Show times in">{(id) => <Select id={id} name="timezone" defaultValue={user.settings.timezone}><option value="local">My time zone</option><option value="utc">UTC</option></Select>}</Field>
              <Field label="Notify me from severity" hint="Applies on top of the organization's alert policy.">{(id) => <Select id={id} name="notify" defaultValue={user.settings.notify_min_severity}>{severities}</Select>}</Field>
            </Form>
          </Panel>
          <Panel title="Password and sessions">
            <Form button="Change password" saved="Password changed. Other sessions were signed out." save={async (f) => {
              const r = await api.post<{ access_token: string }>("/api/auth/me/password", { current_password: f.get("current"), new_password: f.get("new") });
              setToken(r.access_token);
            }}>
              <input type="text" name="username" autoComplete="username" value={user.email} readOnly hidden />
              <Field label="Current password">{(id) => <Input id={id} name="current" type="password" autoComplete="current-password" required />}</Field>
              <Field label="New password" hint="At least 12 characters.">{(id) => <Input id={id} name="new" type="password" autoComplete="new-password" minLength={12} maxLength={128} required />}</Field>
            </Form>
            <div className="mt-5 border-t pt-4"><Button busy={endAll.isPending} onClick={() => endAll.mutate()}>Sign out everywhere</Button></div>
          </Panel>
        </div>
        {isAdmin && <OrgPanels key={org.org_id} refreshMe={refreshMe} />}
        <Members />
        {isAdmin && <Workspaces refreshMe={refreshMe} />}
      </div>
    </>
  );
}

function OrgPanels({ refreshMe }: { refreshMe: () => Promise<void> }) {
  const { orgUrl, org } = useScope();
  const query = useQuery({ queryKey: [org.org_id, "org"], queryFn: () => api.get<Org>(orgUrl) });
  return (
    <Panel title="Organization and alert policy">
      <Loaded query={query}>{(o) => (
        <Form save={async (f) => {
          await api.patch(orgUrl, { name: f.get("name"), settings: { alert_min_severity: f.get("severity"), alert_min_findings: Number(f.get("count")) } });
          await refreshMe();
        }}>
          <Field label="Organization name">{(id) => <Input id={id} name="name" required maxLength={120} defaultValue={o.name} />}</Field>
          <div className="grid grid-cols-2 items-end gap-4">
            <Field label="Alert from severity">{(id) => <Select id={id} name="severity" defaultValue={o.settings.alert_min_severity}>{severities}</Select>}</Field>
            <Field label="Alert from this many findings">{(id) => <Input id={id} name="count" type="number" min={1} max={1000} required defaultValue={o.settings.alert_min_findings} />}</Field>
          </div>
          <p className="text-xs text-muted">Each import sends at most one notification, summarizing its new findings.</p>
        </Form>
      )}</Loaded>
    </Panel>
  );
}

function Members() {
  const { orgUrl, org, isAdmin } = useScope();
  const { me } = useSession();
  const client = useQueryClient();
  const members = useMembers();
  const [link, setLink] = useState<{ email: string; url: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const refresh = () => Promise.all(["members", "invitations"].map((k) => client.invalidateQueries({ queryKey: [org.org_id, k] })));
  const invitations = useQuery({ queryKey: [org.org_id, "invitations"], enabled: isAdmin, queryFn: () => api.get<Invitation[]>(`${orgUrl}/invitations`) });
  const act = useMutation({ mutationFn: (run: () => Promise<unknown>) => run(), onSettled: refresh });
  return (
    <Panel title="Members" flush>
      <div className="px-4 pb-3 empty:hidden"><ErrorNote error={act.error} /></div>
      <Loaded query={members}>{(rows) => (
        <Table head={["Name", "E-mail", "Role", "Joined", ""]} minWidth={640}>
          {rows.map((m) => <tr key={m.user_id}><td>{m.full_name}</td><td>{m.email}</td>
            <td>{isAdmin && m.user_id !== me!.user.id ? <Select aria-label={`Role of ${m.full_name}`} className="w-40" value={m.role} disabled={act.isPending}
              onChange={(e) => { const role = e.target.value; act.mutate(() => api.patch(`${orgUrl}/members/${m.user_id}`, { role })); }}>
              <option value="admin">Administrator</option><option value="analyst">Analyst</option></Select> : ROLE[m.role]}</td>
            <td className="whitespace-nowrap">{fullDay(m.joined_at)}</td>
            <td className="text-right">{isAdmin && m.user_id !== me!.user.id && <Button variant="ghost" className="h-7 text-xs" disabled={act.isPending}
              onClick={() => { if (confirm(`Remove ${m.full_name} from ${org.org_name}?`)) act.mutate(() => api.delete(`${orgUrl}/members/${m.user_id}`)); }}>Remove</Button>}</td></tr>)}
          {invitations.data?.map((i) => <tr key={i.id} className="text-muted"><td>Invited</td><td>{i.email}</td><td>{ROLE[i.role]}</td><td className="whitespace-nowrap">Expires {fullDay(i.expires_at)}</td>
            <td className="text-right"><Button variant="ghost" className="h-7 text-xs" onClick={() => act.mutate(() => api.delete(`${orgUrl}/invitations/${i.id}`))}>Revoke</Button></td></tr>)}
        </Table>
      )}</Loaded>
      {isAdmin && <div className="border-t p-4"><Form button="Create invitation" saved="" save={async (f) => {
        const r = await api.post<Invitation & { token: string }>(`${orgUrl}/invitations`, { email: f.get("email"), role: f.get("role") });
        setCopied(false);
        setLink({ email: r.email, url: `${location.origin}/register#invite=${r.token}` });
        await refresh();
      }}>
        <div className="grid grid-cols-[1fr_10rem] gap-4">
          <Field label="Invite by e-mail address">{(id) => <Input id={id} name="email" type="email" required />}</Field>
          <Field label="Role">{(id) => <Select id={id} name="role" defaultValue="analyst"><option value="analyst">Analyst</option><option value="admin">Administrator</option></Select>}</Field>
        </div>
      </Form></div>}
      {link && <Dialog title="Share this invitation" onClose={() => setLink(null)}><div className="space-y-4">
        <p>Send this link to {link.email}. Sentinel does not send e-mail, and the link is shown only once. It works for 7 days.</p>
        <Input readOnly value={link.url} aria-label="Invitation link" onFocus={(e) => e.target.select()} />
        <Button variant="primary" onClick={() => navigator.clipboard.writeText(link.url).then(() => setCopied(true))}>{copied ? "Copied" : "Copy link"}</Button></div></Dialog>}
    </Panel>
  );
}

function Workspaces({ refreshMe }: { refreshMe: () => Promise<void> }) {
  const { orgUrl, org, workspace } = useScope();
  const [removing, setRemoving] = useState<Workspace | null>(null);
  return (
    <Panel title="Workspaces" flush>
      <Table head={["Name", "Description", "Created", ""]} minWidth={560}>
        {org.workspaces.map((w) => <tr key={w.id}><td className="whitespace-nowrap">{w.name}{w.id === workspace.id && <span className="text-muted"> (open now)</span>}</td>
          <td className="w-full text-muted">{w.description || "–"}</td><td className="whitespace-nowrap">{fullDay(w.created_at)}</td>
          <td>{w.id !== workspace.id && <Button variant="ghost" className="h-7 text-xs" onClick={() => setRemoving(w)}>Delete</Button>}</td></tr>)}
      </Table>
      <div className="border-t p-4"><Form button="Create workspace" saved="Workspace created" save={async (f) => {
        await api.post(`${orgUrl}/workspaces`, { name: f.get("name"), description: f.get("description") });
        await refreshMe();
      }}>
        <Field label="New workspace">{(id) => <Input id={id} name="name" required maxLength={80} />}</Field>
        <Field label="Description">{(id) => <Input id={id} name="description" maxLength={500} />}</Field>
      </Form></div>
      {removing && <Dialog title={`Delete ${removing.name}`} onClose={() => setRemoving(null)}>
        <Form button="Delete permanently" save={async (f) => {
          await api.delete(`${orgUrl}/workspaces/${removing.id}?confirm=${encodeURIComponent(String(f.get("confirm")))}`);
          setRemoving(null);
          await refreshMe();
        }}><p>This deletes all events, findings, incidents and models in the workspace. It cannot be undone.</p>
          <Field label={`Type ${removing.name} to confirm`}>{(id) => <Input id={id} name="confirm" required autoComplete="off" />}</Field></Form></Dialog>}
    </Panel>
  );
}
