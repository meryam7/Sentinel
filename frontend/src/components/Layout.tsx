import {
  Bell, BrainCircuit, FileUp, FolderSearch, House, LayoutDashboard, List, LogOut, Menu, Monitor, Moon, ScrollText, Settings,
  SlidersHorizontal, Sun, TriangleAlert,
} from "lucide-react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Suspense, useEffect, useRef, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { api } from "../lib/api";
import { shortDateTime } from "../lib/format";
import { useRealtime } from "../lib/realtime";
import { useScope, useSession } from "../lib/session";
import { applyTheme, type Theme } from "../lib/theme";
import type { Me, Notification } from "../lib/types";
import { SeverityLabel } from "./labels";
import { Button, Loading, Select } from "./ui";

const NAV = [
  ["overview", "Overview", House], ["dashboard", "Dashboard", LayoutDashboard], ["findings", "Findings", TriangleAlert], ["incidents", "Incidents", FolderSearch],
  ["events", "Events", List], ["ingestion", "Log import", FileUp], ["rules", "Detection rules", SlidersHorizontal],
  ["models", "Anomaly model", BrainCircuit],
] as const;

export function Logo() {
  return (
    <span className="flex items-center gap-2.5 text-base font-semibold tracking-tight">
      <img src="/favicon.svg" alt="" className="size-7" />Sentinel
    </span>
  );
}

function useMenu() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const close = (e: Event) => {
      if (e instanceof KeyboardEvent ? e.key === "Escape" : !ref.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", close);
    return () => { document.removeEventListener("mousedown", close); document.removeEventListener("keydown", close); };
  }, [open]);
  return { open, setOpen, ref };
}

function Notifications() {
  const { orgUrl, org } = useScope();
  const client = useQueryClient();
  const navigate = useNavigate();
  const { open, setOpen, ref } = useMenu();
  const key = [org.org_id, "notifications"];
  const { data } = useQuery({ queryKey: key, queryFn: () => api.get<{ items: Notification[]; unread: number }>(`${orgUrl}/notifications`) });
  const done = { onSuccess: () => client.invalidateQueries({ queryKey: key }) };
  const readAll = useMutation({ mutationFn: () => api.post(`${orgUrl}/notifications/read-all`), ...done });
  const read = useMutation({ mutationFn: (id: string) => api.post(`${orgUrl}/notifications/${id}/read`), ...done });
  const unread = data?.unread ?? 0;
  return (
    <div className="relative" ref={ref}>
      <Button variant="ghost" className="relative px-2" aria-expanded={open} onClick={() => setOpen(!open)}
        aria-label={unread ? `Notifications, ${unread} unread` : "Notifications"}>
        <Bell />
        {unread > 0 && <span className="absolute -top-0.5 -right-0.5 min-w-4.5 rounded-full bg-accent px-1 text-center text-[11px] leading-4.5 font-semibold text-accent-ink tabular-nums">{unread > 99 ? "99+" : unread}</span>}
      </Button>
      {open && (
        <div className="fixed inset-x-3 top-14 z-30 max-h-[70dvh] overflow-y-auto rounded-lg border bg-surface shadow-xl sm:absolute sm:inset-x-auto sm:top-11 sm:right-0 sm:w-96">
          <div className="sticky top-0 flex items-center justify-between border-b bg-surface py-1.5 pr-2 pl-4">
            <h2>Notifications</h2>
            <Button variant="ghost" className="h-8 text-xs" disabled={!unread} onClick={() => readAll.mutate()}>Mark all as read</Button>
          </div>
          {!data?.items.length && <p className="px-4 py-10 text-center text-muted">No notifications yet.</p>}
          <ul className="divide-y divide-line">
            {data?.items.map((n) => (
              <li key={n.id}>
                <button className="w-full space-y-1 px-4 py-3 text-left hover:bg-raised" onClick={() => {
                  if (!n.read_at) read.mutate(n.id);
                  if (n.link) navigate(n.link);
                  setOpen(false);
                }}>
                  <span className={`block ${n.read_at ? "" : "font-semibold"}`}>{n.title}{!n.read_at && <span className="sr-only"> (unread)</span>}</span>
                  <span className="block text-xs text-muted">{n.body}</span>
                  <span className="flex items-center gap-3 text-xs text-muted"><SeverityLabel value={n.severity} />{shortDateTime(n.created_at)}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

const THEMES: Record<Theme, [Theme, typeof Sun, string]> = {
  system: ["light", Monitor, "Theme: same as the system"], light: ["dark", Sun, "Theme: light"], dark: ["system", Moon, "Theme: dark"],
};
function ThemeButton() {
  const { me } = useSession();
  const client = useQueryClient();
  const [next, Icon, name] = THEMES[me!.user.settings.theme];
  return (
    <Button variant="ghost" className="px-2" aria-label={name} title={name} onClick={async () => {
      applyTheme(next);
      const settings = { ...me!.user.settings, theme: next };
      client.setQueryData<Me>(["me"], (old) => old && { ...old, user: { ...old.user, settings } });
      await api.patch("/api/auth/me", { settings }).catch(() => client.invalidateQueries({ queryKey: ["me"] }));
    }}><Icon /></Button>
  );
}

export function Layout() {
  const { me, signOut } = useSession();
  const { org, workspace, base, isAdmin } = useScope();
  const connected = useRealtime(org.org_id);
  const navigate = useNavigate();
  const location = useLocation();
  const [menu, setMenu] = useState(false);
  useEffect(() => setMenu(false), [location.pathname]);

  const link = ({ isActive }: { isActive: boolean }) =>
    `flex items-center gap-3 rounded-md px-3 py-2 font-medium [&_svg]:size-4 ${isActive ? "bg-accent text-accent-ink" : "text-muted hover:bg-raised hover:text-ink"}`;
  return (
    <div className="lg:grid lg:min-h-dvh lg:grid-cols-[15rem_minmax(0,1fr)]">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded focus:bg-surface focus:px-3 focus:py-2">Skip to content</a>
      {menu && <button aria-label="Close menu" className="fixed inset-0 z-30 bg-black/50 lg:hidden" onClick={() => setMenu(false)} />}
      <aside data-theme="dark" className={`text-ink ${menu ? "flex" : "hidden"} fixed inset-y-0 left-0 z-40 w-64 flex-col gap-5 border-r bg-surface glow p-3 lg:sticky lg:top-0 lg:flex lg:h-dvh lg:w-auto`}>
        <div className="px-3 pt-2"><Logo /></div>
        <div className="space-y-1 px-1">
          <label htmlFor="workspace" className="block px-2 text-xs text-muted">Workspace</label>
          <Select id="workspace" value={workspace.id} onChange={(e) => navigate(`/w/${e.target.value}/overview`)}>
            {me!.memberships.map((m) => (
              <optgroup key={m.org_id} label={m.org_name}>
                {m.workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
              </optgroup>
            ))}
          </Select>
        </div>
        <nav aria-label="Main" className="flex-1 space-y-0.5 overflow-y-auto">
          {NAV.map(([path, name, Icon]) => <NavLink key={path} to={`${base}/${path}`} className={link}><Icon aria-hidden />{name}</NavLink>)}
        </nav>
        <nav aria-label="Administration" className="space-y-0.5">
          {isAdmin && <NavLink to={`${base}/audit`} className={link}><ScrollText aria-hidden />Audit log</NavLink>}
          <NavLink to={`${base}/settings`} className={link}><Settings aria-hidden />Settings</NavLink>
        </nav>
        <div className="flex items-center justify-between gap-2 border-t pt-3 pl-3">
          <span className="min-w-0"><span className="block truncate font-medium">{me!.user.full_name}</span>
            <span className="block truncate text-xs text-muted">{org.role === "admin" ? "Administrator" : "Analyst"}, {org.org_name}</span></span>
          <Button variant="ghost" className="px-2" aria-label="Sign out" title="Sign out" onClick={signOut}><LogOut /></Button>
        </div>
      </aside>
      <div className="min-w-0">
        <div className="sticky top-0 z-20 flex h-13 items-center gap-2 border-b bg-surface px-4 lg:justify-end lg:px-8">
          <Button variant="ghost" className="-ml-2 px-2 lg:hidden" aria-label="Open menu" onClick={() => setMenu(true)}><Menu /></Button>
          <Link to={`${base}/overview`} className="mr-auto lg:hidden"><Logo /></Link>
          <span role="status" className="flex items-center gap-1.5 text-xs text-muted"><span className={`size-2 rounded-full border border-ink ${connected ? "bg-ink" : ""}`} aria-hidden />{connected ? "Live" : "Reconnecting"}</span>
          <ThemeButton /><Notifications />
        </div>
        <main id="main" className="mx-auto max-w-[88rem] px-4 py-6 lg:px-8"><Suspense fallback={<Loading />}><Outlet /></Suspense></main>
      </div>
    </div>
  );
}
