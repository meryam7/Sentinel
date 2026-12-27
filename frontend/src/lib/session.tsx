import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useParams } from "react-router";
import { api, getToken, refresh, setSignedOutHandler, setToken } from "./api";
import { setTimeZone } from "./format";
import { applyTheme } from "./theme";
import type { Me } from "./types";

interface Session {
  status: "loading" | "signed-out" | "signed-in" | "unavailable";
  me: Me | undefined;
  signIn: (path: "login" | "register", body: unknown) => Promise<void>;
  signOut: () => Promise<void>;
}
const Context = createContext<Session | null>(null);

export function SessionProvider({ children }: { children: ReactNode }) {
  const client = useQueryClient();
  const [hasToken, setHasToken] = useState<boolean | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setSignedOutHandler(() => { setHasToken(false); client.clear(); });
    refresh().then(setHasToken, () => { if (!getToken()) setFailed(true); });
  }, [client]);

  const me = useQuery({ queryKey: ["me"], queryFn: () => api.get<Me>("/api/auth/me"), enabled: hasToken === true });
  const settings = me.data?.user.settings;
  if (settings) setTimeZone(settings.timezone);
  useEffect(() => { if (settings) applyTheme(settings.theme); }, [settings?.theme]);

  const signIn = useCallback(async (path: "login" | "register", body: unknown) => {
    const { access_token } = await api.post<{ access_token: string }>(`/api/auth/${path}`, body);
    client.clear();
    setToken(access_token);
    setHasToken(true);
  }, [client]);
  const signOut = useCallback(async () => {
    await api.post("/api/auth/logout").catch(() => {});
    setToken(null);
    setHasToken(false);
    client.clear();
  }, [client]);

  const status = failed || me.isError ? "unavailable"
    : hasToken === false ? "signed-out" : hasToken && me.data ? "signed-in" : "loading";
  const value = useMemo(() => ({ status, me: me.data, signIn, signOut }) as Session, [status, me.data, signIn, signOut]);
  return <Context value={value}>{children}</Context>;
}

export function useSession(): Session {
  const value = useContext(Context);
  if (!value) throw new Error("useSession needs SessionProvider");
  return value;
}

/** The workspace in the URL together with its organization, role and API base paths. */
export function useScope() {
  const { wsId } = useParams();
  const { me } = useSession();
  for (const org of me?.memberships ?? []) {
    const workspace = org.workspaces.find((w) => w.id === wsId);
    if (workspace) {
      const orgUrl = `/api/orgs/${org.org_id}`;
      return { org, workspace, orgUrl, wsUrl: `${orgUrl}/workspaces/${workspace.id}`, isAdmin: org.role === "admin",
               base: `/w/${workspace.id}` };
    }
  }
  throw new Error("No workspace in scope");
}
