import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { getToken, refresh } from "./api";

// Which cached queries each server message makes stale. Keys start with [scope id, name].
const AFFECTS: Record<string, string[]> = {
  ingestion: ["ingestions", "events", "dashboard", "overview"],
  findings: ["findings", "dashboard", "events", "overview"],
  incidents: ["incidents", "dashboard", "findings", "overview"],
  models: ["models", "dashboard", "findings"],
  rescan: ["findings", "dashboard", "models", "overview"],
  notifications: ["notifications"],
};

/** Keeps one WebSocket per organization. Messages are hints to refetch; they contain no log data. */
export function useRealtime(orgId: string): boolean {
  const client = useQueryClient();
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    let socket: WebSocket | null = null;
    let timer: ReturnType<typeof setTimeout>;
    let attempts = 0;
    let stopped = false;

    const connect = () => {
      socket = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/api/ws`);
      socket.onopen = () => socket?.send(JSON.stringify({ token: getToken(), org_id: orgId }));
      socket.onmessage = ({ data }) => {
        const message = JSON.parse(data);
        if (message.type === "ready") {
          // Anything may have changed while disconnected.
          if (attempts > 0) client.invalidateQueries();
          attempts = 0;
          setConnected(true);
          return;
        }
        for (const name of AFFECTS[message.type] ?? []) {
          client.invalidateQueries({ predicate: ({ queryKey }) =>
            queryKey[1] === name && [message.workspace_id, orgId].includes(queryKey[0] as string) });
        }
      };
      socket.onclose = async ({ code }) => {
        setConnected(false);
        if (stopped) return;
        attempts += 1;
        // 4401 and 4408 mean the token is no longer accepted.
        if (code === 4401 || code === 4408) await refresh().catch(() => false);
        if (!stopped) timer = setTimeout(connect, Math.min(1000 * 2 ** attempts, 30_000));
      };
    };
    connect();
    return () => { stopped = true; clearTimeout(timer); socket?.close(); };
  }, [client, orgId]);

  return connected;
}
