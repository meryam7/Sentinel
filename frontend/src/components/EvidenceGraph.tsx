import { Background, Controls, ReactFlow, type Edge, type Node } from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { useMemo } from "react";
import { plural } from "../lib/format";
import type { IncidentDetail } from "../lib/types";

const STYLE = { background: "var(--surface)", color: "var(--ink)", border: "1px solid var(--line-strong)", borderRadius: 6,
  fontSize: 12, width: 210, padding: 8, textAlign: "left" as const };
const MAX_ENTITIES = 14;

/** Which addresses and accounts connect the findings and events of an incident. Exported for testing. */
export function buildGraph(i: IncidentDetail): { nodes: Node[]; edges: Edge[]; hidden: number } {
  const links = new Map<string, Map<string, number>>(); // entity -> origin -> events
  const connect = (entity: string, origin: string, n: number) => {
    const origins = links.get(entity) ?? new Map<string, number>();
    origins.set(origin, (origins.get(origin) ?? 0) + n);
    links.set(entity, origins);
  };
  for (const f of i.findings) {
    connect(`${f.entity_type}:${f.entity}`, f.id, f.event_count);
    for (const [key, type] of [["source_addresses", "src_ip"], ["usernames", "username"]] as const) {
      for (const { value, count } of (f.evidence[key] as { value: string; count: number }[] | undefined) ?? []) {
        if (value !== f.entity) connect(`${type}:${value}`, f.id, count);
      }
    }
  }
  for (const e of i.events) {
    if (e.src_ip) connect(`src_ip:${e.src_ip}`, "events", 1);
    if (e.username) connect(`username:${e.username}`, "events", 1);
  }
  const ranked = [...links].sort((a, b) => b[1].size - a[1].size
    || Math.max(...b[1].values()) - Math.max(...a[1].values()));
  const shown = ranked.slice(0, MAX_ENTITIES);
  const origins = [...i.findings.map((f) => ({ id: f.id, text: f.title })),
    ...(i.events.length ? [{ id: "events", text: plural(i.events.length, "attached event") }] : [])];
  const rows = Math.max(origins.length, shown.length, 1);
  const y = (index: number, count: number) => (index + (rows - count) / 2) * 70;
  const node = (id: string, label: string, x: number, top: number, extra = {}): Node => ({
    id, position: { x, y: top }, data: { label }, sourcePosition: "right", targetPosition: "left", style: { ...STYLE, ...extra },
  }) as Node;
  const nodes = [
    node("incident", `INC-${i.number}`, 0, y(0, 1), { width: 90, fontWeight: 600, borderColor: "var(--accent)" }),
    ...origins.map((o, n) => node(o.id, o.text, 170, y(n, origins.length))),
    ...shown.map(([key], n) => {
      const [type, ...rest] = key.split(":");
      const kind = type === "src_ip" ? "Address" : type === "username" ? "Account" : "Category";
      return node(key, `${kind}: ${rest.join(":")}`, 470, y(n, shown.length), { background: "var(--raised)" });
    }),
  ];
  const edges: Edge[] = [
    ...origins.map((o) => ({ id: `i-${o.id}`, source: "incident", target: o.id })),
    ...shown.flatMap(([key, from]) => [...from].map(([origin, n]) => ({ id: `${origin}-${key}`, source: origin, target: key,
      label: `${n}`, labelStyle: { fill: "var(--muted)" }, labelBgStyle: { fill: "var(--surface)" } }))),
  ];
  return { nodes, edges, hidden: ranked.length - shown.length };
}

export default function EvidenceGraph({ incident }: { incident: IncidentDetail }) {
  const { nodes, edges, hidden } = useMemo(() => buildGraph(incident), [incident]);
  return (
    <>
      <div className="h-80 rounded-md border">
        <ReactFlow key={nodes.length} nodes={nodes} edges={edges} fitView nodesDraggable={false} nodesConnectable={false}
          edgesFocusable={false} preventScrolling={false} zoomOnScroll={false} minZoom={0.3}>
          <Background color="var(--line)" /><Controls showInteractive={false} />
        </ReactFlow>
      </div>
      <p className="mt-2 text-xs text-muted">Numbers are event counts.{hidden > 0 && ` ${plural(hidden, "less connected node")} not shown.`}</p>
    </>
  );
}
