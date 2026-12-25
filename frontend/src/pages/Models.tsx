import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { ChartPanel } from "../components/charts";
import { Button, Dialog, Empty, ErrorNote, Facts, Field, Input, Loaded, Mono, PageHeader, Pagination, Panel, Select, Table } from "../components/ui";
import { api } from "../lib/api";
import { dateTime, fullDay, label, number, percent, plural, shortDateTime } from "../lib/format";
import { useScope } from "../lib/session";
import type { Benchmark, Model, Page, Score } from "../lib/types";

const STATE = { training: "Training", ready: "Ready", active: "Active", failed: "Failed" };
const NAME: Record<string, string> = { isolation_forest: "Isolation Forest", local_outlier_factor: "Local Outlier Factor",
  logistic_regression: "Logistic regression", random_forest: "Random forest", gradient_boosting: "Gradient boosting" };

export function ModelsPage() {
  const { wsUrl, workspace, isAdmin } = useScope();
  const client = useQueryClient();
  const key = [workspace.id, "models"];
  const models = useQuery({ queryKey: key, queryFn: () => api.get<Model[]>(`${wsUrl}/models`),
    refetchInterval: (q) => (q.state.data?.some((m) => m.status === "training") ? 4000 : false) });
  const benchmarks = useQuery({ queryKey: ["benchmarks"], queryFn: () => api.get<Benchmark[]>(`${wsUrl}/models/benchmarks`), staleTime: Infinity });
  const [training, setTraining] = useState(false);
  const [picked, setPicked] = useState<string | null>(null);
  const activate = useMutation({ mutationFn: (id: string) => api.post(`${wsUrl}/models/${id}/activate`), onSettled: () => client.invalidateQueries({ queryKey: key }) });
  const busy = models.data?.some((m) => m.status === "training");
  return (
    <>
      <PageHeader title="Anomaly model" description="An Isolation Forest learns how each source address usually behaves per time window and scores how unusual new windows are. The score is not a probability of an attack."
        actions={isAdmin && <Button variant="primary" disabled={busy} onClick={() => setTraining(true)}>{busy ? "Training in progress" : "Train a new version"}</Button>} />
      <div className="space-y-4">
        <ErrorNote error={activate.error} />
        <Loaded query={models}>{(rows) => {
          const shown = rows.find((m) => m.id === picked) ?? rows.find((m) => m.status === "active") ?? rows.find((m) => m.status === "ready");
          return (
            <div className="space-y-4">
              <Panel title="Versions" flush>
                {rows.length ? <Table head={["Version", "State", "Trained", "Training windows", "Flagged in holdout", "Confirmed by analysts", ""]} minWidth={860}>
                  {rows.map((m) => (
                    <tr key={m.id} className={m.id === shown?.id ? "bg-raised" : ""}>
                      <td>{m.trained_at ? <button className="font-medium link" onClick={() => setPicked(m.id)}>Version {m.version}</button> : `Version ${m.version}`}</td>
                      <td>{STATE[m.status]}{m.error && <span className="block max-w-xs text-xs text-danger">{m.error}</span>}</td>
                      <td className="whitespace-nowrap">{m.trained_at ? shortDateTime(m.trained_at) : "–"}</td>
                      <td className="tabular-nums">{m.metrics.train_windows ? number(m.metrics.train_windows) : "–"}</td>
                      <td className="tabular-nums">{m.metrics.holdout_flagged_ratio === undefined ? "–" : percent(m.metrics.holdout_flagged_ratio, 1)}</td>
                      <td>{m.triage.reviewed_precision === null ? "Not reviewed yet" : `${m.triage.confirmed} of ${m.triage.confirmed + m.triage.false_positive} reviewed`}</td>
                      <td className="text-right">{isAdmin && m.status === "ready" && <Button className="h-7 text-xs" busy={activate.isPending} onClick={() => activate.mutate(m.id)}>Activate</Button>}</td>
                    </tr>
                  ))}</Table> : <Empty title="No model yet"><p>Rules already run on every import. After importing a few days of ordinary activity, {isAdmin ? "train a model" : "ask an administrator to train a model"} to also find behaviour no rule describes.</p></Empty>}
              </Panel>
              {shown && <ModelDetail key={shown.id} model={shown} />}
            </div>
          );
        }}</Loaded>
        {benchmarks.data?.map((b) => (
          <Panel key={b.id} title={`Benchmark: ${b.title}`} flush>
            <p className="max-w-[80ch] px-4 pb-3 text-muted">{b.dataset}. {number(b.test_rows)} test rows, {number(b.positives)} of them positive. {b.caveat}</p>
            <Table head={["Model", "Precision", "Recall", "F1", "ROC AUC", "Average precision", ...(b.models[0].validation_f1 === undefined ? [] : ["F1 on validation"])]}>
              {b.models.map((m) => <tr key={m.name}><td>{NAME[m.name] ?? label(m.name)}</td>
                {[m.precision, m.recall, m.f1, m.roc_auc, m.average_precision, m.validation_f1].filter((v) => v !== undefined).map((v, i) => <td key={i} className="tabular-nums">{v!.toFixed(3)}</td>)}</tr>)}
            </Table>
          </Panel>
        ))}
      </div>
      {training && <TrainForm onClose={() => setTraining(false)} />}
    </>
  );
}

function ModelDetail({ model: m }: { model: Model }) {
  const { wsUrl, workspace, isAdmin } = useScope();
  const client = useQueryClient();
  const [page, setPage] = useState(1);
  const [only, setOnly] = useState(false);
  const scores = useQuery({ queryKey: [workspace.id, "models", m.id, "scores", page, only], placeholderData: keepPreviousData,
    queryFn: () => api.get<Page<Score>>(`${wsUrl}/models/${m.id}/scores?page=${page}&page_size=10&only_anomalies=${only}`) });
  const change = useMutation({ mutationFn: (threshold: number) => api.patch(`${wsUrl}/models/${m.id}`, { threshold }),
    onSuccess: () => client.invalidateQueries({ queryKey: [workspace.id] }) });
  const x = m.metrics;
  const bins = (x.histogram ?? []).map((h) => ({ ...h, at: h.from.toFixed(3) }));
  const mark = bins.findLast((h) => h.from <= (m.threshold ?? 0));
  const agree = (v?: number | null) => (v === null || v === undefined ? "Not available" : percent(v));
  return (
    <>
      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_26rem]">
        <ChartPanel title={`Version ${m.version}: distribution of scores`} rows={bins as never} x="at" kind="grouped" xName="Score from" height={280}
          series={[{ key: "train", name: "Training windows", color: "var(--series-1)" }, { key: "holdout", name: "Holdout windows (newest 20%)", color: "var(--series-2)" }]}
          formatX={(v) => Number(v).toFixed(2)} formatLabel={(v) => `Score from ${v}`} reference={mark && { x: mark.at, label: `Threshold ${m.threshold!.toFixed(3)}` }}
          note="Windows to the right of the threshold are flagged for review." />
        <Panel title="Evaluation">
          <Facts items={[
            ["Training data", x.train_range ? `${fullDay(x.train_range[0])} to ${fullDay(x.train_range[1])}` : "–"],
            ["Window length", plural(m.params.window_minutes, "minute")],
            ["Flagged", `${percent(x.train_flagged_ratio ?? 0, 1)} of training, ${percent(x.holdout_flagged_ratio ?? 0, 1)} of holdout`],
            ["Overlap with LOF", agree(x.lof?.agreement)], ["Overlap with DBSCAN", agree(x.dbscan?.agreement)],
            ["Left out", `${plural(x.excluded_windows ?? 0, "window")} confirmed as malicious`], ["Library", x.library],
          ]} />
          <p className="mt-3 text-xs text-muted">Overlap is the share of flagged training windows that both methods flag. Imported logs carry no labels, so accuracy is known only through analyst reviews.</p>
          {isAdmin && <form className="mt-4 flex items-end gap-2 border-t pt-4" onSubmit={(e) => { e.preventDefault(); change.mutate(Number(new FormData(e.currentTarget).get("threshold"))); }}>
            <Field label="Score threshold" className="flex-1">{(id) => <Input id={id} name="threshold" type="number" step="0.001" min="0.001" max="0.999" required defaultValue={m.threshold?.toFixed(3)} />}</Field>
            <Button type="submit" busy={change.isPending}>Apply</Button></form>}
          <div className="mt-2"><ErrorNote error={change.error} />{change.isSuccess && <p role="status" className="text-xs text-muted">Threshold saved. Existing findings keep their status.</p>}</div>
        </Panel>
      </div>
      <Panel title="Scored windows, most unusual first" flush actions={<label className="flex items-center gap-2 text-xs"><input type="checkbox" checked={only} onChange={(e) => { setOnly(e.target.checked); setPage(1); }} />Flagged only</label>}>
        <Loaded query={scores}>{(d) => d.items.length ? <>
          <Table head={["Address", "Window", "Score", "Flagged", "LOF agrees", "Events", "Failed logins", "Paths", "Ports"]} minWidth={860}>
            {d.items.map((s) => <tr key={s.id}><td><Mono>{s.src_ip}</Mono></td><td className="whitespace-nowrap">{dateTime(s.window_start)}</td>
              <td className="tabular-nums">{s.score.toFixed(3)}</td><td>{s.is_anomaly ? "Yes" : "No"}</td><td>{s.lof_agrees ? "Yes" : "No"}</td>
              {["event_count", "failed_logins", "distinct_paths", "distinct_ports"].map((f) => <td key={f} className="tabular-nums">{number(s.features[f])}</td>)}</tr>)}
          </Table>
          <Pagination page={d.page} pageSize={d.page_size} total={d.total} noun="window" onChange={setPage} />
        </> : <Empty title="No scored windows"><p>Only the active version scores events.</p></Empty>}</Loaded>
      </Panel>
    </>
  );
}

function TrainForm({ onClose }: { onClose: () => void }) {
  const { wsUrl, workspace } = useScope();
  const client = useQueryClient();
  const start = useMutation({
    mutationFn: (f: FormData) => api.post(`${wsUrl}/models/train`, { window_minutes: Number(f.get("window")), training_days: Number(f.get("days")),
      contamination: Number(f.get("share")) / 100, n_estimators: Number(f.get("trees")), exclude_confirmed: f.has("exclude"), activate: f.has("activate") }),
    onSuccess: () => { client.invalidateQueries({ queryKey: [workspace.id, "models"] }); onClose(); } });
  return (
    <Dialog title="Train a new version" onClose={onClose}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); start.mutate(new FormData(e.currentTarget)); }}>
        <ErrorNote error={start.error} />
        <p className="text-muted">Training uses the stored events of this workspace. Pick a period of mostly ordinary activity.</p>
        <div className="grid grid-cols-2 items-end gap-4">
          <Field label="Days of data">{(id) => <Input id={id} name="days" type="number" min={1} max={365} defaultValue={30} required />}</Field>
          <Field label="Window length">{(id) => <Select id={id} name="window" defaultValue="60">{[15, 30, 60, 120, 240].map((v) => <option key={v} value={v}>{v} minutes</option>)}</Select>}</Field>
          <Field label="Share to flag (%)">{(id) => <Input id={id} name="share" type="number" min={0.1} max={20} step={0.1} defaultValue={2} required />}</Field>
          <Field label="Number of trees">{(id) => <Input id={id} name="trees" type="number" min={50} max={500} defaultValue={200} required />}</Field>
        </div>
        <label className="flex gap-2"><input type="checkbox" name="exclude" defaultChecked />Leave out activity confirmed as malicious</label>
        <label className="flex gap-2"><input type="checkbox" name="activate" />Activate as soon as training finishes</label>
        <div className="flex justify-end"><Button type="submit" variant="primary" busy={start.isPending}>Start training</Button></div>
      </form>
    </Dialog>
  );
}
