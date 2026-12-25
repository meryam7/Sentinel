import { CircleCheck, OctagonAlert, TriangleAlert } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { number, plural } from "../lib/format";
import { initialChoices, optionGroups, review, toMapping, type Choices } from "../lib/mapping";
import type { FieldMapping, MappingColumn, MappingPreview } from "../lib/types";
import { Button, Dialog, ErrorNote, Field, Input, Mono, Segmented, Select } from "./ui";

const SOURCE = {
  saved: "From your saved mapping", name: "Matched by name", similar: "Suggested from the name, please check",
  values: "Suggested from the values, please check",
};
const MANY = 12;
const SHOW = [["all", "All"], ["open", "Not mapped"], ["check", "To check"]] as const;

/** Asks what each column of a file means before anything is imported. */
export function FieldMappingDialog({ filename, waiting, preview, busy, error, onClose, onConfirm }: {
  filename: string; waiting: number; preview: MappingPreview; busy: boolean; error: unknown;
  onClose: () => void; onConfirm: (mapping: FieldMapping, remember: boolean) => void;
}) {
  const [choices, setChoices] = useState<Choices>(() => initialChoices(preview));
  const times = preview.columns.filter((c) => c.time_only);
  const [timeColumn, setTimeColumn] = useState(preview.time_column ?? times[0]?.name ?? "");
  const [order, setOrder] = useState<string>(preview.date_order ?? "day");
  const [remember, setRemember] = useState(true);
  const [search, setSearch] = useState("");
  const [show, setShow] = useState("all");
  const groups = useMemo(() => optionGroups(preview.fields), [preview.fields]);
  const state = review(preview, choices);
  const mapped = Object.values(choices).filter(Boolean).length;
  const problems = Object.keys(state.errors).length;
  const freeTimes = times.filter((c) => !choices[c.name]);

  const unsure = (c: MappingColumn) => !!state.errors[c.name] || !!state.warnings[c.name]
    || (choices[c.name] === c.suggestion?.field && ["similar", "values"].includes(c.suggestion?.source ?? ""));
  const visible = preview.columns.filter((c) => c.name.toLowerCase().includes(search.trim().toLowerCase())
    && (show === "all" || (show === "open" ? !choices[c.name] : unsure(c))));

  return (
    <Dialog wide title={`Match the columns of ${filename}`} onClose={onClose}>
      <form noValidate onSubmit={(e) => { e.preventDefault(); if (state.valid) onConfirm(toMapping(preview, choices, order, timeColumn), remember); }}>
        <p className="max-w-[75ch]">Every company names its columns differently. Tell Sentinel what each column means, so it can analyze your file like any other.
          Your file is not changed, and columns you leave out are not stored.</p>
        <p className="mt-1 text-muted">{preview.saved ? "Your saved mapping for this kind of file is filled in below." : "Matches found automatically are filled in below. You can change every one."}
          {waiting > 0 && ` ${plural(waiting, "more file")} will follow.`}</p>

        <section aria-label="What is needed" className="mt-4 space-y-1.5 rounded-md border bg-raised px-3 py-2.5">
          {groups.required.map((f) => <Need key={f.name} ok={!state.missing.includes(f)}>Required: {f.label}</Need>)}
          {state.anyOf.length > 0 && <Need ok={!state.needsOne}>At least one of: {state.anyOf.map((f) => f.label).join(", ")}</Need>}
        </section>

        {preview.columns.length > MANY && (
          <div className="mt-4 flex flex-wrap gap-2">
            <Input type="search" aria-label="Search columns" placeholder="Search columns" className="w-56" value={search} onChange={(e) => setSearch(e.target.value)} />
            <Segmented name="Show columns" value={show} options={SHOW} onChange={setShow} />
          </div>
        )}

        <div className="mt-4 hidden grid-cols-2 gap-6 border-b pb-2 text-xs font-medium text-muted sm:grid">
          <span>Column in your file</span><span>What it means in Sentinel</span>
        </div>
        <ul className="divide-y divide-line">
          {visible.map((c) => (
            <Row key={c.name} column={c} value={choices[c.name]} groups={groups} error={state.errors[c.name]} warning={state.warnings[c.name]}
              joined={!!state.date?.date_only && timeColumn === c.name && !choices[c.name]}
              onChange={(v) => setChoices((old) => ({ ...old, [c.name]: v }))}>
              {choices[c.name] === "ts" && c === state.date && !state.errors[c.name] && <>
                {c.date_order === "ambiguous" && (
                  <Field label="These dates can be read in two ways. Which comes first?">{(id) => (
                    <Select id={id} value={order} onChange={(e) => setOrder(e.target.value)}>
                      <option value="day">Day, then month</option><option value="month">Month, then day</option></Select>)}</Field>)}
                {c.date_only && (freeTimes.length > 0 ? (
                  <Field label="These dates have no time. Column with the time of day:">{(id) => (
                    <Select id={id} value={freeTimes.some((t) => t.name === timeColumn) ? timeColumn : ""} onChange={(e) => setTimeColumn(e.target.value)}>
                      <option value="">None, use midnight</option>{freeTimes.map((t) => <option key={t.name}>{t.name}</option>)}</Select>)}</Field>
                ) : <Notice>These dates have no time, so every event is stored at midnight. Rules that count events per minute will not be reliable.</Notice>)}
              </>}
            </Row>
          ))}
        </ul>
        {!visible.length && <p className="py-8 text-center text-muted">No column matches this filter.</p>}

        <div className="sticky bottom-0 -mx-5 mt-4 -mb-5 space-y-3 border-t bg-surface px-5 py-3">
          <ErrorNote error={error} />
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="space-y-1">
              <label className="flex items-center gap-2"><input type="checkbox" className="size-4 accent-ink" checked={remember} onChange={(e) => setRemember(e.target.checked)} />Remember for files with these columns</label>
              <p role="status" className="text-xs text-muted">{state.missing.length ? `Choose the column for ${state.missing.map((f) => f.label).join(", ")}.`
                : state.needsOne ? "One more field is needed, see above." : problems ? `${plural(problems, "column")} must be corrected.`
                  : `${number(mapped)} of ${plural(preview.columns.length, "column")} will be imported.`}</p>
            </div>
            <div className="ml-auto flex gap-2">
              <Button onClick={onClose} disabled={busy}>Cancel</Button>
              <Button type="submit" variant="primary" disabled={!state.valid} busy={busy}>{busy ? "Importing" : "Confirm mapping"}</Button>
            </div>
          </div>
        </div>
      </form>
    </Dialog>
  );
}

function Need({ ok, children }: { ok: boolean; children: React.ReactNode }) {
  const Icon = ok ? CircleCheck : OctagonAlert;
  return <p className={`flex items-start gap-2 ${ok ? "text-muted" : "font-medium"}`}><Icon className="mt-0.5 size-4 shrink-0" aria-hidden />
    <span>{children}<span className="sr-only">{ok ? " (done)" : " (still needed)"}</span></span></p>;
}

const Notice = ({ children }: { children: React.ReactNode }) => (
  <p className="flex items-start gap-1.5 text-xs"><TriangleAlert className="mt-px size-3.5 shrink-0" aria-hidden />{children}</p>
);

function Row({ column: c, value, groups, error, warning, joined, onChange, children }: {
  column: MappingColumn; value: string; groups: ReturnType<typeof optionGroups>; error?: string; warning?: string; joined: boolean;
  onChange: (v: string) => void; children: React.ReactNode;
}) {
  const id = useId();
  const field = [...groups.required, ...groups.oneOf, ...groups.optional].find((f) => f.name === value);
  const suggested = value && value === c.suggestion?.field ? SOURCE[c.suggestion.source] : null;
  return (
    <li className="grid gap-x-6 gap-y-2 py-3 sm:grid-cols-2">
      <div className="min-w-0">
        <label htmlFor={id} className="block font-medium break-words"><span className="sr-only">What does </span>{c.name}<span className="sr-only"> represent?</span></label>
        <p className="mt-0.5 text-xs break-words text-muted">{c.sensitive ? "Values hidden, because this column may hold secrets."
          : c.empty ? "No values in the sampled rows" : <Mono>{c.samples.join("  ·  ")}</Mono>}</p>
      </div>
      <div className="min-w-0 space-y-1.5">
        <Select id={id} value={value} aria-invalid={!!error} aria-describedby={`${id}-info`} onChange={(e) => onChange(e.target.value)}>
          <option value="">Do not import</option>
          <optgroup label="Required">{groups.required.map((f) => <option key={f.name} value={f.name}>{f.label}</option>)}</optgroup>
          {groups.oneOf.length > 0 && <optgroup label="At least one of these">{groups.oneOf.map((f) => <option key={f.name} value={f.name}>{f.label}</option>)}</optgroup>}
          <optgroup label="Optional">{groups.optional.map((f) => <option key={f.name} value={f.name}>{f.label}</option>)}</optgroup>
        </Select>
        <div id={`${id}-info`} className="space-y-1.5">
          {error ? <p className="flex items-start gap-1.5 text-xs font-semibold"><OctagonAlert className="mt-px size-3.5 shrink-0" aria-hidden />{error}</p>
            : warning ? <Notice>{warning}</Notice>
              : joined ? <p className="text-xs text-muted">Joined with the date.</p>
                : field ? <p className="text-xs text-muted">{suggested && <>{suggested}. </>}{field.help}</p> : null}
        </div>
        {children}
      </div>
    </li>
  );
}
