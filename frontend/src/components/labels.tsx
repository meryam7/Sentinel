import { CircleAlert, CircleCheck, CircleDot, CircleX, Info, Minus, OctagonAlert, Search, TriangleAlert, type LucideIcon } from "lucide-react";
import { label } from "../lib/format";
import { SEVERITIES, STATUSES, type Severity, type Status } from "../lib/types";
import { Select } from "./ui";

// Shape and text carry the meaning; the shade only supports them.
const SEVERITY_ICON: Record<Severity, LucideIcon> = {
  critical: OctagonAlert, high: TriangleAlert, medium: CircleAlert, low: Info, info: Minus,
};
export function SeverityLabel({ value }: { value: Severity }) {
  const Icon = SEVERITY_ICON[value];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span className="grid size-5 place-items-center rounded"
        style={{ background: `var(--sev-${value})`, color: `var(--sev-${value}-ink)` }}><Icon className="size-3.5" strokeWidth={2.4} aria-hidden /></span>
      {label(value)}
    </span>
  );
}

const STATUS_ICON: Record<Status, LucideIcon> = {
  new: CircleDot, investigating: Search, confirmed: TriangleAlert, false_positive: CircleX, resolved: CircleCheck,
};
export function StatusLabel({ value }: { value: Status }) {
  const Icon = STATUS_ICON[value];
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <Icon className="size-3.5 text-muted" aria-hidden />{label(value)}
    </span>
  );
}

export function StatusSelect({ value, onChange, disabled, name = "Status" }: {
  value: Status; onChange: (v: Status) => void; disabled?: boolean; name?: string;
}) {
  return (
    <Select aria-label={name} value={value} disabled={disabled} className="min-w-36"
      onChange={(e) => onChange(e.target.value as Status)}>
      {STATUSES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
    </Select>
  );
}

export function FilterSelect({ name, value, options, onChange }: {
  name: string; value: string; options: readonly string[]; onChange: (v: string) => void;
}) {
  return (
    <Select aria-label={name} value={value} onChange={(e) => onChange(e.target.value)} className="w-auto">
      <option value="">{name}: any</option>
      {options.map((o) => <option key={o} value={o}>{label(o)}</option>)}
    </Select>
  );
}
export const SeverityFilter = (p: { value: string; onChange: (v: string) => void }) =>
  <FilterSelect name="Severity" options={SEVERITIES} {...p} />;
export const StatusFilter = (p: { value: string; onChange: (v: string) => void }) =>
  <FilterSelect name="Status" options={STATUSES} {...p} />;
