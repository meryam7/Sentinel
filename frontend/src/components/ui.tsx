import { OctagonAlert, X } from "lucide-react";
import {
  useEffect, useId, useRef, type ButtonHTMLAttributes, type ComponentProps, type ReactNode,
} from "react";
import { ApiError } from "../lib/api";
import { number } from "../lib/format";

const cx = (...parts: (string | false | null | undefined)[]) => parts.filter(Boolean).join(" ");

const BUTTON = {
  primary: "bg-accent text-accent-ink hover:opacity-90 border-transparent",
  secondary: "bg-surface text-ink border-line-strong/50 hover:bg-raised",
  ghost: "border-transparent text-muted hover:bg-raised hover:text-ink",
  danger: "bg-surface text-danger border-danger/50 hover:bg-danger/10",
};
export function Button({ variant = "secondary", busy, className, children, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: keyof typeof BUTTON; busy?: boolean;
}) {
  return (
    <button type="button" {...rest} disabled={rest.disabled || busy} aria-busy={busy || undefined}
      className={cx("inline-flex h-9 items-center justify-center gap-2 rounded-md border px-3 font-medium whitespace-nowrap",
        "transition-colors disabled:cursor-not-allowed disabled:opacity-50 [&_svg]:size-4", BUTTON[variant], className)}>
      {children}
    </button>
  );
}

const CONTROL = "h-9 rounded-md border border-line-strong/60 bg-surface px-2.5 text-ink placeholder:text-muted/80 disabled:opacity-60";
// Tailwind resolves conflicts by stylesheet order, so the default width is added only when none is given.
const control = (className?: string) => cx(CONTROL, !/(^| )w-/.test(className ?? "") && "w-full", className);
export const Input = ({ className, ...rest }: ComponentProps<"input">) => <input {...rest} className={control(className)} />;
export const Textarea = ({ className, ...rest }: ComponentProps<"textarea">) =>
  <textarea rows={4} {...rest} className={cx(control(className), "!h-auto py-2")} />;
export const Select = ({ className, ...rest }: ComponentProps<"select">) => <select {...rest} className={control(className)} />;

export function Field({ label, hint, children, className }: {
  label: string; hint?: ReactNode; className?: string; children: (id: string, hintId?: string) => ReactNode;
}) {
  const id = useId();
  return (
    <div className={cx("space-y-1.5", className)}>
      <label htmlFor={id} className="block text-xs font-medium text-muted">{label}</label>
      {children(id, hint ? `${id}-hint` : undefined)}
      {hint && <p id={`${id}-hint`} className="text-xs text-muted">{hint}</p>}
    </div>
  );
}

/** A small set of choices that are all visible at once. */
export function Segmented({ name, value, options, onChange }: {
  name: string; value: string; options: readonly (readonly [string, string])[]; onChange: (v: string) => void;
}) {
  return (
    <div role="group" aria-label={name} className="inline-flex h-9 rounded-md border border-line-strong/60 bg-surface p-0.5">
      {options.map(([v, text]) => (
        <button key={v} type="button" aria-pressed={v === value} onClick={() => onChange(v)}
          className={cx("rounded px-2.5 font-medium whitespace-nowrap", v === value ? "bg-accent text-accent-ink" : "text-muted hover:text-ink")}>{text}</button>
      ))}
    </div>
  );
}

export function PageHeader({ title, description, actions }: { title: ReactNode; description?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-5 flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
      <div className="min-w-0 space-y-1">
        <h1>{title}</h1>
        {description && <p className="max-w-[70ch] text-muted">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </header>
  );
}

export function Panel({ title, actions, children, className, flush }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string; flush?: boolean;
}) {
  return (
    <section className={cx("min-w-0 rounded-xl border bg-surface", className)}>
      {title && (
        <div className="flex min-h-12 flex-wrap items-center justify-between gap-2 px-4 pt-2.5 pb-1.5">
          <h2>{title}</h2>
          {actions}
        </div>
      )}
      <div className={flush ? "" : title ? "px-4 pb-4" : "p-4"}>{children}</div>
    </section>
  );
}

export function ErrorNote({ error, retry }: { error: unknown; retry?: () => void }) {
  if (!error) return null;
  const text = error instanceof ApiError ? error.message : "Could not reach the server. Check your connection.";
  return (
    <div role="alert" className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-danger/40 bg-danger/8 px-3 py-2 text-danger">
      <span className="flex items-center gap-2 font-medium"><OctagonAlert className="size-4 shrink-0" aria-hidden />{text}</span>
      {retry && <Button variant="ghost" onClick={retry}>Try again</Button>}
    </div>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-3 px-4 py-14 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="flex max-w-[52ch] flex-col items-center gap-3 text-muted">{children}</div>}
    </div>
  );
}

export const Loading = ({ label = "Loading" }: { label?: string }) => (
  <p role="status" className="px-4 py-14 text-center text-muted">{label}…</p>
);

/** Shows loading, failure and content states for one query. Keeps earlier rows visible while refetching. */
export function Loaded<T>({ query, children }: {
  query: { data: T | undefined; error: unknown; refetch: () => unknown; isPlaceholderData?: boolean };
  children: (data: T) => ReactNode;
}) {
  if (query.data !== undefined) {
    return <div className={cx("transition-opacity", query.isPlaceholderData && "opacity-60")}>{children(query.data)}</div>;
  }
  return query.error ? <div className="p-4"><ErrorNote error={query.error} retry={() => query.refetch()} /></div> : <Loading />;
}

export function Dialog({ title, onClose, children, side, wide }: {
  title: ReactNode; onClose: () => void; children: ReactNode; side?: boolean; wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => { ref.current?.showModal(); }, []);
  return (
    <dialog ref={ref} aria-labelledby={titleId} onClose={onClose}
      onMouseDown={(e) => { if (e.target === e.currentTarget) e.currentTarget.close(); }}
      className={cx("bg-surface p-0 shadow-2xl", side
        ? "m-0 ml-auto h-dvh max-h-none w-full max-w-3xl border-l"
        : `m-auto max-h-[90dvh] w-[calc(100%-2rem)] rounded-lg border ${wide ? "max-w-4xl" : "max-w-lg"}`)}>
      <div className="sticky top-0 z-10 flex items-start justify-between gap-4 border-b bg-surface px-5 py-3">
        <h2 id={titleId} className="pt-1 text-base">{title}</h2>
        <Button variant="ghost" aria-label="Close" className="-mr-2 px-2" onClick={() => ref.current?.close()}><X /></Button>
      </div>
      <div className="p-5">{children}</div>
    </dialog>
  );
}

export function Pagination({ page, pageSize, total, onChange, noun = "result" }: {
  page: number; pageSize: number; total: number; onChange: (page: number) => void; noun?: string;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  const from = total ? (page - 1) * pageSize + 1 : 0;
  return (
    <nav aria-label="Pages" className="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-2.5 text-xs text-muted">
      <span className="tabular-nums">{number(from)}–{number(Math.min(page * pageSize, total))} of {number(total)} {noun}{total === 1 ? "" : "s"}</span>
      {pages > 1 && (
        <span className="flex items-center gap-2">
          <Button disabled={page <= 1} onClick={() => onChange(page - 1)}>Previous</Button>
          <span className="tabular-nums">Page {number(page)} of {number(pages)}</span>
          <Button disabled={page >= pages} onClick={() => onChange(page + 1)}>Next</Button>
        </span>
      )}
    </nav>
  );
}

export function Table({ head, children, minWidth = 720 }: { head: ReactNode[]; children: ReactNode; minWidth?: number }) {
  return (
    <div className="relative overflow-x-auto">
      <table className="w-full border-collapse" style={{ minWidth }}>
        <thead className="border-y bg-raised">
          <tr>{head.map((h, i) => <th key={i} scope="col" className="px-4 py-2 whitespace-nowrap">{h}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-line [&_td]:px-4 [&_td]:py-2.5 [&_td]:align-top">{children}</tbody>
      </table>
    </div>
  );
}

export function Facts({ items }: { items: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-5 gap-y-2">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 break-words">{v ?? "Not recorded"}</dd>
        </div>
      ))}
    </dl>
  );
}
export const Mono = ({ children }: { children: ReactNode }) => <span className="font-mono text-[13px]">{children}</span>;
