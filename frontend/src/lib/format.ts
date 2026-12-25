let zone: string | undefined;
export const setTimeZone = (value: "local" | "utc") => { zone = value === "utc" ? "UTC" : undefined; };
export const timeZone = () => zone ?? Intl.DateTimeFormat().resolvedOptions().timeZone;

const cache = new Map<string, Intl.DateTimeFormat>();
function formatter(options: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  const key = JSON.stringify(options) + zone;
  let f = cache.get(key);
  if (!f) cache.set(key, (f = new Intl.DateTimeFormat("en-GB", { ...options, timeZone: zone })));
  return f;
}

export const dateTime = (v: string) => formatter({
  day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit",
}).format(new Date(v));
export const shortDateTime = (v: string) =>
  formatter({ day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit" }).format(new Date(v));
export const day = (v: string) => formatter({ day: "2-digit", month: "short" }).format(new Date(v));
export const fullDay = (v: string) => formatter({ day: "2-digit", month: "short", year: "numeric" }).format(new Date(v));

const plain = new Intl.NumberFormat("en-GB");
const compactFormat = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });
export const number = (v: number) => plain.format(v);
export const compact = (v: number) => (Math.abs(v) < 10_000 ? plain.format(v) : compactFormat.format(v));
export const percent = (v: number, digits = 0) => `${(v * 100).toFixed(digits)}%`;
/** A share that never rounds to 0% or 100% unless it is exactly that. */
export function share(part: number, whole: number): string {
  const ratio = part / whole;
  if (part > 0 && ratio < 0.001) return "under 0.1%";
  return part < whole && ratio > 0.999 ? "over 99.9%" : percent(ratio, 1);
}
export const plural = (n: number, noun: string) => `${number(n)} ${noun}${n === 1 ? "" : "s"}`;

export function fileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return bytes < 1024 ** 2 ? `${(bytes / 1024).toFixed(0)} KB` : `${(bytes / 1024 ** 2).toFixed(1)} MB`;
}

export function label(value: string): string {
  const text = value.replaceAll("_", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Change against a previous value. Null when there is nothing meaningful to compare with. */
export function change(now: number, before: number | undefined): string | null {
  if (before === undefined) return null;
  if (now === before) return "No change";
  if (before === 0) return `Up from 0`;
  const ratio = (now - before) / before;
  return ratio > 9.99 ? `${(now / before).toFixed(0)} times higher` : `${ratio > 0 ? "+" : "−"}${percent(Math.abs(ratio))}`;
}
